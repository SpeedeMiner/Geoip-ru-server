package maint

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

type CDNFeedSpec struct{ Name, URL, Format string }

type CDNLeakAuditOptions struct {
	ReleaseDir, OutPath, SummaryPath string
	Limit                            int
	Feeds                            []CDNFeedSpec
	HTTPClient                       *http.Client
	Now                              func() time.Time
}

type cdnProviderReport struct {
	Name         string   `json:"name"`
	Status       string   `json:"status"`
	OverlapCount int      `json:"overlap_count"`
	OverlapCIDRs []string `json:"overlap_cidrs"`
}

type cdnLeakReport struct {
	Schema            string              `json:"schema"`
	Status            string              `json:"status"`
	GeneratedAt       string              `json:"generated_at"`
	TotalOverlapCIDRs int                 `json:"total_overlap_cidrs"`
	Providers         []cdnProviderReport `json:"providers"`
	AdvisoryOnly      bool                `json:"advisory_only"`
}

func defaultCDNFeeds() []CDNFeedSpec {
	return []CDNFeedSpec{
		{"cloudflare_v4", "https://www.cloudflare.com/ips-v4", "plain"},
		{"cloudflare_v6", "https://www.cloudflare.com/ips-v6", "plain"},
		{"fastly", "https://api.fastly.com/public-ip-list", "fastly_json"},
		{"aws", "https://ip-ranges.amazonaws.com/ip-ranges.json", "aws_json"},
		{"google", "https://www.gstatic.com/ipranges/goog.json", "google_json"},
		{"gcp", "https://www.gstatic.com/ipranges/cloud.json", "google_json"},
		{"oracle", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", "oracle_json"},
		{"digitalocean", "https://digitalocean.com/geo/google.csv", "geofeed_csv"},
		{"linode", "https://geoip.linode.com/", "geofeed_csv"},
		{"github", "https://api.github.com/meta", "github_meta_json"},
	}
}

func parseCDNFeed(body []byte, format string) ([]netip.Prefix, error) {
	var values []string
	switch format {
	case "plain":
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				values = append(values, s)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	case "geofeed_csv":
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			values = append(values, strings.TrimSpace(strings.SplitN(line, ",", 2)[0]))
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	case "github_meta_json":
		var v struct {
			Web, API, Git, Pages, Actions, Packages, Hooks, Importer, Dependabot []string
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, group := range [][]string{v.Web, v.API, v.Git, v.Pages, v.Actions, v.Packages, v.Hooks, v.Importer, v.Dependabot} {
			for _, s := range group {
				if s = strings.TrimSpace(s); s != "" {
					values = append(values, s)
				}
			}
		}
	case "fastly_json":
		var v struct {
			Addresses []string `json:"addresses"`
			IPv6      []string `json:"ipv6_addresses"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		values = append(v.Addresses, v.IPv6...)
	case "aws_json":
		var v struct {
			Prefixes []struct {
				IP string `json:"ip_prefix"`
			} `json:"prefixes"`
			IPv6 []struct {
				IP string `json:"ipv6_prefix"`
			} `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, p := range v.Prefixes {
			values = append(values, p.IP)
		}
		for _, p := range v.IPv6 {
			values = append(values, p.IP)
		}
	case "google_json":
		var v struct {
			Prefixes []struct {
				V4 string `json:"ipv4Prefix"`
				V6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, p := range v.Prefixes {
			if (p.V4 == "") == (p.V6 == "") {
				return nil, fmt.Errorf("invalid Google prefix entry")
			}
			if p.V4 != "" {
				values = append(values, p.V4)
			} else {
				values = append(values, p.V6)
			}
		}
	case "oracle_json":
		var v struct {
			Regions []struct {
				CIDRs []struct {
					CIDR string `json:"cidr"`
				} `json:"cidrs"`
			} `json:"regions"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, r := range v.Regions {
			for _, p := range r.CIDRs {
				values = append(values, p.CIDR)
			}
		}
	default:
		return nil, fmt.Errorf("unknown feed format %q", format)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("empty feed")
	}
	out := make([]netip.Prefix, 0, len(values))
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func fetchCDNFeed(client *http.Client, feed CDNFeedSpec) ([]netip.Prefix, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-cdn-audit/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxBody = 16 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("feed exceeds 16 MiB")
	}
	return parseCDNFeed(body, feed.Format)
}

// RunCDNLeakAudit compares the published RU set with official cloud ranges.
func RunCDNLeakAudit(o CDNLeakAuditOptions) error {
	if o.ReleaseDir == "" || o.OutPath == "" {
		return fmt.Errorf("--release-dir and --output required")
	}
	if o.Limit < 0 {
		return fmt.Errorf("--limit must be nonnegative")
	}
	if o.Limit == 0 {
		o.Limit = 100
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.HTTPClient == nil {
		o.HTTPClient = http.DefaultClient
	}
	if o.Feeds == nil {
		o.Feeds = defaultCDNFeeds()
	}
	ru, err := loadAuditRUSpace(o.ReleaseDir)
	if err != nil {
		return err
	}
	report := cdnLeakReport{Schema: "v42-cdn-leak-audit-v1", GeneratedAt: o.Now().UTC().Format(time.RFC3339), Providers: []cdnProviderReport{}, AdvisoryOnly: true}
	successes := 0
	for _, feed := range o.Feeds {
		p := cdnProviderReport{Name: feed.Name, Status: "SOURCE_UNAVAILABLE", OverlapCIDRs: []string{}}
		prefixes, e := fetchCDNFeed(o.HTTPClient, feed)
		if e == nil {
			var space ipset.Space
			space, e = ipset.FromPrefixes(prefixes)
			if e == nil {
				successes++
				p.Status = "PASS"
				overlap := space.Intersect(ru).ToCIDRs()
				p.OverlapCount = len(overlap)
				for i, c := range overlap {
					if i >= o.Limit {
						break
					}
					p.OverlapCIDRs = append(p.OverlapCIDRs, c.String())
				}
				if len(overlap) > 0 {
					p.Status = "LEAK_DETECTED"
				}
			}
		}
		report.TotalOverlapCIDRs += p.OverlapCount
		report.Providers = append(report.Providers, p)
	}
	sort.Slice(report.Providers, func(i, j int) bool { return report.Providers[i].Name < report.Providers[j].Name })
	switch {
	case report.TotalOverlapCIDRs > 0:
		report.Status = "LEAK_DETECTED"
	case successes == 0:
		report.Status = "SOURCE_UNAVAILABLE"
	case successes < len(o.Feeds):
		report.Status = "PARTIAL_SOURCE_UNAVAILABLE"
	default:
		report.Status = "PASS"
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(o.OutPath, append(b, '\n'), 0644); err != nil {
		return err
	}
	return appendSummaryText(o.SummaryPath, fmt.Sprintf("CDN leak audit: **%s** (overlapping CIDRs=%d)\n", report.Status, report.TotalOverlapCIDRs))
}
