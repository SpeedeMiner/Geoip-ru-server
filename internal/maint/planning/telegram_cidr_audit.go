package planning

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

type TelegramCIDRAuditOptions struct {
	OfficialURL, LocalPath, ReleaseDir, OutPath, SummaryPath string
	HTTPClient                                               *http.Client
	Now                                                      func() time.Time
}

func telegramAuditHTTPClient(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

type TelegramCIDRReport struct {
	Schema        string   `json:"schema"`
	Status        string   `json:"status"`
	GeneratedAt   string   `json:"generated_at"`
	OfficialURL   string   `json:"official_url"`
	LocalCount    int      `json:"local_count"`
	UpstreamCount int      `json:"upstream_count"`
	UpstreamCIDRs []string `json:"upstream_cidrs,omitempty"`
	Added         []string `json:"added_upstream"`
	Removed       []string `json:"removed_upstream"`
	Overlap       []string `json:"dat_overlap_cidrs"`
	Advisory      bool     `json:"advisory_only"`
}

type telegramCIDRReport = TelegramCIDRReport

const (
	telegramOfficialURL = "https://core.telegram.org/resources/cidr.txt"
	telegramPlanFile    = "v41-telegram-official-cidrs.txt"
	telegramCIDRLimit   = 64 << 10
)

// Reject any overlap with special-purpose space, including a broader prefix
// whose first address happens to be public.
var telegramSpecialPrefixes = func() []netip.Prefix {
	values := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	}
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}()

func validateTelegramCIDRs(cidrs []string) error {
	if len(cidrs) < 5 || len(cidrs) > 50 {
		return fmt.Errorf("Telegram CIDR count outside [5, 50]")
	}
	for i, value := range cidrs {
		p, ok := planningCanonicalPrefix(value)
		if !ok || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() ||
			(p.Addr().Is6() && (p.Bits() < 3 || !netip.MustParsePrefix("2000::/3").Contains(p.Addr()))) {
			return fmt.Errorf("invalid or non-global Telegram CIDR %q", value)
		}
		for _, special := range telegramSpecialPrefixes {
			if p.Overlaps(special) {
				return fmt.Errorf("Telegram CIDR %q overlaps special-purpose space", value)
			}
		}
		if i > 0 && cidrs[i-1] >= value {
			return fmt.Errorf("Telegram CIDRs must be sorted and unique")
		}
	}
	return nil
}

func ValidateTelegramCIDRs(cidrs []string) error { return validateTelegramCIDRs(cidrs) }

func parseTelegramUpstream(data []byte) ([]string, error) {
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	sort.Strings(lines)
	if err := validateTelegramCIDRs(lines); err != nil {
		return nil, err
	}
	return lines, nil
}

func telegramHTTPSURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.Fragment == ""
}

func fetchTelegramCIDRs(ctx context.Context, client *http.Client, rawURL string) ([]string, error) {
	origin, ok := telegramHTTPSURL(rawURL)
	if !ok {
		return nil, fmt.Errorf("Telegram source must use HTTPS")
	}
	// Keep the caller's transport and redirect policy while preventing a
	// redirect to another origin or to HTTP.
	c := *client
	previousRedirect := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		u, valid := telegramHTTPSURL(req.URL.String())
		if !valid || !strings.EqualFold(u.Host, origin.Host) || len(via) >= 10 {
			return fmt.Errorf("unsafe Telegram source redirect")
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > telegramCIDRLimit {
		return nil, fmt.Errorf("Telegram source exceeds 64 KiB")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, telegramCIDRLimit))
	if err != nil {
		return nil, err
	}
	if len(b) == telegramCIDRLimit {
		var extra [1]byte
		if n, err := io.ReadFull(resp.Body, extra[:]); n != 0 || (err != nil && err != io.EOF) {
			return nil, fmt.Errorf("Telegram source exceeds limit or cannot be read")
		}
	}
	return parseTelegramUpstream(b)
}

func parseTelegramCIDRs(r io.Reader) (map[string]netip.Prefix, error) {
	out := map[string]netip.Prefix{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, err
		}
		p = p.Masked()
		out[p.String()] = p
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty CIDR list")
	}
	return out, nil
}

func ParseTelegramCIDRs(r io.Reader) (map[string]netip.Prefix, error) { return parseTelegramCIDRs(r) }
func RunTelegramCIDRAudit(o TelegramCIDRAuditOptions) error {
	if o.OfficialURL == "" {
		o.OfficialURL = telegramOfficialURL
	}
	if o.LocalPath == "" {
		o.LocalPath = ".github/data/v41-telegram-official-cidrs.txt"
	}
	if o.OutPath == "" {
		return fmt.Errorf("--output required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.HTTPClient = telegramAuditHTTPClient(o.HTTPClient)
	f, err := os.Open(o.LocalPath)
	if err != nil {
		return err
	}
	local, err := parseTelegramCIDRs(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("local CIDRs: %w", err)
	}
	r := telegramCIDRReport{Schema: "v42-telegram-cidr-audit-v1", Status: "SOURCE_UNAVAILABLE", GeneratedAt: o.Now().UTC().Format(time.RFC3339), OfficialURL: o.OfficialURL, LocalCount: len(local), Added: []string{}, Removed: []string{}, Overlap: []string{}, Advisory: true}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cidrs, err := fetchTelegramCIDRs(ctx, o.HTTPClient, o.OfficialURL)
	if err == nil {
		r.UpstreamCount = len(cidrs)
		prefixes := make([]netip.Prefix, 0, len(cidrs))
		upstream := make(map[string]bool, len(cidrs))
		for _, cidr := range cidrs {
			p, _ := netip.ParsePrefix(cidr)
			prefixes = append(prefixes, p)
			upstream[cidr] = true
			if _, ok := local[cidr]; !ok {
				r.Added = append(r.Added, cidr)
			}
		}
		for k := range local {
			if _, ok := upstream[k]; !ok {
				r.Removed = append(r.Removed, k)
			}
		}
		if o.ReleaseDir != "" {
			ru, e := loadAuditRUSpace(o.ReleaseDir)
			if e != nil {
				return e
			}
			space, e := ipset.FromPrefixes(prefixes)
			if e != nil {
				return e
			}
			for _, p := range space.Intersect(ru).ToCIDRs() {
				r.Overlap = append(r.Overlap, p.String())
			}
		}
		sort.Strings(r.Added)
		sort.Strings(r.Removed)
		sort.Strings(r.Overlap)
		r.Status = "PASS"
		if len(r.Added)+len(r.Removed) > 0 {
			r.Status = "DRIFT"
			r.UpstreamCIDRs = cidrs
		} else if len(r.Overlap) > 0 {
			r.Status = "DRIFT_DETECTED"
		}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(o.OutPath, append(b, '\n'), 0644); err != nil {
		return err
	}
	return appendSummaryText(o.SummaryPath, fmt.Sprintf("Telegram CIDR audit: **%s**\n", r.Status))
}
