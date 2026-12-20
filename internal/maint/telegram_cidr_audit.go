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

type TelegramCIDRAuditOptions struct {
	OfficialURL, LocalPath, ReleaseDir, OutPath, SummaryPath string
	HTTPClient                                               *http.Client
	Now                                                      func() time.Time
}
type telegramCIDRReport struct {
	Schema        string   `json:"schema"`
	Status        string   `json:"status"`
	GeneratedAt   string   `json:"generated_at"`
	OfficialURL   string   `json:"official_url"`
	LocalCount    int      `json:"local_count"`
	UpstreamCount int      `json:"upstream_count"`
	Added         []string `json:"added_upstream"`
	Removed       []string `json:"removed_upstream"`
	Overlap       []string `json:"dat_overlap_cidrs"`
	Advisory      bool     `json:"advisory_only"`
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
func RunTelegramCIDRAudit(o TelegramCIDRAuditOptions) error {
	if o.OfficialURL == "" {
		o.OfficialURL = "https://core.telegram.org/resources/cidr.txt"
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
	if o.HTTPClient == nil {
		o.HTTPClient = http.DefaultClient
	}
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.OfficialURL, nil)
	var upstream map[string]netip.Prefix
	if err == nil {
		var resp *http.Response
		resp, err = o.HTTPClient.Do(req)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			} else {
				var b []byte
				b, err = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
				if err == nil && len(b) > 1<<20 {
					err = fmt.Errorf("body too large")
				}
				if err == nil {
					upstream, err = parseTelegramCIDRs(strings.NewReader(string(b)))
				}
			}
		}
	}
	if err == nil {
		r.UpstreamCount = len(upstream)
		prefixes := make([]netip.Prefix, 0, len(upstream))
		for k, p := range upstream {
			prefixes = append(prefixes, p)
			if _, ok := local[k]; !ok {
				r.Added = append(r.Added, k)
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
		if len(r.Added)+len(r.Removed)+len(r.Overlap) > 0 {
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
