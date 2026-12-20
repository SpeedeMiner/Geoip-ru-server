package maint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	shodanMaxBodyBytes      = 1 << 20
	shodanRequestTimeout    = 5 * time.Second
	shodanMaxSamplesPerASN  = 2
	shodanMaxHostnamesPerIP = 8
	shodanBaseURL           = "https://internetdb.shodan.io"
)

var errShodanCircuitOpen = errors.New("shodan circuit open")

type shodanHTTPError struct{ StatusCode int }

func (e *shodanHTTPError) Error() string { return fmt.Sprintf("shodan HTTP %d", e.StatusCode) }

func shodanImmediateBlock(err error) bool {
	var status *shodanHTTPError
	if errors.As(err, &status) {
		return status.StatusCode == 429 || status.StatusCode == 403 || status.StatusCode >= 500
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

type shodanRunBreaker struct{ blocked atomic.Bool }

func (b *shodanRunBreaker) Allow() bool { return b == nil || !b.blocked.Load() }
func (b *shodanRunBreaker) Block() {
	if b != nil {
		b.blocked.Store(true)
	}
}

type shodanIPRecord struct {
	IP        string   `json:"ip"`
	Tags      []string `json:"tags"`
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
}

// Special-purpose ranges are excluded even when netip considers them global unicast.
var shodanSpecialIPv4 = func() []netip.Prefix {
	ranges := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}
	out := make([]netip.Prefix, 0, len(ranges))
	for _, s := range ranges {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func selectShodanSampleIPv4(prefixes []string, limit int) []netip.Addr {
	out := []netip.Addr{}
	if limit <= 0 {
		return out
	}
	parsed := []netip.Prefix{}
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Addr().Is4() {
			parsed = append(parsed, p.Masked())
		}
	}
	sort.Slice(parsed, func(i, j int) bool {
		if c := parsed[i].Addr().Compare(parsed[j].Addr()); c != 0 {
			return c < 0
		}
		return parsed[i].Bits() < parsed[j].Bits()
	})
	seen := map[netip.Addr]bool{}
	for _, p := range parsed {
		ip := p.Addr()
		if p.Bits() < 32 {
			ip = ip.Next()
		}
		if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || seen[ip] {
			continue
		}
		special := false
		for _, r := range shodanSpecialIPv4 {
			if r.Contains(ip) {
				special = true
				break
			}
		}
		if special {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
		if len(out) == limit {
			break
		}
	}
	return out
}

func shodanStrings(values []string, limit int) []string {
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			seen[v] = true
		}
	}
	out := sortedKeys(seen)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func fetchShodanInternetDB(ctx context.Context, client *http.Client, baseURL string, breaker *shodanRunBreaker, ip netip.Addr) (shodanIPRecord, bool, error) {
	var empty shodanIPRecord
	if !breaker.Allow() {
		return empty, false, errShodanCircuitOpen
	}
	if baseURL == "" {
		baseURL = shodanBaseURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/"+ip.String(), nil)
	if err != nil {
		return empty, false, err
	}
	req.Header.Set("Accept", "application/json")
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.Timeout = shodanRequestTimeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		breaker.Block()
		return empty, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return empty, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		err = &shodanHTTPError{StatusCode: resp.StatusCode}
		if shodanImmediateBlock(err) {
			breaker.Block()
		}
		return empty, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, shodanMaxBodyBytes+1))
	var record *shodanIPRecord
	if err != nil || len(raw) > shodanMaxBodyBytes || json.Unmarshal(raw, &record) != nil || record == nil {
		breaker.Block()
		return empty, false, errors.New("invalid shodan response")
	}
	record.IP = ip.String()
	record.Tags = shodanStrings(record.Tags, 0)
	record.Hostnames = shodanStrings(record.Hostnames, shodanMaxHostnamesPerIP)
	ports := map[int]bool{}
	for _, p := range record.Ports {
		if p > 0 && p <= 65535 {
			ports[p] = true
		}
	}
	record.Ports = make([]int, 0, len(ports))
	for p := range ports {
		record.Ports = append(record.Ports, p)
	}
	sort.Ints(record.Ports)
	return *record, true, nil
}
