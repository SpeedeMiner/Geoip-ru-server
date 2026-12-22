package maint

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	geofeedMaxBytes    = 2 << 20
	geofeedMaxURLs     = 3
	geofeedMaxExamples = 20
	geofeedTimeout     = 10 * time.Second
)

type geofeedSummary struct {
	countries                         []string
	regionalPrefixes, foreignPrefixes int
	foreignExamples                   []geofeedForeignPrefix
}

type geofeedForeignPrefix struct {
	Prefix  string `json:"prefix"`
	Country string `json:"country"`
}

func sortedGeofeedForeign(rows map[geofeedForeignPrefix]bool) []geofeedForeignPrefix {
	out := make([]geofeedForeignPrefix, 0, len(rows))
	for row := range rows {
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Prefix != out[j].Prefix {
			return out[i].Prefix < out[j].Prefix
		}
		return out[i].Country < out[j].Country
	})
	return out[:min(len(out), geofeedMaxExamples)]
}

// Reject non-public destinations at connection time, including DNS answers.
// The dial uses the validated address so a second DNS lookup cannot rebind it.
func geofeedPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, block := range geofeedSpecialRanges {
		if block.Contains(addr) {
			return false
		}
	}
	return addr.Is4() || netip.MustParsePrefix("2000::/3").Contains(addr)
}

var geofeedSpecialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func geofeedURLAllowed(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.Contains(host, "%") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return geofeedPublicAddr(addr)
	}
	return true
}

func geofeedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = []netip.Addr{addr}
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("geofeed host has no addresses")
	}
	for _, addr := range addresses {
		if !geofeedPublicAddr(addr) {
			return nil, errors.New("geofeed host resolves to a non-public address")
		}
	}
	dialer := net.Dialer{Timeout: geofeedTimeout}
	for _, addr := range addresses {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}

func newGeofeedTransport(base *http.Transport) *http.Transport {
	t := base.Clone()
	t.Proxy = nil
	t.DialContext = geofeedDialContext
	t.DialTLS = nil
	t.DialTLSContext = nil
	if t.TLSClientConfig != nil {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
		t.TLSClientConfig.InsecureSkipVerify = false
		t.TLSClientConfig.ServerName = ""
	}
	return t
}

var geofeedTransport = newGeofeedTransport(http.DefaultTransport.(*http.Transport))

// A custom RoundTripper is an explicitly supplied transport, useful for offline tests.
// Ordinary HTTP transports always use the guarded dialer and never a proxy.
func fetchAndParseGeofeed(ctx context.Context, client *http.Client, rawURL string, asnPrefixes []netip.Prefix) (geofeedSummary, error) {
	var empty geofeedSummary
	u, err := url.Parse(rawURL)
	if err != nil || !geofeedURLAllowed(u) {
		return empty, errors.New("geofeed requires a public HTTPS URL")
	}
	if len(asnPrefixes) == 0 {
		return empty, errors.New("geofeed requires announced prefixes")
	}
	c := http.Client{}
	if client != nil {
		c = *client
	}
	if c.Timeout <= 0 || c.Timeout > geofeedTimeout {
		c.Timeout = geofeedTimeout
	}
	c.Jar = nil
	switch transport := c.Transport.(type) {
	case nil:
		c.Transport = geofeedTransport
	case *http.Transport:
		guarded := newGeofeedTransport(transport)
		defer guarded.CloseIdleConnections()
		c.Transport = guarded
	}
	previousRedirect := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || !geofeedURLAllowed(req.URL) {
			return errors.New("geofeed redirect rejected")
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return empty, errors.New("invalid geofeed request")
	}
	req.Header.Set("Accept", "text/csv, text/plain;q=0.9, */*;q=0.1")
	resp, err := c.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // Avoid recording URL query strings in research errors.
		}
		return empty, fmt.Errorf("geofeed request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return empty, fmt.Errorf("geofeed HTTP status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, geofeedMaxBytes+1))
	if err != nil {
		return empty, fmt.Errorf("read geofeed: %w", err)
	}
	if len(raw) > geofeedMaxBytes {
		return empty, errors.New("geofeed exceeds 2 MiB")
	}
	if !utf8.Valid(raw) {
		return empty, errors.New("geofeed is not UTF-8")
	}
	return parseGeofeed(raw, asnPrefixes)
}

// Prefixes overlap if either contains the other. Index ancestors and sorted
// starts to avoid scanning the entire ASN for every untrusted CSV row.
type geofeedPrefixIndex struct {
	byPrefix map[netip.Prefix]bool
	starts   []netip.Addr
}

func newGeofeedPrefixIndex(prefixes []netip.Prefix) geofeedPrefixIndex {
	index := geofeedPrefixIndex{byPrefix: map[netip.Prefix]bool{}}
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4In6() {
			continue
		}
		p = p.Masked()
		if !index.byPrefix[p] {
			index.byPrefix[p] = true
			index.starts = append(index.starts, p.Addr())
		}
	}
	sort.Slice(index.starts, func(i, j int) bool { return index.starts[i].Compare(index.starts[j]) < 0 })
	return index
}

func (index geofeedPrefixIndex) overlaps(p netip.Prefix) bool {
	for bits := p.Bits(); bits >= 0; bits-- {
		if index.byPrefix[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return true
		}
	}
	i := sort.Search(len(index.starts), func(i int) bool { return index.starts[i].Compare(p.Addr()) >= 0 })
	return i < len(index.starts) && p.Contains(index.starts[i])
}

func geofeedRegional(country string) bool {
	return country == "RU" || country == "BY" || country == "KZ"
}

func collectResearchGeofeeds(ctx context.Context, client *http.Client, urls []string, prefixes []netip.Prefix) ([]string, []geofeedForeignPrefix, []string, bool) {
	countries, foreign := map[string]bool{}, map[geofeedForeignPrefix]bool{}
	issues := []string{}
	complete := len(urls) <= geofeedMaxURLs
	if !complete {
		issues = append(issues, "operator:geofeed: URL limit exceeded")
	}
	for i, rawURL := range urls[:min(len(urls), geofeedMaxURLs)] {
		summary, err := fetchAndParseGeofeed(ctx, client, rawURL, prefixes)
		if err != nil {
			issues = append(issues, fmt.Sprintf("operator:geofeed[%d]: %v", i+1, err))
			complete = false
			continue
		}
		if len(summary.countries) == 0 {
			complete = false
		}
		for _, country := range summary.countries {
			countries[country] = true
		}
		for _, prefix := range summary.foreignExamples {
			foreign[prefix] = true
		}
	}
	return sortedKeys(countries), sortedGeofeedForeign(foreign), issues, complete
}

func parseGeofeed(raw []byte, asnPrefixes []netip.Prefix) (geofeedSummary, error) {
	index := newGeofeedPrefixIndex(asnPrefixes)
	// RFC 8805 treats text after # as a comment, including inline comments.
	var cleaned bytes.Buffer
	for len(raw) > 0 {
		line, rest, found := bytes.Cut(raw, []byte{'\n'})
		line, _, _ = bytes.Cut(line, []byte{'#'})
		cleaned.Write(line)
		cleaned.WriteByte('\n')
		if !found {
			break
		}
		raw = rest
	}
	reader := csv.NewReader(&cleaned)
	reader.FieldsPerRecord = -1
	countries, regional, foreign := map[string]bool{}, map[string]bool{}, map[geofeedForeignPrefix]bool{}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return geofeedSummary{}, fmt.Errorf("invalid geofeed CSV: %w", err)
		}
		if len(row) < 2 {
			continue
		}
		prefix := strings.TrimSpace(row[0])
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			addr, addrErr := netip.ParseAddr(prefix)
			if addrErr != nil || addr.Zone() != "" {
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4In6() {
			continue
		}
		p = p.Masked()
		country := strings.ToUpper(strings.TrimSpace(row[1]))
		if !index.overlaps(p) || len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' || country == "XX" || country == "ZZ" {
			continue
		}
		countries[country] = true
		if geofeedRegional(country) {
			regional[p.String()] = true
		} else {
			foreign[geofeedForeignPrefix{p.String(), country}] = true
		}
	}
	return geofeedSummary{countries: sortedKeys(countries), regionalPrefixes: len(regional), foreignPrefixes: len(foreign), foreignExamples: sortedGeofeedForeign(foreign)}, nil
}
