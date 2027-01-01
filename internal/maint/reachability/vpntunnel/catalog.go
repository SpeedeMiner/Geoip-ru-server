// Package vpntunnel runs advisory OpenVPN checks in a disposable Linux network namespace.
// Catalog and profile handling are adapted from SpeedeMiner/Geosite-ru-light (MIT).
package vpntunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

const gateCatalogURL = "https://www.vpngate.net/api/iphone/"

type server struct {
	host, ip string
	score    int
	profile  vpnTunnelProfile
}

var catalogHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
var nonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func vpnPublicExit(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range nonPublicV4 {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func parseGateCatalog(raw string) ([]server, error) {
	_, raw, ok := strings.Cut(raw, "\n#HostName,")
	if !ok {
		return nil, errors.New("missing VPN Gate catalog header")
	}
	reader := csv.NewReader(strings.NewReader("HostName," + raw))
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	columns := map[string]int{}
	for i, name := range header {
		columns[strings.TrimSpace(name)] = i
	}
	for _, name := range []string{"HostName", "IP", "Score", "CountryShort", "OpenVPN_ConfigData_Base64"} {
		if _, ok := columns[name]; !ok {
			return nil, fmt.Errorf("missing VPN Gate column %s", name)
		}
	}
	var servers []server
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		get := func(name string) string {
			pos := columns[name]
			if pos >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[pos])
		}
		host, ip := get("HostName"), get("IP")
		if !strings.EqualFold(get("CountryShort"), "RU") || !catalogHost.MatchString(host) || !vpnPublicExit(ip) {
			continue
		}
		encoded := get("OpenVPN_ConfigData_Base64")
		if len(encoded) > base64.StdEncoding.EncodedLen(64000) {
			continue
		}
		config, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			continue
		}
		profile, err := vpnTunnelInspect(string(config))
		if err != nil {
			continue
		}
		// Use the IPv4 from the directory, never an arbitrary hostname in a profile.
		if remote, err := netip.ParseAddr(profile.RemoteHost); err == nil && remote.String() != ip {
			continue
		}
		score, _ := strconv.Atoi(get("Score"))
		servers = append(servers, server{host: strings.ToLower(host), ip: ip, score: score, profile: profile})
	}
	return servers, nil
}

type catalogFetch func(context.Context, string, int64) ([]byte, error)

func discoverObratno(ctx context.Context, fetch catalogFetch) ([]server, error) {
	page, err := fetch(ctx, vpnObratnoListURL, vpnObratnoListMaxBytes)
	if err != nil {
		return nil, err
	}
	var servers []server
	seen := map[string]bool{}
	for i, link := range vpnObratnoParseListing(string(page)) {
		if i == vpnObratnoDownloadLimit || len(servers) == 12 || ctx.Err() != nil {
			break
		}
		if seen[link.Hostname] {
			continue
		}
		profileBytes, err := fetch(ctx, link.URL, vpnObratnoProfileMaxBytes)
		if err != nil {
			continue
		}
		profile, err := vpnTunnelInspect(string(profileBytes))
		if err != nil || (profile.Proto == "udp") != (link.Transport == "udp") {
			continue
		}
		ip, err := vpnObratnoResolveServerIP(ctx, link.Hostname, profile.RemoteHost, link.AddressMode, nil)
		if err != nil {
			continue
		}
		seen[link.Hostname] = true
		servers = append(servers, server{host: link.Hostname, ip: ip, profile: profile})
	}
	return servers, nil
}

func fetchBounded(ctx context.Context, client *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-reachability/1.0")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid or oversized response")
	}
	return data, nil
}

func sameHTTPSOrigin(a, b *url.URL) bool {
	return a.Scheme == "https" && b.Scheme == "https" &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		(b.Port() == "" || b.Port() == "443") && b.User == nil
}

// The regional index supplies ranking hints. The live receipt supplies evidence.
func readHints(path string) map[netip.Prefix]uint32 {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	hints := map[netip.Prefix]uint32{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		text, origins, _ := strings.Cut(line, "#")
		p, err := netip.ParsePrefix(strings.TrimSpace(text))
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			continue
		}
		var asn uint32
		if !strings.Contains(origins, ",") {
			token, _, _ := strings.Cut(strings.TrimSpace(origins), "[")
			asn, _ = bgpindex.ParseASNToken(token)
		}
		if prior, exists := hints[p]; exists && prior != asn {
			asn = 0
		}
		hints[p] = asn
	}
	if scan.Err() != nil {
		return nil
	}
	return hints
}

func selectPool(servers []server, hints map[netip.Prefix]uint32, limit int) []server {
	type candidate struct {
		server
		group string
		known bool
	}
	sort.SliceStable(servers, func(i, j int) bool { return servers[i].score > servers[j].score })
	hosts, ips := map[string]bool{}, map[string]bool{}
	var candidates []candidate
	for _, relay := range servers {
		if hosts[relay.host] || ips[relay.ip] {
			continue
		}
		hosts[relay.host], ips[relay.ip] = true, true
		ip := netip.MustParseAddr(relay.ip)
		group := netip.PrefixFrom(ip, 16).Masked().String()
		var asn uint32
		for bits := 32; bits >= 0; bits-- {
			var found bool
			asn, found = hints[netip.PrefixFrom(ip, bits).Masked()]
			if found {
				break
			}
		}
		if asn != 0 {
			group = strconv.FormatUint(uint64(asn), 10)
		}
		candidates = append(candidates, candidate{relay, group, asn != 0})
	}
	var pool []server
	seen := map[string]int{}
	for len(candidates) > 0 && len(pool) < limit {
		best := 0
		for i, c := range candidates {
			b := candidates[best]
			if seen[c.group] < seen[b.group] || (seen[c.group] == seen[b.group] && c.known && !b.known) {
				best = i
			}
		}
		pick := candidates[best]
		pool = append(pool, pick.server)
		seen[pick.group]++
		candidates = append(candidates[:best], candidates[best+1:]...)
	}
	return pool
}
