package vpn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	vpnRepo              = "SpeedeMiner/Geoip-ru-server"
	vpnobratnoURL        = "https://vpnobratno.info/russia_server_list.html"
	vpngateURL           = "https://www.vpngate.net/api/iphone/"
	vpnControlURL        = "https://example.com/"
	maxProfileBytes      = 64000
	maxVPNobratnoBytes   = 2_000_000
	maxVPNGateCSVBytes   = 8_000_000
	maxVPNGateB64Bytes   = 86000
	vpnTunDevice         = "tun0"
	vpnTapDevice         = "tap0"
	vpnOpenVPNMark       = 65
	vpnCollectionBudget  = 300 * time.Second
	vpnTunnelReadyBudget = 12 * time.Second
	vpnRoutePollInterval = 250 * time.Millisecond
)

var (
	vpnMetadataEndpoints = []string{
		"https://ipwho.is/",
		"https://ipapi.co/json/",
		"https://ipinfo.io/json",
	}

	vpnSnapshotFiles = []struct {
		name string
		cap  int64
	}{
		{"geoip_RU_v41_release_manifest.json", maxManifestBytes},
		{"geoip_RU.dat", maxDATBytes},
		{"geoip_RU.dat.sha256sum", maxSidecarBytes},
	}

	vpnCiphers = map[string]bool{
		"AES-128-CBC": true,
		"AES-192-CBC": true,
		"AES-256-CBC": true,
		"AES-128-GCM": true,
		"AES-256-GCM": true,
	}

	vpnDigests = map[string]bool{
		"SHA1":   true,
		"SHA256": true,
		"SHA384": true,
		"SHA512": true,
	}

	vpnAnchorHrefRe  = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	vpnProfilePathRe = regexp.MustCompile(`^/servers/(vpn[0-9]+\.opengw\.net)/(vpn[0-9]+\.opengw\.net)_(ip|ddns)_(udp|tcp)\.ovpn$`)
	vpnInlineTagRe   = regexp.MustCompile(`^<([a-z0-9-]+)>$`)
	vpnPortDigitsRe  = regexp.MustCompile(`^[0-9]{1,5}$`)
	vpnPEMCertRe     = regexp.MustCompile(`-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----`)
	vpnPEMChainRe    = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----(?:\n+-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----)*$`)
	vpnStaticKeyRe   = regexp.MustCompile(`^[0-9a-fA-F]{512}$`)
	vpnX509NameRe    = regexp.MustCompile(`^[A-Za-z0-9_.:,=/+ -]{1,200}$`)
	vpnServerNameRe  = regexp.MustCompile(`^vpn[0-9]+(?:\.opengw\.net)?$`)
	vpnEmptyArrayRe  = regexp.MustCompile(`^[ \t\r\n]*\[[ \t\r\n]*\][ \t\r\n]*$`)
)

// ErrAbortRun signals an unrecoverable namespace/firewall/process isolation error.
var ErrAbortRun = errors.New("abort vpn run")

// ProfileLink represents a sanitized same-origin OpenVPN profile link from vpnobratno.
type ProfileLink struct {
	Host      string
	Mode      string
	Transport string
	URL       string
}

// ProfileParseOptions configures OpenVPN profile validation and endpoint binding.
type ProfileParseOptions struct {
	ListingIP    string
	Hostname     string
	Mode         string
	Transport    string
	ResolvedDDNS string
	ResolveIPv4  func(ctx context.Context, host string) ([]string, error)
}

// ParsedProfile holds the validated relay endpoint and hardened OpenVPN config.
type ParsedProfile struct {
	Address string
	Port    int
	Proto   string
	Config  string
}

// PreparedProfile is a bounded, serializable profile entry stored only inside workDir/measure.json.
type PreparedProfile struct {
	Catalog      string `json:"catalog"`
	Profile      string `json:"profile"`
	ListingIP    string `json:"listing_ip,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	ServerName   string `json:"server_name,omitempty"`
	Mode         string `json:"mode,omitempty"`
	Transport    string `json:"transport,omitempty"`
	ResolvedDDNS string `json:"resolved_ddns,omitempty"`
}

// PreparedMeasurePlan is persisted to workDir/measure.json by prepare and consumed by measure.
type PreparedMeasurePlan struct {
	ReleaseCommit    string            `json:"release_commit"`
	ManifestSHA256   string            `json:"manifest_sha256"`
	PreferredCatalog string            `json:"preferred_catalog"`
	MaxAttempts      int               `json:"max_attempts"`
	Profiles         []PreparedProfile `json:"profiles"`
}

// OpenVPNProcess abstracts a running OpenVPN child process for testing and production.
type OpenVPNProcess interface {
	Exited() bool
	Stop() error
}

// VPNGateDeps holds injectable dependencies for RunVPNGatePrepareWithDeps and RunVPNGateMeasureWithDeps.
type VPNGateDeps struct {
	Getenv          func(string) string
	Fetch           func(ctx context.Context, rawURL string, capBytes int64, timeout time.Duration, method string) ([]byte, error)
	CurrentRelease  func(ctx context.Context) (string, error)
	DiscoverCatalog func(ctx context.Context, source string, maximum int) ([]PreparedProfile, error)
	AssertIsolated  func() error
	RunCmd          func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	StartOpenVPN    func(ctx context.Context, workDir string, logWriter io.Writer) (OpenVPNProcess, error)
	MeasureDeps     *ExactMeasureDeps
	Now             func() time.Time
	PollInterval    time.Duration
	TunnelReadyWait time.Duration
}

// ExtractProfileLinks extracts up to 24 same-origin vpnobratno profile links
// ordered round-robin by host and variant priority (ip/udp, ddns/udp, ip/tcp, ddns/tcp).
func ExtractProfileLinks(htmlText string) []ProfileLink {
	base, _ := url.Parse(vpnobratnoURL)
	matches := vpnAnchorHrefRe.FindAllStringSubmatch(htmlText, -1)

	type variantKey struct {
		mode  string
		proto string
	}
	priority := []variantKey{
		{"ip", "udp"},
		{"ddns", "udp"},
		{"ip", "tcp"},
		{"ddns", "tcp"},
	}

	hostOrder := make([]string, 0)
	byHost := make(map[string]map[variantKey]string)
	for _, m := range matches {
		href := m[1]
		if href == "" {
			href = m[2]
		}
		if href == "" {
			href = m[3]
		}
		u, err := base.Parse(href)
		if err != nil {
			continue
		}
		if u.Scheme != "https" || u.Host != "vpnobratno.info" || u.RawQuery != "" || u.Fragment != "" {
			continue
		}
		pm := vpnProfilePathRe.FindStringSubmatch(u.Path)
		if pm == nil || pm[1] != pm[2] {
			continue
		}
		host, mode, proto := pm[1], pm[3], pm[4]
		if _, ok := byHost[host]; !ok {
			hostOrder = append(hostOrder, host)
			byHost[host] = make(map[variantKey]string)
		}
		byHost[host][variantKey{mode, proto}] = u.String()
	}

	orderedByHost := make([][]variantKey, len(hostOrder))
	for i, h := range hostOrder {
		var list []variantKey
		for _, k := range priority {
			if _, ok := byHost[h][k]; ok {
				list = append(list, k)
			}
		}
		orderedByHost[i] = list
	}

	out := make([]ProfileLink, 0, 24)
	for j := 0; j < 4 && len(out) < 24; j++ {
		for i, h := range hostOrder {
			if j < len(orderedByHost[i]) {
				k := orderedByHost[i][j]
				out = append(out, ProfileLink{
					Host:      h,
					Mode:      k.mode,
					Transport: k.proto,
					URL:       byHost[h][k],
				})
				if len(out) == 24 {
					break
				}
			}
		}
	}
	return out
}

// splitShlexLine splits an OpenVPN directive line with POSIX-style quoting and # comments.
func splitShlexLine(line string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	inToken := false
	var quote rune
	escaped := false

	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if quote != 0 {
			if quote == '"' && r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
			continue
		}
		switch r {
		case '\\':
			escaped = true
			inToken = true
		case '\'', '"':
			quote = r
			inToken = true
		case '#':
			if inToken {
				fields = append(fields, cur.String())
			}
			return fields, nil
		case ' ', '\t', '\r', '\n':
			if inToken {
				fields = append(fields, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("unterminated quote or escape in OpenVPN directive")
	}
	if inToken {
		fields = append(fields, cur.String())
	}
	return fields, nil
}

func defaultResolveIPv4(ctx context.Context, host string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, ia := range addrs {
		if addr, ok := netip.AddrFromSlice(ia.IP); ok {
			addr = addr.Unmap()
			if addr.Is4() {
				out = append(out, addr.String())
			}
		}
	}
	return out, nil
}

// ParseOpenVPNProfile validates untrusted OpenVPN profile text and reconstructs
// a minimal hardened client config, mirroring v41_vpn_gate.py parse_profile.
func ParseOpenVPNProfile(ctx context.Context, config string, opts ProfileParseOptions) (ParsedProfile, error) {
	if len(config) == 0 || len(config) > maxProfileBytes {
		return ParsedProfile{}, fmt.Errorf("profile exceeds byte limit")
	}

	supportedKeys := map[string]bool{
		"remote":           true,
		"proto":            true,
		"cipher":           true,
		"auth":             true,
		"key-direction":    true,
		"verify-x509-name": true,
		"tls-auth":         true,
		"tls-crypt":        true,
		"tls-crypt-v2":     true,
	}

	options := make(map[string][]string)
	blocks := make(map[string][]string)
	inline := ""

	rawLines := strings.Split(strings.ReplaceAll(config, "\r\n", "\n"), "\n")
	for _, rawLine := range rawLines {
		line := strings.TrimSpace(rawLine)
		if inline != "" {
			if strings.ToLower(line) == "</"+inline+">" {
				inline = ""
			} else if strings.HasPrefix(line, "<") {
				return ParsedProfile{}, fmt.Errorf("unexpected nested inline tag")
			} else if _, keep := blocks[inline]; keep {
				blocks[inline] = append(blocks[inline], line)
			}
			continue
		}
		if m := vpnInlineTagRe.FindStringSubmatch(strings.ToLower(line)); m != nil {
			inline = m[1]
			if inline == "ca" || inline == "tls-auth" || inline == "tls-crypt" {
				if _, dup := blocks[inline]; dup {
					return ParsedProfile{}, fmt.Errorf("duplicate inline material")
				}
				blocks[inline] = []string{}
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields, err := splitShlexLine(line)
		if err != nil {
			return ParsedProfile{}, err
		}
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		if supportedKeys[key] {
			if _, dup := options[key]; dup {
				return ParsedProfile{}, fmt.Errorf("duplicate supported profile directive %q", key)
			}
			options[key] = fields[1:]
		}
	}
	if inline != "" {
		return ParsedProfile{}, fmt.Errorf("unterminated inline material")
	}

	remote := options["remote"]
	protocol := options["proto"]
	if len(remote) != 2 || len(protocol) != 1 {
		return ParsedProfile{}, fmt.Errorf("expected one remote host/port and protocol")
	}
	if !vpnPortDigitsRe.MatchString(remote[1]) {
		return ParsedProfile{}, fmt.Errorf("invalid OpenVPN port")
	}
	port, err := strconv.Atoi(remote[1])
	if err != nil || port < 1 || port > 65535 {
		return ParsedProfile{}, fmt.Errorf("invalid OpenVPN port")
	}

	var proto string
	switch strings.ToLower(protocol[0]) {
	case "udp", "udp4":
		proto = "udp"
	case "tcp", "tcp4", "tcp-client", "tcp4-client":
		proto = "tcp"
	default:
		return ParsedProfile{}, fmt.Errorf("unsupported OpenVPN protocol")
	}
	if opts.Transport != "" && proto != opts.Transport {
		return ParsedProfile{}, fmt.Errorf("mismatched OpenVPN protocol")
	}

	var address netip.Addr
	switch {
	case opts.ListingIP != "":
		address, err = ParsePublicIPv4(opts.ListingIP)
		if err != nil {
			return ParsedProfile{}, err
		}
	case opts.Mode == "ip":
		address, err = ParsePublicIPv4(remote[0])
		if err != nil {
			return ParsedProfile{}, err
		}
	case opts.Mode == "ddns" && opts.Hostname != "" && opts.Hostname == strings.ToLower(strings.TrimRight(remote[0], ".")):
		if opts.ResolvedDDNS != "" {
			address, err = ParsePublicIPv4(opts.ResolvedDDNS)
			if err != nil {
				return ParsedProfile{}, err
			}
		} else {
			resolver := opts.ResolveIPv4
			if resolver == nil {
				resolver = defaultResolveIPv4
			}
			ips, rerr := resolver(ctx, opts.Hostname)
			if rerr != nil {
				return ParsedProfile{}, rerr
			}
			var pub []netip.Addr
			for _, ipStr := range ips {
				if a, perr := ParsePublicIPv4(ipStr); perr == nil {
					pub = append(pub, a)
				}
			}
			if len(pub) == 0 {
				return ParsedProfile{}, fmt.Errorf("no public DDNS answer")
			}
			sort.Slice(pub, func(i, j int) bool { return pub[i].Compare(pub[j]) < 0 })
			address = pub[0]
		}
	default:
		return ParsedProfile{}, fmt.Errorf("OpenVPN hostname does not match listing")
	}

	caLines, ok := blocks["ca"]
	if !ok {
		return ParsedProfile{}, fmt.Errorf("missing inline CA")
	}
	ca := strings.TrimSpace(strings.Join(caLines, "\n"))
	if !vpnPEMChainRe.MatchString(ca) {
		return ParsedProfile{}, fmt.Errorf("invalid inline CA syntax")
	}
	for _, pem := range vpnPEMCertRe.FindAllString(ca, -1) {
		pLines := strings.Split(pem, "\n")
		b64 := strings.Join(pLines[1:len(pLines)-1], "")
		der, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(der) == 0 || der[0] != 0x30 {
			return ParsedProfile{}, fmt.Errorf("invalid certificate encoding")
		}
	}

	_, hasCryptV2 := options["tls-crypt-v2"]
	_, hasAuthBlock := blocks["tls-auth"]
	_, hasCryptBlock := blocks["tls-crypt"]
	if hasCryptV2 || (hasAuthBlock && hasCryptBlock) {
		return ParsedProfile{}, fmt.Errorf("unsupported inline key setup")
	}
	for _, key := range []string{"tls-auth", "tls-crypt"} {
		if optArgs, exists := options[key]; exists {
			_, inBlocks := blocks[key]
			validInline := len(optArgs) == 1 && optArgs[0] == "[inline]" ||
				(len(optArgs) == 2 && optArgs[0] == "[inline]" && (optArgs[1] == "0" || optArgs[1] == "1"))
			if !inBlocks || !validInline {
				return ParsedProfile{}, fmt.Errorf("external TLS key is not allowed")
			}
		}
		if keyLines, inBlocks := blocks[key]; inBlocks {
			if len(keyLines) < 3 ||
				keyLines[0] != "-----BEGIN OpenVPN Static key V1-----" ||
				keyLines[len(keyLines)-1] != "-----END OpenVPN Static key V1-----" ||
				!vpnStaticKeyRe.MatchString(strings.Join(keyLines[1:len(keyLines)-1], "")) {
				return ParsedProfile{}, fmt.Errorf("invalid inline OpenVPN static key")
			}
		}
	}

	x509Name := options["verify-x509-name"]
	if len(x509Name) > 0 {
		if len(x509Name) > 2 || !vpnX509NameRe.MatchString(x509Name[0]) ||
			(len(x509Name) == 2 && x509Name[1] != "name" && x509Name[1] != "subject") {
			return ParsedProfile{}, fmt.Errorf("invalid certificate identity")
		}
	}

	cipher := options["cipher"]
	if len(cipher) == 0 {
		cipher = []string{"AES-128-CBC"}
	}
	auth := options["auth"]
	if len(auth) == 0 {
		auth = []string{"SHA1"}
	}
	direction := options["key-direction"]
	if len(direction) == 0 {
		if ta, ok := options["tls-auth"]; ok && len(ta) > 1 {
			direction = ta[1:]
		} else {
			direction = []string{"1"}
		}
	}
	if len(cipher) != 1 || !vpnCiphers[cipher[0]] || len(auth) != 1 || !vpnDigests[auth[0]] {
		return ParsedProfile{}, fmt.Errorf("unsupported OpenVPN cipher or digest")
	}
	if len(direction) != 1 || (direction[0] != "0" && direction[0] != "1") {
		return ParsedProfile{}, fmt.Errorf("invalid OpenVPN key direction")
	}

	protoLine := "udp4"
	if proto == "tcp" {
		protoLine = "tcp4-client"
	}
	outLines := []string{
		"client",
		"dev " + vpnTunDevice,
		"proto " + protoLine,
		fmt.Sprintf("remote %s %d", address.String(), port),
		"nobind",
		"auth-user-pass auth.txt",
		"auth-nocache",
		"remote-cert-tls server",
		"tls-version-min 1.2",
		"allow-compression no",
		"route-nopull",
		"redirect-gateway def1",
		"disable-dco",
		fmt.Sprintf("mark %d", vpnOpenVPNMark),
		"connect-retry-max 1",
		"verb 3",
		"data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC",
		"data-ciphers-fallback " + cipher[0],
		"auth " + auth[0],
		"<ca>",
		ca,
		"</ca>",
	}
	if len(x509Name) > 0 {
		line := fmt.Sprintf(`verify-x509-name "%s"`, x509Name[0])
		if len(x509Name) == 2 {
			line += " " + x509Name[1]
		}
		outLines = append(outLines, line)
	}
	for _, key := range []string{"tls-auth", "tls-crypt"} {
		if keyLines, ok := blocks[key]; ok {
			if key == "tls-auth" {
				outLines = append(outLines, "key-direction "+direction[0])
			}
			outLines = append(outLines, "<"+key+">")
			outLines = append(outLines, keyLines...)
			outLines = append(outLines, "</"+key+">")
		}
	}
	return ParsedProfile{
		Address: address.String(),
		Port:    port,
		Proto:   proto,
		Config:  strings.Join(outLines, "\n") + "\n",
	}, nil
}

func parsePreparedProfileEndpoint(ctx context.Context, p PreparedProfile) (ParsedProfile, error) {
	return ParseOpenVPNProfile(ctx, p.Profile, ProfileParseOptions{
		ListingIP:    p.ListingIP,
		Hostname:     p.Hostname,
		Mode:         p.Mode,
		Transport:    p.Transport,
		ResolvedDDNS: p.ResolvedDDNS,
	})
}

func defaultVPNFetch(ctx context.Context, rawURL string, capBytes int64, timeout time.Duration, method string) ([]byte, error) {
	if method == "" {
		method = http.MethodGet
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, // No environment proxy
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GeoIP-v41-exact-probe")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("non-200 HTTPS response (%d)", resp.StatusCode)
	}
	if method == http.MethodHead {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > capBytes {
		return nil, fmt.Errorf("HTTPS resource exceeds byte limit")
	}
	return body, nil
}

// DiscoverProfiles fetches and validates up to maximum OpenVPN profiles from one catalog.
func DiscoverProfiles(
	ctx context.Context,
	source string,
	maximum int,
	fetchFn func(ctx context.Context, rawURL string, capBytes int64, timeout time.Duration, method string) ([]byte, error),
) ([]PreparedProfile, error) {
	if fetchFn == nil {
		fetchFn = defaultVPNFetch
	}
	if source == "vpnobratno" {
		raw, err := fetchFn(ctx, vpnobratnoURL, maxVPNobratnoBytes, 8*time.Second, http.MethodGet)
		if err != nil {
			return nil, err
		}
		links := ExtractProfileLinks(string(raw))
		out := make([]PreparedProfile, 0, maximum)
		for _, link := range links {
			profBytes, err := fetchFn(ctx, link.URL, maxProfileBytes, 8*time.Second, http.MethodGet)
			if err != nil {
				continue
			}
			cand := PreparedProfile{
				Profile:   string(profBytes),
				Hostname:  link.Host,
				Mode:      link.Mode,
				Transport: link.Transport,
			}
			parsed, err := ParseOpenVPNProfile(ctx, cand.Profile, ProfileParseOptions{
				Hostname:  link.Host,
				Mode:      link.Mode,
				Transport: link.Transport,
			})
			if err != nil {
				continue
			}
			if link.Mode == "ddns" {
				cand.ResolvedDDNS = parsed.Address
			}
			out = append(out, cand)
			if len(out) >= maximum {
				break
			}
		}
		return out, nil
	}

	raw, err := fetchFn(ctx, vpngateURL, maxVPNGateCSVBytes, 8*time.Second, http.MethodGet)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	headerIdx := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "#HostName,") {
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		return nil, fmt.Errorf("invalid VPN Gate CSV")
	}
	lines[headerIdx] = strings.TrimPrefix(lines[headerIdx], "#")
	r := csv.NewReader(strings.NewReader(strings.Join(lines[headerIdx:], "\n")))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("parse VPN Gate CSV header: %w", err)
	}
	colIdx := make(map[string]int, len(header))
	for i, name := range header {
		colIdx[name] = i
	}
	getCol := func(row []string, name string) string {
		if idx, ok := colIdx[name]; ok && idx < len(row) {
			return row[idx]
		}
		return ""
	}

	seen := make(map[string]struct{})
	out := make([]PreparedProfile, 0, maximum)
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			continue
		}
		if getCol(row, "CountryShort") != "RU" {
			continue
		}
		address := getCol(row, "IP")
		if _, dup := seen[address]; dup {
			continue
		}
		if _, err := ParsePublicIPv4(address); err != nil {
			continue
		}
		encoded := getCol(row, "OpenVPN_ConfigData_Base64")
		if len(encoded) == 0 || len(encoded) > maxVPNGateB64Bytes {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			continue
		}
		cfg := string(decoded)
		if _, err := ParseOpenVPNProfile(ctx, cfg, ProfileParseOptions{ListingIP: address}); err != nil {
			continue
		}
		seen[address] = struct{}{}
		cand := PreparedProfile{
			Profile:   cfg,
			ListingIP: address,
		}
		host := strings.ToLower(getCol(row, "HostName"))
		if vpnServerNameRe.MatchString(host) {
			if strings.Contains(host, ".") {
				cand.ServerName = host
			} else {
				cand.ServerName = host + ".opengw.net"
			}
		}
		out = append(out, cand)
		if len(out) >= maximum {
			break
		}
	}
	return out, nil
}

// DiscoverCombined alternates vpnobratno and vpngate catalogs and deduplicates by IP and host.
func DiscoverCombined(
	ctx context.Context,
	preferred string,
	maximum int,
	catalogFn func(ctx context.Context, source string, maximum int) ([]PreparedProfile, error),
) ([]PreparedProfile, error) {
	if (preferred != "vpnobratno" && preferred != "vpngate") || maximum < 1 || maximum > MaxAttempts {
		return nil, fmt.Errorf("invalid catalog or attempt budget")
	}
	other := "vpngate"
	if preferred == "vpngate" {
		other = "vpnobratno"
	}
	order := []string{preferred, other}

	queues := make(map[string][]PreparedProfile, 2)
	for _, name := range order {
		items, err := catalogFn(ctx, name, maximum)
		if err == nil && len(items) > 0 {
			queues[name] = items
		}
	}

	seenIPs := make(map[string]struct{})
	seenHosts := make(map[string]struct{})
	out := make([]PreparedProfile, 0, maximum)

	for len(queues) > 0 && len(out) < maximum {
		for _, name := range order {
			q, ok := queues[name]
			if !ok || len(q) == 0 {
				delete(queues, name)
				continue
			}
			prof := q[0]
			if len(q) == 1 {
				delete(queues, name)
			} else {
				queues[name] = q[1:]
			}
			parsed, err := parsePreparedProfileEndpoint(ctx, prof)
			if err != nil {
				continue
			}
			host := prof.Hostname
			if host == "" {
				host = prof.ServerName
			}
			_, dupIP := seenIPs[parsed.Address]
			dupHost := false
			if host != "" {
				_, dupHost = seenHosts[host]
			}
			seenIPs[parsed.Address] = struct{}{}
			if host != "" {
				seenHosts[host] = struct{}{}
			}
			if dupIP || dupHost {
				continue
			}
			prof.Catalog = name
			out = append(out, prof)
			if len(out) == maximum {
				break
			}
		}
	}
	return out, nil
}

// ParseMetadataIdentity extracts (ipv4, asn, country) from a public IP metadata JSON payload.
func ParseMetadataIdentity(raw []byte) (string, uint32, string, error) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		return "", 0, "", fmt.Errorf("invalid metadata JSON")
	}
	if s, ok := payload["success"].(bool); ok && !s {
		return "", 0, "", fmt.Errorf("metadata response indicated failure")
	}
	ipStr, _ := payload["ip"].(string)
	addr, err := ParsePublicIPv4(ipStr)
	if err != nil {
		return "", 0, "", err
	}
	country, _ := payload["country_code"].(string)
	if country == "" {
		country, _ = payload["country"].(string)
	}
	if !countryCodeRe.MatchString(country) {
		return "", 0, "", fmt.Errorf("missing or invalid country")
	}
	var rawASN any
	if conn, ok := payload["connection"].(map[string]any); ok && conn != nil {
		rawASN = conn["asn"]
	}
	if rawASN == nil || rawASN == "" {
		rawASN = payload["asn"]
	}
	if rawASN == nil || rawASN == "" {
		rawASN = payload["org"]
	}
	var asnStr string
	switch v := rawASN.(type) {
	case string:
		asnStr = v
	case float64:
		if v > 0 && v == float64(uint64(v)) {
			asnStr = strconv.FormatUint(uint64(v), 10)
		}
	}
	asn, err := ParseASN(asnStr)
	if err != nil {
		return "", 0, "", fmt.Errorf("missing or invalid ASN: %w", err)
	}
	return addr.String(), asn, country, nil
}

// VerifyExitHTTP queries public exit metadata endpoints and the HTTPS control URL,
// requiring 2 agreeing RU sources with zero conflicts and HTTP 200 on control HEAD.
func VerifyExitHTTP(
	ctx context.Context,
	fetchFn func(ctx context.Context, rawURL string, capBytes int64, timeout time.Duration, method string) ([]byte, error),
	nowFn func() time.Time,
) (ExitIdentity, error) {
	if fetchFn == nil {
		fetchFn = defaultVPNFetch
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	type idKey struct {
		ip      string
		asn     uint32
		country string
	}
	votes := make(map[idKey]map[string]struct{})
	for _, endpoint := range vpnMetadataEndpoints {
		body, err := fetchFn(ctx, endpoint, 8192, 8*time.Second, http.MethodGet)
		if err != nil {
			continue
		}
		ip, asn, country, err := ParseMetadataIdentity(body)
		if err != nil {
			continue
		}
		key := idKey{ip: ip, asn: asn, country: country}
		if len(votes) > 0 {
			if _, ok := votes[key]; !ok {
				return ExitIdentity{}, fmt.Errorf("conflicting exit metadata")
			}
		}
		if votes[key] == nil {
			votes[key] = make(map[string]struct{})
		}
		votes[key][endpoint] = struct{}{}
		if len(votes[key]) == 2 && country == DefaultExpectedCountry {
			if _, err := fetchFn(ctx, vpnControlURL, 0, 8*time.Second, http.MethodHead); err != nil {
				return ExitIdentity{}, fmt.Errorf("control HTTPS check failed: %w", err)
			}
			sources := make([]string, 0, len(votes[key]))
			for src := range votes[key] {
				sources = append(sources, src)
			}
			sort.Strings(sources)
			return ExitIdentity{
				IPv4:            ip,
				ASN:             asn,
				Country:         country,
				HTTPSStatus:     http.StatusOK,
				AgreeingSources: 2,
				MetadataSources: sources,
				CheckedAt:       nowFn().UTC().Format(time.RFC3339),
			}, nil
		}
	}
	return ExitIdentity{}, fmt.Errorf("no metadata agreement on RU IPv4 and ASN")
}

func defaultCurrentRelease(ctx context.Context) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "git", "ls-remote", "--exit-code",
		"https://github.com/"+vpnRepo+".git", "refs/heads/release")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("could not verify current release commit: %w", err)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	if len(parts) != 2 || parts[1] != "refs/heads/release" || !sha40Re.MatchString(parts[0]) {
		return "", fmt.Errorf("could not verify current release commit")
	}
	return parts[0], nil
}

func defaultRunCmd(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.Output()
}

type osOpenVPNProcess struct {
	cmd  *exec.Cmd
	done chan error
}

func (p *osOpenVPNProcess) Exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *osOpenVPNProcess) Stop() error {
	if p.cmd.Process == nil {
		return nil
	}
	select {
	case <-p.done:
		return nil
	default:
	}
	_ = p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
		return nil
	case <-time.After(4 * time.Second):
	}
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(3 * time.Second):
		return fmt.Errorf("OpenVPN process did not exit after kill")
	}
}

func defaultStartOpenVPN(_ context.Context, workDir string, logWriter io.Writer) (OpenVPNProcess, error) {
	cmd := exec.Command("openvpn", "--config", "client.ovpn")
	cmd.Dir = workDir
	cmd.Stdout = logWriter
	cmd.Stderr = logWriter
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	return &osOpenVPNProcess{cmd: cmd, done: done}, nil
}

func diagnosticReport(fields map[string]any) map[string]any {
	doc := map[string]any{
		"schema":                      2,
		"classification":              "PUBLIC_DIAGNOSTIC_ONLY",
		"attested":                    false,
		"eligible_for_signed_quorum":  false,
		"routing_verdict":             "UNKNOWN",
		"status":                      "SKIPPED",
		"target_exit_asns":            TargetExitASNs,
		"distinct_reported_exit_asns": []uint32{},
		"attempts":                    []any{},
		"targets":                     []any{},
	}
	for k, v := range fields {
		doc[k] = v
	}
	return doc
}

func normalizeVPNGateDeps(deps *VPNGateDeps) VPNGateDeps {
	var d VPNGateDeps
	if deps != nil {
		d = *deps
	}
	if d.Getenv == nil {
		d.Getenv = os.Getenv
	}
	if d.Fetch == nil {
		d.Fetch = defaultVPNFetch
	}
	if d.CurrentRelease == nil {
		d.CurrentRelease = defaultCurrentRelease
	}
	if d.DiscoverCatalog == nil {
		fetchFn := d.Fetch
		d.DiscoverCatalog = func(ctx context.Context, source string, maximum int) ([]PreparedProfile, error) {
			return DiscoverProfiles(ctx, source, maximum, fetchFn)
		}
	}
	if d.AssertIsolated == nil {
		getenv := d.Getenv
		d.AssertIsolated = func() error { return assertIsolatedNetns(getenv) }
	}
	if d.RunCmd == nil {
		d.RunCmd = defaultRunCmd
	}
	if d.StartOpenVPN == nil {
		d.StartOpenVPN = defaultStartOpenVPN
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.PollInterval <= 0 {
		d.PollInterval = vpnRoutePollInterval
	}
	if d.TunnelReadyWait <= 0 {
		d.TunnelReadyWait = vpnTunnelReadyBudget
	}
	return d
}

// RunVPNGatePrepareWithDeps implements the full v41_vpn_gate.py prepare stage.
func RunVPNGatePrepareWithDeps(ctx context.Context, workDir, reportPath string, deps *VPNGateDeps) error {
	d := normalizeVPNGateDeps(deps)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}

	report := diagnosticReport(map[string]any{"reason": "NO_APPROVED_TARGETS"})
	if err := writeVPNReportJSON(reportPath, report); err != nil {
		return err
	}
	// Never reuse a previously prepared plan if this run skips or fails.
	_ = os.Remove(filepath.Join(workDir, "measure.json"))

	markPrepareErr := func(err error) error {
		report["status"] = "UNKNOWN"
		report["reason"] = "PREPARE_ERROR"
		report["prepare_error"] = errorCategory(err)
		_ = writeVPNReportJSON(reportPath, report)
		return err
	}

	inventoryRaw := []byte(d.Getenv("V42_APPROVED_PROBE_TARGETS"))
	if len(inventoryRaw) > MaxExactTargetsJSONBytes {
		return markPrepareErr(fmt.Errorf("approved service inventory oversized"))
	}
	if len(bytes.TrimSpace(inventoryRaw)) == 0 || vpnEmptyArrayRe.Match(inventoryRaw) {
		return nil
	}

	targetsRaw := []byte(d.Getenv("V41_TARGETS_JSON"))
	if len(targetsRaw) > MaxExactTargetsJSONBytes {
		return markPrepareErr(fmt.Errorf("exact target JSON size must be 1-%d bytes", MaxExactTargetsJSONBytes))
	}
	if len(bytes.TrimSpace(targetsRaw)) == 0 || vpnEmptyArrayRe.Match(targetsRaw) {
		return nil
	}

	if err := os.WriteFile(filepath.Join(workDir, "targets.json"), targetsRaw, 0o600); err != nil {
		return markPrepareErr(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "approved.json"), inventoryRaw, 0o600); err != nil {
		return markPrepareErr(err)
	}

	targets, err := ParseExactTargetsJSON(targetsRaw)
	if err != nil {
		return markPrepareErr(err)
	}
	approved, err := ParseExactTargetsJSON(inventoryRaw)
	if err != nil {
		return markPrepareErr(err)
	}
	if _, err := AuthorizeExactTargets(targets, approved); err != nil {
		report["reason"] = "TARGETS_NOT_AUTHORIZED"
		return writeVPNReportJSON(reportPath, report)
	}

	sha := d.Getenv("V41_RELEASE_COMMIT")
	if !sha40Re.MatchString(sha) {
		return markPrepareErr(fmt.Errorf("expected a full 40-char lowercase release_commit pin"))
	}
	checksum := d.Getenv("V41_MANIFEST_SHA256")
	if !sha64Re.MatchString(checksum) {
		return markPrepareErr(fmt.Errorf("expected a full 64-char lowercase manifest_sha256 pin"))
	}
	source := d.Getenv("V41_PROFILE_SOURCE")
	if source != "vpnobratno" && source != "vpngate" {
		return markPrepareErr(fmt.Errorf("unsupported provider %q", source))
	}
	countStr := d.Getenv("V41_MAX_ATTEMPTS")
	count, err := strconv.Atoi(countStr)
	if err != nil || count < 1 || count > MaxAttempts || strconv.Itoa(count) != countStr {
		return markPrepareErr(fmt.Errorf("maximum connections outside 1-%d", MaxAttempts))
	}

	liveRelease, err := d.CurrentRelease(ctx)
	if err != nil {
		return markPrepareErr(err)
	}
	if liveRelease != sha {
		return markPrepareErr(fmt.Errorf("provided pin is not the current release"))
	}

	for _, f := range vpnSnapshotFiles {
		fileURL := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", vpnRepo, sha, f.name)
		data, err := d.Fetch(ctx, fileURL, f.cap, 15*time.Second, http.MethodGet)
		if err != nil {
			return markPrepareErr(fmt.Errorf("fetch %s: %w", f.name, err))
		}
		if err := os.WriteFile(filepath.Join(workDir, f.name), data, 0o600); err != nil {
			return markPrepareErr(err)
		}
	}

	pin, boundTargets, err := BindSnapshot(workDir, sha, checksum, targets)
	if err != nil {
		return markPrepareErr(err)
	}

	report = diagnosticReport(map[string]any{
		"snapshot": map[string]any{
			"release_commit":  pin.ReleaseSHA,
			"manifest_sha256": pin.ManifestSHA256,
			"dat_sha256":      pin.DatSHA256,
			"source_commit":   pin.SourceCommit,
		},
		"preferred_catalog": source,
		"status":            "UNKNOWN",
		"reason":            "NO_SUPPORTED_PROFILES",
		"max_attempts":      count,
		"targets":           boundTargets,
	})
	if err := writeVPNReportJSON(reportPath, report); err != nil {
		return err
	}

	profiles, err := DiscoverCombined(ctx, source, count, d.DiscoverCatalog)
	if err != nil {
		return markPrepareErr(err)
	}
	if len(profiles) == 0 {
		return nil
	}

	plan := PreparedMeasurePlan{
		ReleaseCommit:    sha,
		ManifestSHA256:   checksum,
		PreferredCatalog: source,
		MaxAttempts:      count,
		Profiles:         profiles,
	}
	planBytes, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return markPrepareErr(err)
	}
	planBytes = append(planBytes, '\n')
	tmpPlan := filepath.Join(workDir, "measure.json.tmp")
	if err := os.WriteFile(tmpPlan, planBytes, 0o600); err != nil {
		return markPrepareErr(err)
	}
	if err := os.Rename(tmpPlan, filepath.Join(workDir, "measure.json")); err != nil {
		return markPrepareErr(err)
	}

	report["reason"] = "PREPARED"
	return writeVPNReportJSON(reportPath, report)
}

func routeUsesTun(ctx context.Context, runCmd func(context.Context, []byte, string, ...string) ([]byte, error), ip string) (bool, error) {
	out, err := runCmd(ctx, nil, "ip", "-4", "-j", "route", "get", ip)
	if err != nil {
		return false, err
	}
	var routes []map[string]any
	if err := json.Unmarshal(out, &routes); err != nil {
		return false, err
	}
	if len(routes) != 1 {
		return false, nil
	}
	dev, _ := routes[0]["dev"].(string)
	return dev == vpnTunDevice, nil
}

func setupNamespaceFirewall(
	ctx context.Context,
	runCmd func(context.Context, []byte, string, ...string) ([]byte, error),
	relay string,
	port int,
	proto string,
) (restore func() error, err error) {
	before4, err := runCmd(ctx, nil, "iptables-save", "-t", "filter")
	if err != nil {
		return nil, fmt.Errorf("iptables-save: %w", err)
	}
	before6, err := runCmd(ctx, nil, "ip6tables-save", "-t", "filter")
	if err != nil {
		return nil, fmt.Errorf("ip6tables-save: %w", err)
	}

	acceptAll := []byte("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
	restore = func() error {
		var failures []string
		snap4 := before4
		if len(snap4) == 0 {
			snap4 = acceptAll
		}
		if _, rerr := runCmd(context.Background(), snap4, "iptables-restore"); rerr != nil {
			failures = append(failures, "iptables-restore")
		}
		snap6 := before6
		if len(snap6) == 0 {
			snap6 = acceptAll
		}
		if _, rerr := runCmd(context.Background(), snap6, "ip6tables-restore"); rerr != nil {
			failures = append(failures, "ip6tables-restore")
		}
		if len(failures) > 0 {
			return fmt.Errorf("%w: namespace firewall restoration failed (%s)", ErrAbortRun, strings.Join(failures, ","))
		}
		return nil
	}

	drop6 := []byte("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n")
	rules4 := []byte(fmt.Sprintf(
		"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n"+
			"-A INPUT -i lo -j ACCEPT\n-A OUTPUT -o lo -j ACCEPT\n"+
			"-A INPUT -i %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"+
			"-A OUTPUT -o %s -j ACCEPT\n"+
			"-A INPUT -i %s -s %s -p %s --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT\n"+
			"-A OUTPUT -o %s -d %s -p %s --dport %d -m mark --mark %d -j ACCEPT\nCOMMIT\n",
		vpnTunDevice, vpnTunDevice,
		vpnTapDevice, relay, proto, port,
		vpnTapDevice, relay, proto, port, vpnOpenVPNMark,
	))

	if _, err := runCmd(ctx, drop6, "ip6tables-restore"); err != nil {
		_ = restore()
		return nil, fmt.Errorf("ip6tables-restore: %w", err)
	}
	if _, err := runCmd(ctx, rules4, "iptables-restore"); err != nil {
		_ = restore()
		return nil, fmt.Errorf("iptables-restore: %w", err)
	}
	return restore, nil
}

// RunVPNGateMeasureWithDeps implements the full v41_vpn_gate.py measure stage,
// executing isolated tunnel attempts, pre/postflight exit checks, per-target route
// verification, and exact-target measurements.
func RunVPNGateMeasureWithDeps(ctx context.Context, workDir, reportPath string, deps *VPNGateDeps) error {
	d := normalizeVPNGateDeps(deps)
	if err := d.AssertIsolated(); err != nil {
		return err
	}

	planRaw, err := os.ReadFile(filepath.Join(workDir, "measure.json"))
	if err != nil {
		return fmt.Errorf("read measure.json: %w", err)
	}
	var plan PreparedMeasurePlan
	if err := DecodeStrictJSON(planRaw, &plan); err != nil {
		return fmt.Errorf("parse measure.json: %w", err)
	}
	targetsRaw, err := os.ReadFile(filepath.Join(workDir, "targets.json"))
	if err != nil {
		return fmt.Errorf("read targets.json: %w", err)
	}
	approvedRaw, err := os.ReadFile(filepath.Join(workDir, "approved.json"))
	if err != nil {
		return fmt.Errorf("read approved.json: %w", err)
	}
	targets, err := ParseExactTargetsJSON(targetsRaw)
	if err != nil {
		return err
	}
	approved, err := ParseExactTargetsJSON(approvedRaw)
	if err != nil {
		return err
	}
	if _, err := AuthorizeExactTargets(targets, approved); err != nil {
		return err
	}

	pin, boundTargets, err := BindSnapshot(workDir, plan.ReleaseCommit, plan.ManifestSHA256, targets)
	if err != nil {
		return err
	}

	if plan.MaxAttempts < 1 || plan.MaxAttempts > MaxAttempts || len(plan.Profiles) == 0 || len(plan.Profiles) > plan.MaxAttempts {
		return fmt.Errorf("invalid bounded profile list")
	}
	for _, p := range plan.Profiles {
		if p.Catalog != "vpnobratno" && p.Catalog != "vpngate" {
			return fmt.Errorf("invalid profile catalog %q", p.Catalog)
		}
	}

	attempts := make([]map[string]any, 0, len(plan.Profiles))
	report := diagnosticReport(map[string]any{
		"snapshot": map[string]any{
			"release_commit":  pin.ReleaseSHA,
			"manifest_sha256": pin.ManifestSHA256,
			"dat_sha256":      pin.DatSHA256,
			"source_commit":   pin.SourceCommit,
		},
		"preferred_catalog": plan.PreferredCatalog,
		"max_attempts":      plan.MaxAttempts,
		"status":            "UNKNOWN",
		"reason":            "COLLECTION_IN_PROGRESS",
		"targets":           boundTargets,
		"started_at":        d.Now().UTC().Format(time.RFC3339),
		"attempts":          attempts,
	})
	save := func() {
		report["attempts"] = attempts
		_ = writeVPNReportJSON(reportPath, report)
	}
	save()

	deadline := d.Now().Add(vpnCollectionBudget)
	seenIPs := make(map[string]struct{})
	seenASNs := make(map[uint32]struct{})
	reason := "CATALOG_EXHAUSTED"
	completedLoop := true

	for idx, prof := range plan.Profiles {
		if !d.Now().Before(deadline) {
			reason = "TIME_BUDGET_EXHAUSTED"
			completedLoop = false
			break
		}
		if ctx.Err() != nil {
			reason = "CONTEXT_CANCELED"
			completedLoop = false
			break
		}

		obsRows := make([]TargetObservation, len(boundTargets))
		for i, t := range boundTargets {
			obsRows[i] = NewTargetObservation(t)
		}
		attempt := map[string]any{
			"attempt":      idx + 1,
			"status":       "PROBE_ERROR",
			"openvpn":      []string{},
			"started_at":   d.Now().UTC().Format(time.RFC3339),
			"exit_ip":      nil,
			"reported_asn": nil,
			"provenance": map[string]any{
				"catalog":        prof.Catalog,
				"lineage":        "VPN_GATE_VOLUNTEER",
				"access_class":   "VPN_RELAY",
				"access_asn":     nil,
				"attested":       false,
				"classification": "PUBLIC_DIAGNOSTIC_ONLY",
			},
			"targets": obsRows,
		}
		attempts = append(attempts, attempt)
		save()

		verified, abortErr := runSingleMeasureAttempt(ctx, workDir, prof, boundTargets, approved, attempt, obsRows, seenIPs, seenASNs, d, save)

		if verified {
			pre, okPre := attempt["preflight"].(*ExitIdentity)
			post, okPost := attempt["postflight"].(*ExitIdentity)
			if okPre && okPost && SameExitIdentity(pre, post, DefaultExpectedCountry, DefaultMinExitAgreement) {
				_, dupIP := seenIPs[pre.IPv4]
				_, dupASN := seenASNs[pre.ASN]
				if !dupIP && !dupASN {
					seenIPs[pre.IPv4] = struct{}{}
					seenASNs[pre.ASN] = struct{}{}
					attempt["status"] = "VERIFIED"
				} else {
					attempt["status"] = "POSTFLIGHT_INCONCLUSIVE"
				}
			} else {
				attempt["status"] = "POSTFLIGHT_INCONCLUSIVE"
			}
		}

		attempt["finished_at"] = d.Now().UTC().Format(time.RFC3339)
		asns := make([]uint32, 0, len(seenASNs))
		for a := range seenASNs {
			asns = append(asns, a)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		report["distinct_reported_exit_asns"] = asns
		save()

		if abortErr != nil {
			return abortErr
		}
		if len(seenASNs) >= TargetExitASNs {
			reason = "TARGET_REACHED"
			completedLoop = false
			break
		}
	}

	if completedLoop && len(plan.Profiles) == plan.MaxAttempts {
		reason = "ATTEMPT_BUDGET_EXHAUSTED"
	}
	if len(seenASNs) >= TargetExitASNs {
		report["status"] = "COMPLETED"
	} else {
		report["status"] = "UNKNOWN"
	}
	report["reason"] = reason
	report["finished_at"] = d.Now().UTC().Format(time.RFC3339)
	save()
	return nil
}

func runSingleMeasureAttempt(
	ctx context.Context,
	workDir string,
	prof PreparedProfile,
	targets []ExactTarget,
	approved []ExactTarget,
	attempt map[string]any,
	obsRows []TargetObservation,
	seenIPs map[string]struct{},
	seenASNs map[uint32]struct{},
	d VPNGateDeps,
	save func(),
) (verified bool, abortErr error) {
	tempDir, err := os.MkdirTemp(workDir, "v41-openvpn-*")
	if err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}
	defer os.RemoveAll(tempDir)

	var logBuf bytes.Buffer
	defer func() {
		attempt["openvpn"] = SanitizeOpenVPNMarkers(logBuf.Bytes())
		save()
	}()

	parsed, err := parsePreparedProfileEndpoint(ctx, prof)
	if err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}
	if err := os.WriteFile(filepath.Join(tempDir, "client.ovpn"), []byte(parsed.Config), 0o600); err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}
	if err := os.WriteFile(filepath.Join(tempDir, "auth.txt"), []byte("vpn\nvpn\n"), 0o600); err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}

	restoreFW, err := setupNamespaceFirewall(ctx, d.RunCmd, parsed.Address, parsed.Port, parsed.Proto)
	if err != nil {
		attempt["error"] = errorCategory(err)
		if errors.Is(err, ErrAbortRun) {
			return false, err
		}
		return false, nil
	}
	defer func() {
		if rerr := restoreFW(); rerr != nil {
			abortErr = rerr
			verified = false
		}
	}()

	proc, err := d.StartOpenVPN(ctx, tempDir, &logBuf)
	if err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}
	defer func() {
		if serr := proc.Stop(); serr != nil {
			abortErr = fmt.Errorf("%w: OpenVPN cleanup failed: %v", ErrAbortRun, serr)
			verified = false
		}
	}()

	readyDeadline := d.Now().Add(d.TunnelReadyWait)
	for {
		viaTun, rerr := routeUsesTun(ctx, d.RunCmd, "1.1.1.1")
		if rerr == nil && viaTun {
			break
		}
		if proc.Exited() || !d.Now().Before(readyDeadline) || ctx.Err() != nil {
			attempt["error"] = "TunnelNotReady"
			return false, nil
		}
		time.Sleep(d.PollInterval)
	}

	// Preflight exit verification
	before, err := VerifyExitHTTP(ctx, d.Fetch, d.Now)
	if err != nil {
		attempt["error"] = errorCategory(err)
		return false, nil
	}
	if !SameExitIdentity(&before, &before, DefaultExpectedCountry, DefaultMinExitAgreement) {
		attempt["error"] = "InvalidExitPreflight"
		return false, nil
	}
	beforeCopy := before
	attempt["preflight"] = &beforeCopy
	attempt["postflight"] = nil
	attempt["status"] = "POSTFLIGHT_INCONCLUSIVE"
	attempt["exit_ip"] = before.IPv4
	attempt["reported_asn"] = before.ASN
	if _, dupIP := seenIPs[before.IPv4]; dupIP {
		attempt["status"] = "DUPLICATE_EXIT_IP"
		save()
		return false, nil
	}
	if _, dupASN := seenASNs[before.ASN]; dupASN {
		attempt["status"] = "DUPLICATE_REPORTED_ASN"
		save()
		return false, nil
	}
	save()

	allRoutesVerified := true
	for i, target := range targets {
		viaBefore, rerr := routeUsesTun(ctx, d.RunCmd, target.IP)
		if rerr == nil && viaBefore {
			row, merr := MeasureExact(ctx, target, MaxProbeTimeout, approved, d.MeasureDeps)
			if merr != nil {
				row = NewTargetObservation(target)
				row.TCP = "PROBE_ERROR"
				row.Errors["measure"] = errorCategory(merr)
			}
			viaAfter, raerr := routeUsesTun(ctx, d.RunCmd, target.IP)
			if raerr != nil || !viaAfter {
				allRoutesVerified = false
				row.Errors["route"] = "ROUTE_NOT_TUNNEL"
			}
			obsRows[i] = row
		} else {
			allRoutesVerified = false
			row := NewTargetObservation(target)
			row.TCP = "PROBE_ERROR"
			row.Errors["tcp"] = "ROUTE_NOT_TUNNEL"
			obsRows[i] = row
		}
		attempt["targets"] = obsRows
		save()
		if !allRoutesVerified {
			break
		}
	}

	seriesComplete := len(obsRows) == len(targets)
	if seriesComplete {
		for i, target := range targets {
			if !CompleteObservation(obsRows[i], target) {
				seriesComplete = false
				break
			}
		}
	}

	// Postflight exit verification while tunnel is still active
	attempt["status"] = "POSTFLIGHT_INCONCLUSIVE"
	after, postErr := VerifyExitHTTP(ctx, d.Fetch, d.Now)
	if postErr != nil {
		attempt["postflight_error"] = "CONTROL_OR_EXIT_UNVERIFIED"
		save()
		return false, nil
	}
	afterCopy := after
	attempt["postflight"] = &afterCopy
	verified = seriesComplete && allRoutesVerified && SameExitIdentity(&beforeCopy, &afterCopy, DefaultExpectedCountry, DefaultMinExitAgreement)
	if !verified {
		attempt["postflight_error"] = "EXIT_CHANGED_OR_SERIES_INCOMPLETE"
	}
	save()
	return verified, nil
}
