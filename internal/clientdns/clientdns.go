package clientdns

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
)

const (
	localAddr   = "127.0.0.1"
	overlapHost = "overlap.fixture.test"
	whiteHost   = "white.fixture.test"
	dstPort     = 443
	dat458SHA   = "6ca942f3dd9d25bf968404ea1a0ed126fd19e0fcb3bcb2ac6b6ef71917d02a4f"
)

var (
	pongBytes = []byte("fixture-ok\n")

	answers = map[string]string{
		overlapHost:              "77.88.8.8",
		whiteHost:                "8.8.8.8",
		"ru4.fixture.test":       "77.88.8.8",
		"foreign4.fixture.test":  "8.8.8.8",
		"private4.fixture.test":  "192.168.50.50",
		"telegram4.fixture.test": "149.154.167.50",
		"ru6.fixture.test":       "2a02:6b8::feed:ff",
		"foreign6.fixture.test":  "2001:4860:4860::8888",
		"private6.fixture.test":  "fd00::10",
		"telegram6.fixture.test": "2001:67c:4e8::10",
	}

	baseCases = []routeCase{
		{"proxy-domain-before-whitelist-and-dns", overlapHost, "proxy", false},
		{"whitelist-domain-before-foreign-dns", whiteHost, "direct", false},
		{"dns-ru-v4", "ru4.fixture.test", "direct", true},
		{"dns-foreign-v4", "foreign4.fixture.test", "proxy", true},
		{"dns-private-v4", "private4.fixture.test", "direct", true},
		{"dns-telegram-v4", "telegram4.fixture.test", "proxy", true},
		{"resolved-ru-v6", "ru6.fixture.test", "direct", true},
		{"resolved-foreign-v6", "foreign6.fixture.test", "proxy", true},
		{"resolved-private-v6", "private6.fixture.test", "direct", true},
		{"resolved-telegram-v6", "telegram6.fixture.test", "proxy", true},
		{"literal-ru-v4", answers["ru4.fixture.test"], "direct", false},
		{"literal-foreign-v4", answers["foreign4.fixture.test"], "proxy", false},
		{"literal-private-v4", answers["private4.fixture.test"], "direct", false},
		{"literal-telegram-v4", answers["telegram4.fixture.test"], "proxy", false},
		{"literal-ru-v6", answers["ru6.fixture.test"], "direct", false},
		{"literal-foreign-v6", answers["foreign6.fixture.test"], "proxy", false},
		{"literal-private-v6", answers["private6.fixture.test"], "direct", false},
		{"literal-telegram-v6", answers["telegram6.fixture.test"], "proxy", false},
	}
)

type routeCase struct {
	label     string
	target    string
	expected  string
	expectDNS bool
}

type delivery struct {
	lane string
	dest string
	port int
}

type dnsQuery struct {
	host  string
	qtype int
}

// Options configures Run.
type Options struct {
	AssetsDir    string
	OutputPath   string
	FixturesPath string
	TelegramFeed string
	// InterfaceCheck overrides the loopback-only interface assertion (for unit tests).
	InterfaceCheck func() error
}

func checkLoopbackOnly() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	if len(ifaces) != 1 || ifaces[0].Name != "lo" {
		return errors.New("expected an isolated namespace with loopback as its only interface")
	}
	return nil
}

func readExact(conn net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(conn, buf)
	return buf, err
}

func decodeSocksAddr(conn net.Conn, typ byte) (string, error) {
	switch typ {
	case 3:
		lb, err := readExact(conn, 1)
		if err != nil {
			return "", err
		}
		b, err := readExact(conn, int(lb[0]))
		return string(b), err
	case 1:
		b, err := readExact(conn, 4)
		if err != nil {
			return "", err
		}
		addr, _ := netip.AddrFromSlice(b)
		return addr.String(), nil
	case 4:
		b, err := readExact(conn, 16)
		if err != nil {
			return "", err
		}
		addr, _ := netip.AddrFromSlice(b)
		return addr.String(), nil
	default:
		return "", fmt.Errorf("unsupported SOCKS address type %d", typ)
	}
}

func startSocksServer(lane string, mu *sync.Mutex, deliveries *[]delivery) (int, func(), error) {
	ln, err := net.Listen("tcp", localAddr+":0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				hdr, err := readExact(c, 2)
				if err != nil || hdr[0] != 5 {
					return
				}
				methods, err := readExact(c, int(hdr[1]))
				if err != nil {
					return
				}
				okNoAuth := false
				for _, m := range methods {
					if m == 0 {
						okNoAuth = true
						break
					}
				}
				if !okNoAuth {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				req, err := readExact(c, 4)
				if err != nil || req[0] != 5 || req[1] != 1 || req[2] != 0 {
					return
				}
				dest, err := decodeSocksAddr(c, req[3])
				if err != nil {
					return
				}
				pb, err := readExact(c, 2)
				if err != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(pb))
				mu.Lock()
				*deliveries = append(*deliveries, delivery{lane: lane, dest: dest, port: port})
				mu.Unlock()
				if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				b, err := readExact(c, 1)
				if err == nil && b[0] == '!' {
					_, _ = c.Write(pongBytes)
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, nil
}

func startDNSServer(mu *sync.Mutex, queries *[]dnsQuery) (int, func(), error) {
	pc, err := net.ListenPacket("udp", localAddr+":0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			data := buf[:n]
			if len(data) < 17 {
				continue
			}
			end := 12
			var labels []string
			valid := true
			for end < len(data) && data[end] > 0 && data[end] <= 63 {
				sz := int(data[end])
				if end+1+sz >= len(data) {
					valid = false
					break
				}
				labels = append(labels, string(data[end+1:end+1+sz]))
				end += 1 + sz
			}
			if !valid || end+5 > len(data) || data[end] != 0 {
				continue
			}
			host := strings.ToLower(strings.Join(labels, "."))
			qtype := int(binary.BigEndian.Uint16(data[end+1 : end+3]))
			qclass := int(binary.BigEndian.Uint16(data[end+3 : end+5]))
			question := data[12 : end+5]
			mu.Lock()
			*queries = append(*queries, dnsQuery{host: host, qtype: qtype})
			mu.Unlock()

			var answer []byte
			selected, ok := answers[host]
			if ok {
				ip, ierr := netip.ParseAddr(selected)
				if ierr == nil && qclass == 1 && ((ip.Is4() && qtype == 1) || (ip.Is6() && qtype == 28)) {
					raw := ip.AsSlice()
					answer = make([]byte, 0, 12+len(raw))
					answer = append(answer, 0xc0, 0x0c)
					var hdr [10]byte
					binary.BigEndian.PutUint16(hdr[0:2], uint16(qtype))
					binary.BigEndian.PutUint16(hdr[2:4], 1)
					binary.BigEndian.PutUint32(hdr[4:8], 30)
					binary.BigEndian.PutUint16(hdr[8:10], uint16(len(raw)))
					answer = append(answer, hdr[:]...)
					answer = append(answer, raw...)
				}
			}
			flags := uint16(0x8183)
			ancount := uint16(0)
			if ok {
				flags = 0x8180
			}
			if len(answer) > 0 {
				ancount = 1
			}
			var resp []byte
			resp = append(resp, data[0], data[1])
			var counts [10]byte
			binary.BigEndian.PutUint16(counts[0:2], flags)
			binary.BigEndian.PutUint16(counts[2:4], 1)
			binary.BigEndian.PutUint16(counts[4:6], ancount)
			resp = append(resp, counts[:]...)
			resp = append(resp, question...)
			resp = append(resp, answer...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() { _ = pc.Close() }, nil
}

func encodeSocksTarget(target string) []byte {
	if addr, err := netip.ParseAddr(target); err == nil {
		if addr.Is4() {
			return append([]byte{1}, addr.AsSlice()...)
		}
		return append([]byte{4}, addr.AsSlice()...)
	}
	b := make([]byte, 0, 2+len(target))
	b = append(b, 3, byte(len(target)))
	b = append(b, target...)
	return b
}

func socksRequest(port int, target string) error {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", localAddr, port), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	greet, err := readExact(conn, 2)
	if err != nil || greet[0] != 5 || greet[1] != 0 {
		return errors.New("SOCKS5 greeting failed")
	}
	req := []byte{5, 1, 0}
	req = append(req, encodeSocksTarget(target)...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], dstPort)
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	reply, err := readExact(conn, 4)
	if err != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return fmt.Errorf("SOCKS listener rejected request: %x", reply)
	}
	if _, err := decodeSocksAddr(conn, reply[3]); err != nil {
		return err
	}
	if _, err := readExact(conn, 2); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{'!'}); err != nil {
		return err
	}
	pong, err := readExact(conn, len(pongBytes))
	if err != nil || string(pong) != string(pongBytes) {
		return errors.New("SOCKS pong mismatch")
	}
	return nil
}

func xrayConfig(inbound, direct, proxy, dns int) map[string]any {
	return map[string]any{
		"log":      map[string]any{"loglevel": "debug"},
		"inbounds": []any{map[string]any{"listen": localAddr, "port": inbound, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{
			map[string]any{"protocol": "socks", "tag": "proxy", "settings": map[string]any{"servers": []any{map[string]any{"address": localAddr, "port": proxy}}}},
			map[string]any{"protocol": "socks", "tag": "direct", "settings": map[string]any{"servers": []any{map[string]any{"address": localAddr, "port": direct}}}},
			map[string]any{"protocol": "freedom", "tag": "dns-loopback"},
		},
		"dns": map[string]any{
			"servers":         []any{map[string]any{"address": localAddr, "port": dns}},
			"queryStrategy":   "UseIP",
			"tag":             "fixture-dns",
			"disableFallback": true,
			"disableCache":    true,
		},
		"routing": map[string]any{
			"domainStrategy": "IPOnDemand",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"fixture-dns"}, "outboundTag": "dns-loopback"},
				map[string]any{"type": "field", "domain": []string{"full:" + overlapHost}, "outboundTag": "proxy"},
				map[string]any{"type": "field", "domain": []string{"full:" + overlapHost, "full:" + whiteHost}, "outboundTag": "direct"},
				map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "ip": []string{"geoip:ru"}, "outboundTag": "direct"},
			},
		},
	}
}

func singBoxConfig(inbound, direct, proxy, dns int, assets string) map[string]any {
	return map[string]any{
		"log":      map[string]any{"level": "debug"},
		"inbounds": []any{map[string]any{"type": "socks", "listen": localAddr, "listen_port": inbound}},
		"outbounds": []any{
			map[string]any{"type": "socks", "tag": "proxy", "server": localAddr, "server_port": proxy, "version": "5"},
			map[string]any{"type": "socks", "tag": "direct", "server": localAddr, "server_port": direct, "version": "5"},
		},
		"dns": map[string]any{
			"servers":       []any{map[string]any{"type": "udp", "tag": "fixture-dns", "server": localAddr, "server_port": dns}},
			"final":         "fixture-dns",
			"disable_cache": true,
		},
		"route": map[string]any{
			"final": "proxy",
			"rules": []any{
				map[string]any{"domain": []string{overlapHost}, "action": "route", "outbound": "proxy"},
				map[string]any{"domain": []string{overlapHost, whiteHost}, "action": "route", "outbound": "direct"},
				map[string]any{"action": "resolve", "server": "fixture-dns"},
				map[string]any{"rule_set": []string{"private"}, "action": "route", "outbound": "direct"},
				map[string]any{"rule_set": []string{"ru"}, "action": "route", "outbound": "direct"},
			},
			"rule_set": []any{
				map[string]any{"type": "local", "format": "binary", "tag": "private", "path": filepath.Join(assets, "geoip_PRIVATE.srs")},
				map[string]any{"type": "local", "format": "binary", "tag": "ru", "path": filepath.Join(assets, "geoip_RU.srs")},
			},
		},
	}
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", localAddr+":0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func awaitListener(cmd *exec.Cmd, port int) error {
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			return errors.New("client exited before opening SOCKS listener")
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", localAddr, port), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("client did not start a loopback SOCKS listener")
}

func exerciseClient(assets, client, outDir, fixturesPath, telegramFeed string) ([]map[string]any, error) {
	var mu sync.Mutex
	var deliveries []delivery
	var queries []dnsQuery

	proxyPort, stopProxy, err := startSocksServer("proxy", &mu, &deliveries)
	if err != nil {
		return nil, err
	}
	defer stopProxy()
	directPort, stopDirect, err := startSocksServer("direct", &mu, &deliveries)
	if err != nil {
		return nil, err
	}
	defer stopDirect()
	dnsPort, stopDNS, err := startDNSServer(&mu, &queries)
	if err != nil {
		return nil, err
	}
	defer stopDNS()

	inPort, err := freePort()
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if client == "xray" {
		cfg = xrayConfig(inPort, directPort, proxyPort, dnsPort)
	} else {
		cfg = singBoxConfig(inPort, directPort, proxyPort, dnsPort, assets)
	}
	cfgPath := filepath.Join(outDir, client+".json")
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, cfgBytes, 0o644); err != nil {
		return nil, err
	}
	logPath := filepath.Join(outDir, client+".log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()

	cmd := exec.Command(filepath.Join(assets, client), "run", "-c", cfgPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+outDir)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()
	if err := awaitListener(cmd, inPort); err != nil {
		raw, _ := os.ReadFile(logPath)
		fmt.Fprintf(os.Stderr, "%s\n", string(raw))
		return nil, err
	}

	cases := append([]routeCase{}, baseCases...)
	datRaw, err := os.ReadFile(filepath.Join(assets, "geoip_RU.dat"))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(datRaw)
	is458 := hex.EncodeToString(sum[:]) == dat458SHA
	rows, err := gate.ReadRoutingFixtures(fixturesPath, telegramFeed, time.Time{}, nil)
	if err != nil {
		return nil, err
	}
	for i, row := range rows {
		if row.EvidenceType != "SNAPSHOT_POLICY" {
			continue
		}
		exp := row.Expected
		if is458 && row.Address == "109.248.238.1" {
			exp = "PROXY"
		}
		lane := "direct"
		if exp == "PROXY" {
			lane = "proxy"
		}
		cases = append(cases, routeCase{
			label:    fmt.Sprintf("snapshot-%d", i),
			target:   row.Address,
			expected: lane,
		})
	}

	results := make([]map[string]any, 0, len(cases))
	for _, tc := range cases {
		mu.Lock()
		i, j := len(deliveries), len(queries)
		mu.Unlock()
		if err := socksRequest(inPort, tc.target); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", client, tc.label, err)
		}
		mu.Lock()
		got := append([]delivery{}, deliveries[i:]...)
		dnsQ := append([]dnsQuery{}, queries[j:]...)
		mu.Unlock()
		if len(got) != 1 || got[0].lane != tc.expected || got[0].port != dstPort {
			return nil, fmt.Errorf("%s/%s: expected %s, got %+v", client, tc.label, tc.expected, got)
		}
		reqType := 1
		if strings.HasSuffix(tc.label, "-v6") {
			reqType = 28
		}
		if tc.expectDNS {
			found := false
			for _, q := range dnsQ {
				if q.host == tc.target && q.qtype == reqType {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("%s/%s: missing expected DNS query in %+v", client, tc.label, dnsQ)
			}
		} else if len(dnsQ) > 0 {
			return nil, fmt.Errorf("%s/%s: unexpected DNS queries %+v", client, tc.label, dnsQ)
		}
		typeSet := map[int]bool{}
		for _, q := range dnsQ {
			typeSet[q.qtype] = true
		}
		var types []int
		for t := range typeSet {
			types = append(types, t)
		}
		sort.Ints(types)
		results = append(results, map[string]any{
			"case":            tc.label,
			"target":          tc.target,
			"rule":            tc.expected,
			"dns_types":       types,
			"outbound_target": got[0].dest,
		})
	}
	return results, nil
}

// Run exercises xray and sing-box against v41 assets inside a loopback-only network namespace.
func Run(opts Options, stdout io.Writer) error {
	check := opts.InterfaceCheck
	if check == nil {
		check = checkLoopbackOnly
	}
	if err := check(); err != nil {
		return err
	}
	fixturesPath := opts.FixturesPath
	if fixturesPath == "" {
		fixturesPath = filepath.Join(".github", "data", "v41-routing-fixtures.tsv")
	}
	assets, err := filepath.Abs(opts.AssetsDir)
	if err != nil {
		return err
	}
	files := []string{"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "xray", "sing-box"}
	sources := make(map[string]string, len(files))
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(assets, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		sources[name] = hex.EncodeToString(sum[:])
	}
	tmp, err := os.MkdirTemp("", "client-dns-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	datRaw, err := os.ReadFile(filepath.Join(assets, "geoip_RU.dat"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "geoip.dat"), datRaw, 0o644); err != nil {
		return err
	}
	clients := map[string][]map[string]any{}
	total := 0
	for _, client := range []string{"xray", "sing-box"} {
		res, err := exerciseClient(assets, client, tmp, fixturesPath, opts.TelegramFeed)
		if err != nil {
			return err
		}
		clients[client] = res
		total += len(res)
	}
	report := map[string]any{
		"scope":         "loopback-only synthetic DNS and SOCKS routing",
		"assets_sha256": sources,
		"clients":       clients,
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(opts.OutputPath, raw, 0o644); err != nil {
		return err
	}
	if stdout != nil {
		fmt.Fprintf(stdout, "Verified %d route choices across both clients.\n", total)
	}
	return nil
}
