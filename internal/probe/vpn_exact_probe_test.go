package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var testExactTarget = ExactTarget{
	ID:     "sample",
	IP:     "8.8.4.4",
	Prefix: "8.8.4.0/24",
	Domain: "test.example",
	Port:   443,
}

const testValidOVPN = "client\nremote 84.17.50.24 1194\nproto udp\nup /tmp/never-run\nplugin /tmp/not-a-plugin\n<ca>\n-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n</ca>\n"

func buildTestSnapshotFiles(t *testing.T, dir string) (manifestSHA string, datSHA string, files map[string][]byte) {
	t.Helper()
	ruSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("8.8.4.0/24"),
		netip.MustParsePrefix("2001:4860::/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	privSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	})
	if err != nil {
		t.Fatal(err)
	}
	datBytes, err := emit.EncodeDAT(privSpace, ruSpace)
	if err != nil {
		t.Fatal(err)
	}
	datSum := sha256.Sum256(datBytes)
	datSHA = hex.EncodeToString(datSum[:])
	sidecarBytes := []byte(datSHA + "  geoip_RU.dat\n")
	sidecarSum := sha256.Sum256(sidecarBytes)

	manifest := replay.ReleaseManifest{
		Schema:       replay.SchemaV2,
		SourceCommit: strings.Repeat("a", 40),
		Assets: map[string]replay.ReleaseAsset{
			"geoip_RU.dat":           {Bytes: int64(len(datBytes)), SHA256: datSHA},
			"geoip_RU.dat.sha256sum": {Bytes: int64(len(sidecarBytes)), SHA256: hex.EncodeToString(sidecarSum[:])},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manSum := sha256.Sum256(manifestBytes)
	manifestSHA = hex.EncodeToString(manSum[:])

	files = map[string][]byte{
		"geoip_RU.dat":                       datBytes,
		"geoip_RU.dat.sha256sum":             sidecarBytes,
		"geoip_RU_v41_release_manifest.json": manifestBytes,
	}
	if dir != "" {
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return manifestSHA, datSHA, files
}

func TestBindSnapshotMatchesDATAndRejectsTampering(t *testing.T) {
	dir := t.TempDir()
	manSHA, datSHA, _ := buildTestSnapshotFiles(t, dir)
	relCommit := strings.Repeat("b", 40)

	outsideTarget := ExactTarget{ID: "out", IP: "1.1.1.1", Prefix: "1.1.1.0/24", Port: 443}
	pin, bound, err := BindSnapshot(dir, relCommit, manSHA, []ExactTarget{testExactTarget, outsideTarget})
	if err != nil {
		t.Fatalf("BindSnapshot failed: %v", err)
	}
	if pin.DatSHA256 != datSHA || pin.ReleaseSHA != relCommit || pin.SourceCommit != strings.Repeat("a", 40) {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	if len(bound) != 2 || bound[0].GeoIPCategory != "RU" || bound[1].GeoIPCategory != "OUTSIDE" {
		t.Fatalf("unexpected bound categories: %+v", bound)
	}

	if _, _, err := BindSnapshot(dir, relCommit, strings.Repeat("0", 64), []ExactTarget{testExactTarget}); err == nil {
		t.Fatal("expected error for mismatched manifest SHA")
	}

	if err := os.WriteFile(filepath.Join(dir, "geoip_RU.dat.sha256sum"), []byte(strings.Repeat("0", 64)+"  geoip_RU.dat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BindSnapshot(dir, relCommit, manSHA, []ExactTarget{testExactTarget}); err == nil {
		t.Fatal("expected error for tampered sidecar")
	}
}

type mockTimeoutErr struct{}

func (mockTimeoutErr) Error() string   { return "i/o timeout" }
func (mockTimeoutErr) Timeout() bool   { return true }
func (mockTimeoutErr) Temporary() bool { return true }

type trackingConn struct {
	net.Conn
	closed bool
}

func (c *trackingConn) Close() error {
	c.closed = true
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func (c *trackingConn) SetDeadline(time.Time) error { return nil }

func TestMeasureExactScenarios(t *testing.T) {
	ctx := context.Background()

	// 1. TCP timeout is not TLS or HTTP result
	row, err := MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) { return nil, nil, nil },
		Dial:    func(context.Context, string, time.Duration) (net.Conn, error) { return nil, mockTimeoutErr{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if row.TCP != "TCP_TIMEOUT" || row.TLS != "NOT_TESTED" || row.HTTP != "NOT_TESTED" || row.DNS != "DNS_NO_ANSWER" {
		t.Fatalf("unexpected timeout row: %+v", row)
	}

	// 2. Dial error vs TLS error (and conn closed)
	row, err = MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) { return nil, nil, nil },
		Dial: func(context.Context, string, time.Duration) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	if err != nil || row.TCP != "PROBE_ERROR" || row.TLS != "NOT_TESTED" || row.Errors["tcp"] == "" {
		t.Fatalf("unexpected dial error row: %+v err=%v", row, err)
	}

	tc := &trackingConn{}
	row, err = MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) { return nil, nil, nil },
		Dial:    func(context.Context, string, time.Duration) (net.Conn, error) { return tc, nil },
		TLSHandshake: func(context.Context, net.Conn, string, time.Duration) (net.Conn, error) {
			return nil, &tls.CertificateVerificationError{Err: errors.New("bad cert")}
		},
	})
	if err != nil || row.TCP != "TCP_OK" || row.TLS != "PROBE_ERROR" || row.HTTP != "NOT_TESTED" || !tc.closed {
		t.Fatalf("unexpected tls error row: %+v closed=%v err=%v", row, tc.closed, err)
	}

	// 3. HTTP 403 is HTTP_OK transport evidence; DNS mismatch is independent; IPv6 transport NOT_TESTED
	tc2 := &trackingConn{}
	var gotSNI string
	row, err = MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) {
			return []string{"9.9.9.9"}, []string{"2606:4700:4700::1111"}, nil
		},
		Dial: func(context.Context, string, time.Duration) (net.Conn, error) { return tc2, nil },
		TLSHandshake: func(_ context.Context, c net.Conn, sni string, _ time.Duration) (net.Conn, error) {
			gotSNI = sni
			return c, nil
		},
		HTTPHead: func(net.Conn, string, int) (int, error) { return 403, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if row.TCP != "TCP_OK" || row.TLS != "TLS_OK" || row.HTTP != "HTTP_OK" || row.HTTPStatus == nil || *row.HTTPStatus != 403 {
		t.Fatalf("unexpected HTTP 403 row: %+v", row)
	}
	if row.DNSMatchesTarget == nil || *row.DNSMatchesTarget {
		t.Fatalf("expected dns_matches_target=false, got %v", row.DNSMatchesTarget)
	}
	if gotSNI != testExactTarget.Domain || row.IPv6Transport != "NOT_TESTED" || !tc2.closed {
		t.Fatalf("unexpected sni=%q ipv6=%q closed=%v", gotSNI, row.IPv6Transport, tc2.closed)
	}

	// 4. TCP-only (no domain) skips DNS and TLS
	tcpOnly := testExactTarget
	tcpOnly.Domain = ""
	dnsCalled := false
	row, err = MeasureExact(ctx, tcpOnly, time.Second, []ExactTarget{tcpOnly}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) {
			dnsCalled = true
			return nil, nil, nil
		},
		Dial: func(context.Context, string, time.Duration) (net.Conn, error) { return &trackingConn{}, nil },
	})
	if err != nil || dnsCalled || row.DNS != "NOT_TESTED" || row.TCP != "TCP_OK" || row.TLS != "NOT_TESTED" || row.HTTP != "NOT_TESTED" {
		t.Fatalf("unexpected tcp-only row: %+v dnsCalled=%v err=%v", row, dnsCalled, err)
	}

	// 5. Unapproved target or timeout > 5s never resolves or dials
	called := false
	guardDeps := &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) { called = true; return nil, nil, nil },
		Dial:    func(context.Context, string, time.Duration) (net.Conn, error) { called = true; return nil, nil },
	}
	if _, err := MeasureExact(ctx, testExactTarget, time.Second, nil, guardDeps); err == nil {
		t.Fatal("expected error for nil approved inventory")
	}
	if _, err := MeasureExact(ctx, testExactTarget, 6*time.Second, []ExactTarget{testExactTarget}, guardDeps); err == nil {
		t.Fatal("expected error for timeout > 5s")
	}
	if called {
		t.Fatal("unapproved or invalid-timeout probe must not resolve or dial")
	}
}

func TestMeasureExactRealLocalTLSAndRedirectRejected(t *testing.T) {
	// Generate a self-signed cert for test.example and run a local TLS listener.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example"},
		DNSNames:     []string{"test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(cert)

	statusToServe := http.StatusFound
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if statusToServe == http.StatusFound {
			w.Header().Set("Location", "http://127.0.0.1/")
		}
		w.WriteHeader(statusToServe)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	defer srv.Close()

	localAddr := srv.Listener.Addr().String()
	dialCount := 0
	deps := &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) {
			return []string{testExactTarget.IP}, nil, nil
		},
		Dial: func(ctx context.Context, _ string, timeout time.Duration) (net.Conn, error) {
			dialCount++
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", localAddr)
		},
		TLSHandshake: func(ctx context.Context, conn net.Conn, serverName string, timeout time.Duration) (net.Conn, error) {
			tctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			tc := tls.Client(conn, &tls.Config{ServerName: serverName, RootCAs: pool, MinVersion: tls.VersionTLS12})
			if err := tc.HandshakeContext(tctx); err != nil {
				return nil, err
			}
			return tc, nil
		},
	}

	// 302 redirect must be REDIRECT_REJECTED with exactly 1 dial (no redirect followed)
	row, err := MeasureExact(context.Background(), testExactTarget, 5*time.Second, []ExactTarget{testExactTarget}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if row.HTTP != "REDIRECT_REJECTED" || row.HTTPStatus == nil || *row.HTTPStatus != 302 || dialCount != 1 {
		t.Fatalf("unexpected redirect row: %+v dialCount=%d", row, dialCount)
	}
	if !CompleteObservation(row, testExactTarget) {
		t.Fatalf("expected CompleteObservation=true for REDIRECT_REJECTED row: %+v", row)
	}

	// 200 OK must be HTTP_OK
	statusToServe = http.StatusOK
	row, err = MeasureExact(context.Background(), testExactTarget, 5*time.Second, []ExactTarget{testExactTarget}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if row.HTTP != "HTTP_OK" || row.HTTPStatus == nil || *row.HTTPStatus != 200 {
		t.Fatalf("unexpected 200 row: %+v", row)
	}
	if !CompleteObservation(row, testExactTarget) {
		t.Fatalf("expected CompleteObservation=true for 200 row: %+v", row)
	}
}

func TestParseOpenVPNProfileAndExtractLinks(t *testing.T) {
	ctx := context.Background()
	parsed, err := ParseOpenVPNProfile(ctx, testValidOVPN, ProfileParseOptions{Mode: "ip"})
	if err != nil {
		t.Fatalf("ParseOpenVPNProfile failed: %v", err)
	}
	if parsed.Address != "84.17.50.24" || parsed.Port != 1194 || parsed.Proto != "udp" {
		t.Fatalf("unexpected parsed endpoint: %+v", parsed)
	}
	if !strings.Contains(parsed.Config, "remote-cert-tls server") ||
		!strings.Contains(parsed.Config, "disable-dco\nmark 65") ||
		strings.Contains(parsed.Config, "never-run") ||
		strings.Contains(parsed.Config, "not-a-plugin") {
		t.Fatalf("unexpected hardened config:\n%s", parsed.Config)
	}

	// Reject external tls-auth, special IP, mismatched transport, injected CA
	for _, tc := range []struct {
		cfg  string
		opts ProfileParseOptions
	}{
		{testValidOVPN + "tls-auth /tmp/key\n", ProfileParseOptions{Mode: "ip"}},
		{strings.ReplaceAll(testValidOVPN, "84.17.50.24", "169.254.169.254"), ProfileParseOptions{Mode: "ip"}},
		{testValidOVPN, ProfileParseOptions{Mode: "ip", Transport: "tcp"}},
		{strings.ReplaceAll(testValidOVPN, "MAA=", "up /tmp/inject"), ProfileParseOptions{Mode: "ip"}},
	} {
		if _, err := ParseOpenVPNProfile(ctx, tc.cfg, tc.opts); err == nil {
			t.Fatalf("expected error for invalid profile %+v", tc.opts)
		}
	}

	// Prepared DDNS uses resolved_ddns without invoking resolver
	ddnsCfg := strings.ReplaceAll(testValidOVPN, "84.17.50.24", "vpn12.opengw.net")
	parsedDDNS, err := ParseOpenVPNProfile(ctx, ddnsCfg, ProfileParseOptions{
		Hostname:     "vpn12.opengw.net",
		Mode:         "ddns",
		ResolvedDDNS: "84.17.50.24",
		ResolveIPv4: func(context.Context, string) ([]string, error) {
			t.Fatal("unexpected DNS lookup when resolved_ddns is set")
			return nil, nil
		},
	})
	if err != nil || parsedDDNS.Address != "84.17.50.24" {
		t.Fatalf("unexpected DDNS parse: %+v err=%v", parsedDDNS, err)
	}

	// Same-origin links only
	p := "/servers/vpn12.opengw.net/vpn12.opengw.net_ip_udp.ovpn"
	html := fmt.Sprintf(`<a href="%s">ok</a><a href="https://other.example%s">no</a><a href="https://vpnobratno.info%s?query=1">no</a>`, p, p, p)
	links := ExtractProfileLinks(html)
	if len(links) != 1 || links[0].Host != "vpn12.opengw.net" || links[0].Mode != "ip" || links[0].Transport != "udp" {
		t.Fatalf("unexpected links: %+v", links)
	}
}

func TestVerifyExitHTTPAgreementAndConflictFailClosed(t *testing.T) {
	ctx := context.Background()
	respRU := []byte(`{"ip":"84.17.50.24","country":"RU","org":"AS12714 Example"}`)
	respConflict := []byte(`{"ip":"84.17.50.24","country_code":"RU","asn":8359}`)

	calls := 0
	id, err := VerifyExitHTTP(ctx, func(_ context.Context, rawURL string, capBytes int64, _ time.Duration, method string) ([]byte, error) {
		calls++
		if method == http.MethodHead {
			if rawURL != vpnControlURL || capBytes != 0 {
				t.Fatalf("unexpected control call: %s cap=%d", rawURL, capBytes)
			}
			return nil, nil
		}
		return respRU, nil
	}, nil)
	if err != nil {
		t.Fatalf("VerifyExitHTTP failed: %v", err)
	}
	if id.IPv4 != "84.17.50.24" || id.ASN != 12714 || id.Country != "RU" || id.AgreeingSources != 2 || id.HTTPSStatus != 200 || calls != 3 {
		t.Fatalf("unexpected identity: %+v calls=%d", id, calls)
	}

	// Third provider cannot override detected conflict
	seq := [][]byte{respRU, respConflict, respRU}
	idx := 0
	if _, err := VerifyExitHTTP(ctx, func(context.Context, string, int64, time.Duration, string) ([]byte, error) {
		b := seq[idx]
		idx++
		return b, nil
	}, nil); err == nil {
		t.Fatal("expected conflict error")
	}
}

type mockOpenVPNProc struct {
	exited bool
	stopFn func() error
}

func (m *mockOpenVPNProc) Exited() bool { return m.exited }
func (m *mockOpenVPNProc) Stop() error {
	m.exited = true
	if m.stopFn != nil {
		return m.stopFn()
	}
	return nil
}

func TestVPNGatePrepareAndMeasureEndToEndMocked(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	reportPath := filepath.Join(dir, "result.json")

	manSHA, _, snapFiles := buildTestSnapshotFiles(t, "")
	relCommit := strings.Repeat("b", 40)
	targetJSON, _ := json.Marshal([]ExactTarget{testExactTarget})

	env := map[string]string{
		"V42_APPROVED_PROBE_TARGETS": string(targetJSON),
		"V41_TARGETS_JSON":           string(targetJSON),
		"V41_RELEASE_COMMIT":         relCommit,
		"V41_MANIFEST_SHA256":        manSHA,
		"V41_PROFILE_SOURCE":         "vpnobratno",
		"V41_MAX_ATTEMPTS":           "3",
	}

	profiles := []PreparedProfile{
		{Profile: testValidOVPN, Mode: "ip", Hostname: "vpn1.opengw.net"},
		{Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.25"), Mode: "ip", Hostname: "vpn2.opengw.net"},
		{Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.26"), Mode: "ip", Hostname: "vpn3.opengw.net"},
	}

	prepDeps := &VPNGateDeps{
		Getenv: func(k string) string { return env[k] },
		CurrentRelease: func(context.Context) (string, error) {
			return relCommit, nil
		},
		Fetch: func(_ context.Context, rawURL string, _ int64, _ time.Duration, _ string) ([]byte, error) {
			for name, data := range snapFiles {
				if strings.HasSuffix(rawURL, "/"+name) {
					return data, nil
				}
			}
			return nil, fmt.Errorf("unexpected fetch %s", rawURL)
		},
		DiscoverCatalog: func(_ context.Context, source string, _ int) ([]PreparedProfile, error) {
			if source == "vpnobratno" {
				return profiles, nil
			}
			return nil, nil
		},
	}

	if err := RunVPNGatePrepareWithDeps(context.Background(), work, reportPath, prepDeps); err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "measure.json")); err != nil {
		t.Fatalf("expected measure.json: %v", err)
	}

	// Now run measure with 3 distinct verified RU exit ASNs
	exitASNs := []struct {
		ip  string
		asn uint32
	}{
		{"95.165.10.10", 12714},
		{"95.165.20.20", 8359},
		{"95.165.30.30", 31133},
	}
	attemptIdx := -1
	var fwEvents []string

	measureDeps := &VPNGateDeps{
		AssertIsolated: func() error { return nil },
		RunCmd: func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			fwEvents = append(fwEvents, name)
			switch name {
			case "iptables-save", "ip6tables-save":
				return []byte(name + "-saved"), nil
			case "iptables-restore", "ip6tables-restore":
				return nil, nil
			case "ip":
				return []byte(`[{"dev":"tun0"}]`), nil
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
			}
		},
		StartOpenVPN: func(_ context.Context, _ string, logWriter io.Writer) (OpenVPNProcess, error) {
			attemptIdx++
			_, _ = io.WriteString(logWriter, "Initialization Sequence Completed\nsecret_ip=84.17.50.24\n")
			return &mockOpenVPNProc{}, nil
		},
		Fetch: func(_ context.Context, rawURL string, _ int64, _ time.Duration, method string) ([]byte, error) {
			if method == http.MethodHead && rawURL == vpnControlURL {
				return nil, nil
			}
			ex := exitASNs[attemptIdx]
			return []byte(fmt.Sprintf(`{"ip":"%s","country_code":"RU","asn":%d}`, ex.ip, ex.asn)), nil
		},
		MeasureDeps: &ExactMeasureDeps{
			Resolve: func(context.Context, string) ([]string, []string, error) {
				return []string{testExactTarget.IP}, nil, nil
			},
			Dial: func(context.Context, string, time.Duration) (net.Conn, error) {
				return &trackingConn{}, nil
			},
			TLSHandshake: func(_ context.Context, c net.Conn, _ string, _ time.Duration) (net.Conn, error) {
				return c, nil
			},
			HTTPHead: func(net.Conn, string, int) (int, error) {
				return 200, nil
			},
		},
		PollInterval:    time.Millisecond,
		TunnelReadyWait: time.Second,
	}

	if err := RunVPNGateMeasureWithDeps(context.Background(), work, reportPath, measureDeps); err != nil {
		t.Fatalf("measure failed: %v", err)
	}

	rawReport, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawReport), "secret_ip=84.17.50.24") {
		t.Fatal("raw OpenVPN log line leaked into report")
	}
	var doc map[string]any
	if err := json.Unmarshal(rawReport, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["status"] != "COMPLETED" || doc["reason"] != "TARGET_REACHED" ||
		doc["routing_verdict"] != "UNKNOWN" || doc["classification"] != "PUBLIC_DIAGNOSTIC_ONLY" ||
		doc["attested"] != false {
		t.Fatalf("unexpected final report: %v", doc)
	}
	asns, ok := doc["distinct_reported_exit_asns"].([]any)
	if !ok || len(asns) != 3 || asns[0] != float64(8359) || asns[1] != float64(12714) || asns[2] != float64(31133) {
		t.Fatalf("unexpected distinct ASNs: %v", doc["distinct_reported_exit_asns"])
	}
	attempts := doc["attempts"].([]any)
	if len(attempts) != 3 {
		t.Fatalf("expected 3 attempts, got %d", len(attempts))
	}
	for i, a := range attempts {
		m := a.(map[string]any)
		if m["status"] != "VERIFIED" {
			t.Fatalf("attempt %d status=%v, want VERIFIED", i+1, m["status"])
		}
		ovpn := m["openvpn"].([]any)
		if len(ovpn) != 1 || ovpn[0] != "TUN_INITIALIZED" {
			t.Fatalf("attempt %d openvpn markers=%v", i+1, ovpn)
		}
	}
}

func TestVPNGateMeasureRouteLeakAndFirewallRestoreAbort(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(dir, "result.json")

	manSHA, _, snapFiles := buildTestSnapshotFiles(t, work)
	relCommit := strings.Repeat("b", 40)
	targetJSON, _ := json.Marshal([]ExactTarget{testExactTarget})
	_ = os.WriteFile(filepath.Join(work, "targets.json"), targetJSON, 0o600)
	_ = os.WriteFile(filepath.Join(work, "approved.json"), targetJSON, 0o600)
	planBytes, _ := json.Marshal(PreparedMeasurePlan{
		ReleaseCommit:    relCommit,
		ManifestSHA256:   manSHA,
		PreferredCatalog: "vpnobratno",
		MaxAttempts:      1,
		Profiles:         []PreparedProfile{{Catalog: "vpnobratno", Profile: testValidOVPN, Mode: "ip"}},
	})
	_ = os.WriteFile(filepath.Join(work, "measure.json"), planBytes, 0o600)
	_ = snapFiles

	// Route leak on target IP must produce POSTFLIGHT_INCONCLUSIVE and never VERIFIED
	routeLeakDeps := &VPNGateDeps{
		AssertIsolated: func() error { return nil },
		RunCmd: func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			if name == "ip" && len(args) > 0 && args[len(args)-1] == testExactTarget.IP {
				return []byte(`[{"dev":"tap0"}]`), nil
			}
			if name == "ip" {
				return []byte(`[{"dev":"tun0"}]`), nil
			}
			return []byte("saved"), nil
		},
		StartOpenVPN: func(context.Context, string, io.Writer) (OpenVPNProcess, error) {
			return &mockOpenVPNProc{}, nil
		},
		Fetch: func(_ context.Context, rawURL string, _ int64, _ time.Duration, method string) ([]byte, error) {
			if method == http.MethodHead && rawURL == vpnControlURL {
				return nil, nil
			}
			return []byte(`{"ip":"95.165.10.10","country_code":"RU","asn":12714}`), nil
		},
		PollInterval:    time.Millisecond,
		TunnelReadyWait: time.Second,
	}
	if err := RunVPNGateMeasureWithDeps(context.Background(), work, reportPath, routeLeakDeps); err != nil {
		t.Fatalf("unexpected error on route leak: %v", err)
	}
	b, _ := os.ReadFile(reportPath)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if doc["status"] != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN status on route leak, got %v", doc["status"])
	}
	att := doc["attempts"].([]any)[0].(map[string]any)
	if att["status"] != "POSTFLIGHT_INCONCLUSIVE" {
		t.Fatalf("expected POSTFLIGHT_INCONCLUSIVE attempt, got %v", att["status"])
	}

	// Firewall restore failure must return ErrAbortRun
	fwFailDeps := *routeLeakDeps
	fwFailDeps.RunCmd = func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if name == "iptables-restore" && string(stdin) == "before4" {
			return nil, errors.New("restore failed")
		}
		if name == "iptables-save" {
			return []byte("before4"), nil
		}
		if name == "ip6tables-save" {
			return []byte("before6"), nil
		}
		if name == "ip" {
			return []byte(`[{"dev":"tun0"}]`), nil
		}
		return nil, nil
	}
	if err := RunVPNGateMeasureWithDeps(context.Background(), work, reportPath, &fwFailDeps); !errors.Is(err, ErrAbortRun) {
		t.Fatalf("expected ErrAbortRun on firewall restore failure, got %v", err)
	}
}

func TestVPNGatePrepareUnauthorizedAndDiscoverCombined(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	reportPath := filepath.Join(dir, "result.json")

	approvedJSON, _ := json.Marshal([]ExactTarget{testExactTarget})
	otherTarget := testExactTarget
	otherTarget.ID = "not-approved"
	reqJSON, _ := json.Marshal([]ExactTarget{otherTarget})

	fetchCalled := false
	err := RunVPNGatePrepareWithDeps(context.Background(), work, reportPath, &VPNGateDeps{
		Getenv: func(k string) string {
			switch k {
			case "V42_APPROVED_PROBE_TARGETS":
				return string(approvedJSON)
			case "V41_TARGETS_JSON":
				return string(reqJSON)
			default:
				return ""
			}
		},
		Fetch: func(context.Context, string, int64, time.Duration, string) ([]byte, error) {
			fetchCalled = true
			return nil, nil
		},
		CurrentRelease: func(context.Context) (string, error) {
			fetchCalled = true
			return "", nil
		},
	})
	if err != nil {
		t.Fatalf("expected nil on unauthorized skip, got %v", err)
	}
	if fetchCalled {
		t.Fatal("unauthorized prepare must not fetch remote resources")
	}
	b, _ := os.ReadFile(reportPath)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if doc["status"] != "SKIPPED" || doc["reason"] != "TARGETS_NOT_AUTHORIZED" {
		t.Fatalf("unexpected unauthorized report: %v", doc)
	}
	if _, err := os.Stat(filepath.Join(work, "measure.json")); !os.IsNotExist(err) {
		t.Fatal("measure.json must not exist for unauthorized request")
	}

	// DiscoverCombined alternates catalogs and deduplicates by IP and host
	combined, err := DiscoverCombined(context.Background(), "vpnobratno", 3, func(_ context.Context, source string, _ int) ([]PreparedProfile, error) {
		if source == "vpnobratno" {
			return []PreparedProfile{
				{Profile: testValidOVPN, Mode: "ip", Hostname: "vpn1.opengw.net"},
				{Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.26"), Mode: "ip", Hostname: "vpn3.opengw.net"},
			}, nil
		}
		return []PreparedProfile{
			{Profile: testValidOVPN, ListingIP: "84.17.50.24", ServerName: "vpn1.opengw.net"}, // dup
			{Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.25"), ListingIP: "84.17.50.25", ServerName: "vpn2.opengw.net"},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(combined) != 3 || combined[0].Catalog != "vpnobratno" || combined[1].Catalog != "vpnobratno" || combined[2].Catalog != "vpngate" {
		t.Fatalf("unexpected combined catalogs: %+v", combined)
	}
}

func TestVPNGateMeasureDuplicateASNAndPostflightDrift(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(dir, "result.json")
	manSHA, _, _ := buildTestSnapshotFiles(t, work)
	relCommit := strings.Repeat("b", 40)
	targetJSON, _ := json.Marshal([]ExactTarget{testExactTarget})
	_ = os.WriteFile(filepath.Join(work, "targets.json"), targetJSON, 0o600)
	_ = os.WriteFile(filepath.Join(work, "approved.json"), targetJSON, 0o600)
	planBytes, _ := json.Marshal(PreparedMeasurePlan{
		ReleaseCommit:    relCommit,
		ManifestSHA256:   manSHA,
		PreferredCatalog: "vpnobratno",
		MaxAttempts:      3,
		Profiles: []PreparedProfile{
			{Catalog: "vpnobratno", Profile: testValidOVPN, Mode: "ip"},
			{Catalog: "vpngate", Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.25"), Mode: "ip"},
			{Catalog: "vpnobratno", Profile: strings.ReplaceAll(testValidOVPN, "84.17.50.24", "84.17.50.26"), Mode: "ip"},
		},
	})
	_ = os.WriteFile(filepath.Join(work, "measure.json"), planBytes, 0o600)

	// Attempt 1: verified (ASN 12714); Attempt 2: duplicate ASN 12714; Attempt 3: postflight drift (ASN 8359 -> 31133)
	attemptIdx := -1
	fetchCallsInAttempt := 0
	deps := &VPNGateDeps{
		AssertIsolated: func() error { return nil },
		RunCmd: func(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
			if name == "ip" {
				return []byte(`[{"dev":"tun0"}]`), nil
			}
			return []byte("saved"), nil
		},
		StartOpenVPN: func(context.Context, string, io.Writer) (OpenVPNProcess, error) {
			attemptIdx++
			fetchCallsInAttempt = 0
			return &mockOpenVPNProc{}, nil
		},
		Fetch: func(_ context.Context, rawURL string, _ int64, _ time.Duration, method string) ([]byte, error) {
			if method == http.MethodHead && rawURL == vpnControlURL {
				return nil, nil
			}
			fetchCallsInAttempt++
			switch attemptIdx {
			case 0:
				return []byte(`{"ip":"95.165.10.10","country_code":"RU","asn":12714}`), nil
			case 1:
				return []byte(`{"ip":"95.165.10.11","country_code":"RU","asn":12714}`), nil
			default:
				if fetchCallsInAttempt <= 2 {
					return []byte(`{"ip":"95.165.20.20","country_code":"RU","asn":8359}`), nil
				}
				return []byte(`{"ip":"95.165.30.30","country_code":"RU","asn":31133}`), nil
			}
		},
		MeasureDeps: &ExactMeasureDeps{
			Resolve: func(context.Context, string) ([]string, []string, error) {
				return []string{testExactTarget.IP}, nil, nil
			},
			Dial:         func(context.Context, string, time.Duration) (net.Conn, error) { return &trackingConn{}, nil },
			TLSHandshake: func(_ context.Context, c net.Conn, _ string, _ time.Duration) (net.Conn, error) { return c, nil },
			HTTPHead:     func(net.Conn, string, int) (int, error) { return 200, nil },
		},
		PollInterval:    time.Millisecond,
		TunnelReadyWait: time.Second,
	}

	if err := RunVPNGateMeasureWithDeps(context.Background(), work, reportPath, deps); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(reportPath)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if doc["status"] != "UNKNOWN" || doc["reason"] != "ATTEMPT_BUDGET_EXHAUSTED" {
		t.Fatalf("unexpected report: status=%v reason=%v", doc["status"], doc["reason"])
	}
	attempts := doc["attempts"].([]any)
	if attempts[0].(map[string]any)["status"] != "VERIFIED" ||
		attempts[1].(map[string]any)["status"] != "DUPLICATE_REPORTED_ASN" ||
		attempts[2].(map[string]any)["status"] != "POSTFLIGHT_INCONCLUSIVE" {
		t.Fatalf("unexpected attempt statuses: %v / %v / %v",
			attempts[0].(map[string]any)["status"],
			attempts[1].(map[string]any)["status"],
			attempts[2].(map[string]any)["status"])
	}
}

func TestVPNGatePythonABParity(t *testing.T) {
	abPath := os.Getenv("V42_AB_EXPECTED_JSON")
	if abPath == "" {
		t.Skip("V42_AB_EXPECTED_JSON not set")
	}
	raw, err := os.ReadFile(abPath)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. parse_profile byte-for-byte parity
	parsed, err := ParseOpenVPNProfile(ctx, testValidOVPN, ProfileParseOptions{Mode: "ip"})
	if err != nil {
		t.Fatal(err)
	}
	wp := want["parse_profile"].(map[string]any)
	if parsed.Address != wp["address"] || float64(parsed.Port) != wp["port"] || parsed.Proto != wp["proto"] || parsed.Config != wp["config"] {
		t.Fatalf("parse_profile mismatch:\ngot=%+v\nwant=%+v", parsed, wp)
	}

	// 2. profile_links parity
	p := "/servers/vpn12.opengw.net/vpn12.opengw.net_ip_udp.ovpn"
	p2 := "/servers/vpn12.opengw.net/vpn12.opengw.net_ddns_tcp.ovpn"
	html := fmt.Sprintf(`<a href="%s">2</a><a href="%s">1</a><a href="https://other.example%s">no</a><a href="https://vpnobratno.info%s?q=1">no</a>`, p2, p, p, p)
	links := ExtractProfileLinks(html)
	wLinks := want["profile_links"].([]any)
	if len(links) != len(wLinks) {
		t.Fatalf("profile_links len=%d want=%d", len(links), len(wLinks))
	}
	for i, wl := range wLinks {
		row := wl.([]any)
		if links[i].Host != row[0] || links[i].Mode != row[1] || links[i].Transport != row[2] || links[i].URL != row[3] {
			t.Fatalf("profile_links[%d] mismatch: got=%+v want=%v", i, links[i], row)
		}
	}

	// 3. sanitize_openvpn parity
	gotMarkers := SanitizeOpenVPNMarkers([]byte("Initialization Sequence Completed\nAUTH_FAILED user=x\nVERIFY ERROR /secret\n"))
	wMarkers := want["sanitize_openvpn"].([]any)
	if len(gotMarkers) != len(wMarkers) {
		t.Fatalf("sanitize_openvpn len=%d want=%d", len(gotMarkers), len(wMarkers))
	}
	for i, wm := range wMarkers {
		if gotMarkers[i] != wm {
			t.Fatalf("sanitize_openvpn[%d]=%q want=%q", i, gotMarkers[i], wm)
		}
	}

	// 4 & 5. measure_exact + complete_observation parity
	rTimeout, _ := MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) { return nil, nil, nil },
		Dial:    func(context.Context, string, time.Duration) (net.Conn, error) { return nil, mockTimeoutErr{} },
	})
	r403, _ := MeasureExact(ctx, testExactTarget, time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) {
			return []string{"9.9.9.9"}, []string{"2606:4700:4700::1111"}, nil
		},
		Dial:         func(context.Context, string, time.Duration) (net.Conn, error) { return &trackingConn{}, nil },
		TLSHandshake: func(_ context.Context, c net.Conn, _ string, _ time.Duration) (net.Conn, error) { return c, nil },
		HTTPHead:     func(net.Conn, string, int) (int, error) { return 403, nil },
	})
	r302, _ := MeasureExact(ctx, testExactTarget, 5*time.Second, []ExactTarget{testExactTarget}, &ExactMeasureDeps{
		Resolve: func(context.Context, string) ([]string, []string, error) {
			return []string{testExactTarget.IP}, nil, nil
		},
		Dial:         func(context.Context, string, time.Duration) (net.Conn, error) { return &trackingConn{}, nil },
		TLSHandshake: func(_ context.Context, c net.Conn, _ string, _ time.Duration) (net.Conn, error) { return c, nil },
		HTTPHead:     func(net.Conn, string, int) (int, error) { return 302, nil },
	})
	tcpOnly := testExactTarget
	tcpOnly.Domain = ""
	rTCPOnly, _ := MeasureExact(ctx, tcpOnly, time.Second, []ExactTarget{tcpOnly}, &ExactMeasureDeps{
		Dial: func(context.Context, string, time.Duration) (net.Conn, error) { return &trackingConn{}, nil },
	})

	wMeasure := want["measure_exact"].(map[string]any)
	wComplete := want["complete_observation"].(map[string]any)
	for _, tc := range []struct {
		name   string
		obs    TargetObservation
		target ExactTarget
	}{
		{"timeout", rTimeout, testExactTarget},
		{"http_403", r403, testExactTarget},
		{"redirect_302", r302, testExactTarget},
		{"tcp_only", rTCPOnly, tcpOnly},
	} {
		wm := wMeasure[tc.name].(map[string]any)
		if tc.obs.DNS != wm["dns"] || tc.obs.TCP != wm["tcp"] || tc.obs.TLS != wm["tls"] || tc.obs.HTTP != wm["http"] || tc.obs.IPv6Transport != wm["ipv6_transport"] {
			t.Fatalf("measure_exact[%s] status mismatch: got=%+v want=%v", tc.name, tc.obs, wm)
		}
		if CompleteObservation(tc.obs, tc.target) != wComplete[tc.name].(bool) {
			t.Fatalf("complete_observation[%s] mismatch: got=%v want=%v", tc.name, CompleteObservation(tc.obs, tc.target), wComplete[tc.name])
		}
	}

	// 6. verify_exit parity
	respRU := []byte(`{"ip":"84.17.50.24","country":"RU","org":"AS12714 Example"}`)
	gotID, err := VerifyExitHTTP(ctx, func(_ context.Context, rawURL string, _ int64, _ time.Duration, method string) ([]byte, error) {
		if method == http.MethodHead && rawURL == vpnControlURL {
			return nil, nil
		}
		return respRU, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wid := want["verify_exit"].(map[string]any)
	if gotID.IPv4 != wid["ipv4"] || float64(gotID.ASN) != wid["asn"] || gotID.Country != wid["country"] ||
		float64(gotID.HTTPSStatus) != wid["https_status"] || float64(gotID.AgreeingSources) != wid["agreeing_sources"] {
		t.Fatalf("verify_exit mismatch: got=%+v want=%v", gotID, wid)
	}
}
