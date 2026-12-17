package probe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	maxManifestBytes = 16384
	maxDATBytes      = 8 << 20
	maxSidecarBytes  = 256
)

// ExactMeasureDeps allows injecting mock DNS, TCP, TLS, and HTTP transport
// implementations for offline unit tests and A/B verification.
type ExactMeasureDeps struct {
	Resolve      func(ctx context.Context, host string) (v4 []string, v6 []string, err error)
	Dial         func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)
	TLSHandshake func(ctx context.Context, conn net.Conn, serverName string, timeout time.Duration) (net.Conn, error)
	HTTPHead     func(conn net.Conn, host string, port int) (int, error)
}

func defaultExactMeasureDeps() ExactMeasureDeps {
	return ExactMeasureDeps{
		Resolve:      SafeDNS,
		Dial:         defaultExactDial,
		TLSHandshake: defaultExactTLSHandshake,
		HTTPHead:     defaultExactHTTPHead,
	}
}

func defaultExactDial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp4", addr)
}

func defaultExactTLSHandshake(ctx context.Context, conn net.Conn, serverName string, timeout time.Duration) (net.Conn, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tc := tls.Client(conn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(tctx); err != nil {
		return nil, err
	}
	return tc, nil
}

func defaultExactHTTPHead(conn net.Conn, host string, port int) (int, error) {
	authority := host
	if port != ApprovedProbePort {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	}
	reqWire := fmt.Sprintf(
		"HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: GeoIP-v41-exact-probe\r\nConnection: close\r\n\r\n",
		authority,
	)
	if _, err := io.WriteString(conn, reqWire); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// isPublicIPv6 mirrors Python ipaddress.IPv6Address.is_global and not is_multicast.
func isPublicIPv6(addr netip.Addr) bool {
	if !addr.Is6() || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() {
		return false
	}
	// Reject documentation (2001:db8::/32) and 6to4/teredo/orchestration special space
	// matching Python's IPv6Address.is_global exclusions.
	for _, pfx := range ipv6SpecialNonGlobalPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

var ipv6SpecialNonGlobalPrefixes = mustParsePrefixes([]string{
	"::1/128",
	"::/128",
	"::ffff:0:0/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/23",
	"2001:db8::/32",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

// SafeDNS resolves a hostname and returns sorted, deduplicated public IPv4 and IPv6 addresses.
func SafeDNS(ctx context.Context, host string) ([]string, []string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	v4Set := make(map[string]struct{})
	v6Set := make(map[string]struct{})
	for _, ia := range addrs {
		addr, ok := netip.AddrFromSlice(ia.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			if pub, err := ParsePublicIPv4(addr.String()); err == nil {
				v4Set[pub.String()] = struct{}{}
			}
		} else if isPublicIPv6(addr) {
			v6Set[addr.String()] = struct{}{}
		}
	}
	v4 := make([]string, 0, len(v4Set))
	for s := range v4Set {
		v4 = append(v4, s)
	}
	v6 := make([]string, 0, len(v6Set))
	for s := range v6Set {
		v6 = append(v6, s)
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6, nil
}

func readBoundedFile(path string, capBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > capBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", filepath.Base(path), capBytes)
	}
	return raw, nil
}

// BindSnapshot verifies the pinned v41 release manifest, geoip_RU.dat, and sidecar checksum,
// decodes geoip_RU.dat, and classifies each exact target as PRIVATE, RU, or OUTSIDE.
func BindSnapshot(dir, releaseCommit, manifestSHA string, targets []ExactTarget) (SnapshotPin, []ExactTarget, error) {
	if !sha40Re.MatchString(releaseCommit) {
		return SnapshotPin{}, nil, fmt.Errorf("full immutable v41 release commit required")
	}
	if !sha64Re.MatchString(manifestSHA) {
		return SnapshotPin{}, nil, fmt.Errorf("manifest_sha256 must be 64-char lowercase hex")
	}

	manifestPath := filepath.Join(dir, replay.ReleaseManifestName)
	manifestRaw, err := readBoundedFile(manifestPath, maxManifestBytes)
	if err != nil {
		return SnapshotPin{}, nil, fmt.Errorf("read release manifest: %w", err)
	}
	gotManifestSHA := sha256.Sum256(manifestRaw)
	if hex.EncodeToString(gotManifestSHA[:]) != manifestSHA {
		return SnapshotPin{}, nil, fmt.Errorf("release manifest SHA-256 does not match pinned manifest_sha256")
	}
	var manifest replay.ReleaseManifest
	if err := DecodeStrictJSON(manifestRaw, &manifest); err != nil {
		return SnapshotPin{}, nil, fmt.Errorf("parse release manifest: %w", err)
	}
	if !sha40Re.MatchString(manifest.SourceCommit) {
		return SnapshotPin{}, nil, fmt.Errorf("invalid source_commit in release manifest")
	}
	expectedDAT, ok := manifest.Assets["geoip_RU.dat"]
	if !ok || expectedDAT.Bytes <= 0 || !sha64Re.MatchString(expectedDAT.SHA256) {
		return SnapshotPin{}, nil, fmt.Errorf("release manifest missing valid geoip_RU.dat asset entry")
	}

	sidecarRaw, err := readBoundedFile(filepath.Join(dir, "geoip_RU.dat.sha256sum"), maxSidecarBytes)
	if err != nil {
		return SnapshotPin{}, nil, fmt.Errorf("read geoip_RU.dat.sha256sum: %w", err)
	}
	expectedSidecar := expectedDAT.SHA256 + "  geoip_RU.dat\n"
	if string(sidecarRaw) != expectedSidecar {
		return SnapshotPin{}, nil, fmt.Errorf("v41 snapshot sidecar does not match pinned manifest")
	}

	datRaw, err := readBoundedFile(filepath.Join(dir, "geoip_RU.dat"), maxDATBytes)
	if err != nil {
		return SnapshotPin{}, nil, fmt.Errorf("read geoip_RU.dat: %w", err)
	}
	if int64(len(datRaw)) != expectedDAT.Bytes {
		return SnapshotPin{}, nil, fmt.Errorf("v41 snapshot size does not match pinned manifest")
	}
	gotDATSHA := sha256.Sum256(datRaw)
	datDigest := hex.EncodeToString(gotDATSHA[:])
	if datDigest != expectedDAT.SHA256 {
		return SnapshotPin{}, nil, fmt.Errorf("v41 DAT SHA-256 does not match pinned manifest")
	}

	categories, err := emit.DecodeDAT(datRaw)
	if err != nil {
		return SnapshotPin{}, nil, fmt.Errorf("decode geoip_RU.dat: %w", err)
	}
	privateSpace := categories["PRIVATE"]
	ruSpace := categories["RU"]

	bound := make([]ExactTarget, 0, len(targets))
	for _, t := range targets {
		addr, err := ParsePublicIPv4(t.IP)
		if err != nil {
			return SnapshotPin{}, nil, fmt.Errorf("target %q: %w", t.ID, err)
		}
		cat := "OUTSIDE"
		if privateSpace.V4.ContainsAddr(addr) {
			cat = "PRIVATE"
		} else if ruSpace.V4.ContainsAddr(addr) {
			cat = "RU"
		}
		cp := t
		cp.GeoIPCategory = cat
		bound = append(bound, cp)
	}

	pin := SnapshotPin{
		ReleaseSHA:     releaseCommit,
		ManifestSHA256: manifestSHA,
		DatSHA256:      datDigest,
		SourceCommit:   manifest.SourceCommit,
	}
	return pin, bound, nil
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func errorCategory(err error) string {
	if err == nil {
		return ""
	}
	if isTimeoutError(err) {
		return "TimeoutError"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNSError"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "OpError"
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "SSLCertVerificationError"
	}
	return fmt.Sprintf("%T", err)
}

// MeasureExact performs a single bounded exact-target probe (DNS -> TCP -> TLS -> HTTP HEAD)
// without following redirects, matching v41_vpn_exact_probe.py measure_exact.
func MeasureExact(
	ctx context.Context,
	target ExactTarget,
	timeout time.Duration,
	approved []ExactTarget,
	deps *ExactMeasureDeps,
) (TargetObservation, error) {
	if _, err := AuthorizeExactTargets([]ExactTarget{target}, approved); err != nil {
		return TargetObservation{}, err
	}
	if timeout <= 0 || timeout > MaxProbeTimeout {
		return TargetObservation{}, fmt.Errorf("probe timeout must be within %s (got %s)", MaxProbeTimeout, timeout)
	}

	d := defaultExactMeasureDeps()
	if deps != nil {
		if deps.Resolve != nil {
			d.Resolve = deps.Resolve
		}
		if deps.Dial != nil {
			d.Dial = deps.Dial
		}
		if deps.TLSHandshake != nil {
			d.TLSHandshake = deps.TLSHandshake
		}
		if deps.HTTPHead != nil {
			d.HTTPHead = deps.HTTPHead
		}
	}

	row := NewTargetObservation(target)
	host := target.Domain
	if host != "" {
		rctx, rcancel := context.WithTimeout(ctx, timeout)
		v4, v6, err := d.Resolve(rctx, host)
		rcancel()
		if err != nil {
			row.DNS = "PROBE_ERROR"
			row.Errors["dns"] = errorCategory(err)
		} else {
			if len(v4) > 0 || len(v6) > 0 {
				row.DNS = "DNS_ANSWER"
			} else {
				row.DNS = "DNS_NO_ANSWER"
			}
			if v4 == nil {
				v4 = []string{}
			}
			if v6 == nil {
				v6 = []string{}
			}
			row.DNSA = v4
			row.DNSAAAA = v6
			matched := false
			for _, ip := range v4 {
				if ip == target.IP {
					matched = true
					break
				}
			}
			row.DNSMatchesTarget = &matched
		}
	}

	addr := net.JoinHostPort(target.IP, strconv.Itoa(target.Port))
	conn, err := d.Dial(ctx, addr, timeout)
	if err != nil {
		if isTimeoutError(err) {
			row.TCP = "TCP_TIMEOUT"
		} else {
			row.TCP = "PROBE_ERROR"
			row.Errors["tcp"] = errorCategory(err)
		}
		return row, nil
	}
	row.TCP = "TCP_OK"

	activeConn := conn
	defer func() {
		if activeConn != nil {
			_ = activeConn.Close()
		}
	}()

	if host == "" {
		return row, nil
	}

	tlsConn, err := d.TLSHandshake(ctx, activeConn, host, timeout)
	if err != nil {
		row.TLS = "PROBE_ERROR"
		row.Errors["tls"] = errorCategory(err)
		return row, nil
	}
	activeConn = tlsConn
	row.TLS = "TLS_OK"

	_ = activeConn.SetDeadline(time.Now().Add(timeout))
	status, err := d.HTTPHead(activeConn, host, target.Port)
	if err != nil {
		row.HTTP = "PROBE_ERROR"
		row.Errors["http"] = errorCategory(err)
		return row, nil
	}
	row.HTTPStatus = &status
	if status >= 300 && status < 400 {
		row.HTTP = "REDIRECT_REJECTED"
	} else {
		row.HTTP = "HTTP_OK"
	}
	return row, nil
}
