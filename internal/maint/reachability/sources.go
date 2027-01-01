package reachability

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultGlobalpingBaseURL = "https://api.globalping.io"
	defaultVPNGateListURL    = "https://www.vpngate.net/api/iphone/"
	defaultMaxResponseBytes  = 4 << 20
	defaultProbeHTTPTimeout  = 10 * time.Second
)

// knownBlockIndicators matches well-known Russian ISP block-page redirect hosts or body markers.
var knownBlockIndicators = []string{
	"warning.rt.ru",
	"block.mts.ru",
	"blocked.mts.ru",
	"eais.rkn.gov.ru",
	"fz139",
	"blackhole.beeline.ru",
	"lawfilter.ertelecom.ru",
	"zapret-info",
	"access restricted by court decision",
	"доступ к запрашиваемому ресурсу ограничен",
}

// VantageExecutor executes the 4-layer check suite (DNS A/AAAA, TCP/443, TLS+SNI, HTTP)
// from a specific public RU vantage point. In unit tests, this is backed by local mocks.
type VantageExecutor interface {
	Execute(ctx context.Context, vantage VantageInfo, target Target, now time.Time) Observation
}

// VantageInfo identifies a public Russian vantage point (e.g. a VPN Gate RU relay or public RU probe).
type VantageInfo struct {
	Source         string
	Collector      string
	RUASN          uint32
	OperatorName   string
	EgressIP       string
	EgressCountry  string
	EgressVerified bool
	EvidenceURL    string
}

// DirectCheckDeps allows injecting offline mock resolvers, dialers, and TLS settings.
type DirectCheckDeps struct {
	LookupIPAddr   func(ctx context.Context, host string) ([]netip.Addr, error)
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig      *tls.Config
	ControlCheck   func(ctx context.Context) bool
	HTTPTimeout    time.Duration
	ConnectTimeout time.Duration
}

// DirectCheckRunner implements VantageExecutor by executing DNS A/AAAA, TCP/443,
// TLS handshake with explicit SNI, and HTTP availability checks via DirectCheckDeps.
type DirectCheckRunner struct {
	Deps DirectCheckDeps
}

// Execute runs the full 4-layer check suite for target from vantage.
func (r *DirectCheckRunner) Execute(ctx context.Context, vantage VantageInfo, target Target, now time.Time) Observation {
	obs := Observation{
		Source:         vantage.Source,
		Tier:           TierPrimary,
		Collector:      vantage.Collector,
		RUASN:          vantage.RUASN,
		OperatorName:   vantage.OperatorName,
		EgressIP:       vantage.EgressIP,
		EgressCountry:  strings.ToUpper(strings.TrimSpace(vantage.EgressCountry)),
		EgressVerified: vantage.EgressVerified,
		ObservedAt:     now.UTC(),
		EvidenceURL:    vantage.EvidenceURL,
		Status:         ObsUnknown,
	}

	if r == nil {
		obs.UnknownReason = "MISSING_EXECUTOR"
		return obs
	}

	// Verify vantage control probe first; a degraded vantage point MUST yield UNKNOWN.
	controlOK := true
	if r.Deps.ControlCheck != nil {
		controlOK = r.Deps.ControlCheck(ctx)
	}
	obs.ControlOK = controlOK
	if !controlOK {
		obs.Status = ObsUnknown
		obs.UnknownReason = "VANTAGE_CONTROL_FAILED"
		return obs
	}

	// 0. Guard against empty or aggregated-CIDR targets without a concrete host or domain.
	if strings.TrimSpace(target.Domain) == "" && strings.TrimSpace(target.IP) == "" {
		obs.Status = ObsUnknown
		if strings.TrimSpace(target.Prefix) != "" {
			obs.UnknownReason = "NO_CONCRETE_HOST_FOR_PREFIX"
		} else {
			obs.UnknownReason = "EMPTY_TARGET"
		}
		return obs
	}

	// 1. DNS A/AAAA check (when domain is set)
	resolvedIP := target.IP
	if target.Domain != "" {
		obs.DNS.Performed = true
		lookup := r.Deps.LookupIPAddr
		if lookup == nil {
			obs.DNS.StatusA = "ERROR"
			obs.DNS.StatusAAAA = "ERROR"
			obs.DNS.Error = "no DNS resolver configured"
			obs.Status = ObsUnknown
			obs.UnknownReason = "VANTAGE_DNS_RESOLVER_UNAVAILABLE"
			return obs
		}
		addrs, err := lookup(ctx, target.Domain)
		if err != nil {
			obs.DNS.StatusA = "ERROR"
			obs.DNS.StatusAAAA = "ERROR"
			obs.DNS.Error = err.Error()
			if isNXDomainOrBlockedDNS(err) {
				obs.DNS.StatusA = "NXDOMAIN"
				obs.DNS.StatusAAAA = "NXDOMAIN"
				obs.Status = ObsUnreachable
				obs.FailureLayer = FailureDNSBlocked
			} else {
				obs.Status = ObsUnknown
				obs.UnknownReason = "DNS_QUERY_FAILED"
			}
			obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
			return obs
		}
		v4Set, v6Set := map[string]bool{}, map[string]bool{}
		tampered := false
		for _, addr := range addrs {
			addr = addr.Unmap()
			if !isPublicGlobalAddr(addr) {
				tampered = true
			}
			if addr.Is4() {
				v4Set[addr.String()] = true
			} else if addr.Is6() {
				v6Set[addr.String()] = true
			}
		}
		obs.DNS.A = sortedMapKeys(v4Set)
		obs.DNS.AAAA = sortedMapKeys(v6Set)
		if len(obs.DNS.A) > 0 {
			obs.DNS.StatusA = "OK"
		} else {
			obs.DNS.StatusA = "NODATA"
		}
		if len(obs.DNS.AAAA) > 0 {
			obs.DNS.StatusAAAA = "OK"
		} else {
			obs.DNS.StatusAAAA = "NO_AAAA"
		}
		if tampered {
			obs.DNS.Tampered = true
			obs.DNS.StatusA = "TAMPERED"
			obs.Status = ObsUnreachable
			obs.FailureLayer = FailureDNSTampered
			obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
			return obs
		}
		if resolvedIP == "" {
			if len(obs.DNS.A) > 0 {
				resolvedIP = obs.DNS.A[0]
			} else if len(obs.DNS.AAAA) > 0 {
				resolvedIP = obs.DNS.AAAA[0]
			}
		}
	}

	if resolvedIP == "" {
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureDNSBlocked
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		return obs
	}

	// 2. TCP/443 check
	port := target.EffectivePort()
	obs.TCP443.Performed = true
	obs.TCP443.Port = port
	dialFn := r.Deps.DialContext
	if dialFn == nil {
		obs.TCP443.ErrorKind = "ERROR"
		obs.TCP443.Error = "no TCP dialer configured"
		obs.Status = ObsUnknown
		obs.UnknownReason = "VANTAGE_DIALER_UNAVAILABLE"
		return obs
	}
	connectTimeout := r.Deps.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, connectTimeout)
	start := time.Now()
	conn, err := dialFn(dialCtx, "tcp", net.JoinHostPort(resolvedIP, strconv.Itoa(int(port))))
	latency := time.Since(start)
	dialCancel()
	obs.TCP443.LatencyMS = latency.Milliseconds()
	if err != nil {
		obs.TCP443.Connected = false
		obs.TCP443.Error = err.Error()
		obs.TCP443.ErrorKind = classifyDialError(err)
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureIPLayerDenied
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		return obs
	}
	obs.TCP443.Connected = true
	obs.TCP443.ErrorKind = "OK"

	// 3. TLS handshake with explicit SNI
	sni := target.EffectiveSNI()
	obs.TLSSNI.Performed = true
	obs.TLSSNI.SNI = sni
	var baseTLS tls.Config
	if r.Deps.TLSConfig != nil {
		baseTLS = *r.Deps.TLSConfig.Clone()
	}
	if sni != "" {
		baseTLS.ServerName = sni
	} else if baseTLS.ServerName == "" && !baseTLS.InsecureSkipVerify {
		// For IP-only targets, Go's crypto/tls requires either ServerName or
		// InsecureSkipVerify. Setting ServerName to the literal IP enables
		// standard IP SAN verification without sending an invalid SNI extension.
		baseTLS.ServerName = resolvedIP
	}
	tlsConn := tls.Client(conn, &baseTLS)
	httpTimeout := r.Deps.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = 5 * time.Second
	}
	_ = tlsConn.SetDeadline(time.Now().Add(httpTimeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		obs.TLSSNI.HandshakeOK = false
		obs.TLSSNI.Error = err.Error()
		obs.TLSSNI.ErrorKind, obs.TLSSNI.SNIInterrupted = classifyTLSError(err)
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureTLSSNI
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		return obs
	}
	state := tlsConn.ConnectionState()
	obs.TLSSNI.HandshakeOK = true
	obs.TLSSNI.CertValid = !baseTLS.InsecureSkipVerify
	obs.TLSSNI.TLSVersion = tlsVersionName(state.Version)
	obs.TLSSNI.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	obs.TLSSNI.ErrorKind = "OK"

	// 4. HTTP availability over the established TLS+SNI connection
	httpURL := target.EffectiveHTTPURL()
	obs.HTTP.Performed = true
	obs.HTTP.URL = httpURL
	reqHost := sni
	if reqHost == "" {
		reqHost = resolvedIP
	}
	urlHost := reqHost
	if addr, err := netip.ParseAddr(reqHost); err == nil && addr.Is6() {
		urlHost = "[" + reqHost + "]"
	}
	reqPath := "/"
	if parsed, err := url.Parse(httpURL); err == nil && parsed.RequestURI() != "" {
		reqPath = parsed.RequestURI()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+urlHost+reqPath, nil)
	if err != nil {
		_ = tlsConn.Close()
		obs.HTTP.Error = err.Error()
		obs.Status = ObsUnknown
		obs.UnknownReason = "INVALID_HTTP_REQUEST"
		return obs
	}
	req.Host = reqHost
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-reachability/1.0")
	req.Header.Set("Connection", "close")
	if err := req.Write(tlsConn); err != nil {
		_ = tlsConn.Close()
		obs.HTTP.Error = err.Error()
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureHTTPBlocked
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		return obs
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		_ = tlsConn.Close()
		obs.HTTP.Error = err.Error()
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureHTTPBlocked
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		return obs
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	_ = tlsConn.Close()

	obs.HTTP.StatusCode = resp.StatusCode
	obs.HTTP.RedirectLocation = resp.Header.Get("Location")
	if indicator, blocked := detectBlockPage(resp.StatusCode, obs.HTTP.RedirectLocation, string(bodyBytes)); blocked {
		obs.HTTP.Reachable = false
		obs.HTTP.BlockPageDetected = true
		obs.HTTP.BlockIndicator = indicator
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureHTTPBlocked
	} else if resp.StatusCode >= 100 && resp.StatusCode < 600 {
		obs.HTTP.Reachable = true
		obs.Status = ObsReachable
		obs.FailureLayer = FailureNone
	} else {
		obs.HTTP.Reachable = false
		obs.Status = ObsUnreachable
		obs.FailureLayer = FailureHTTPBlocked
	}
	obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
	return obs
}

// =========================================================================
// 1. Globalping public RU probe source (PRIMARY_RU)
// =========================================================================

const defaultGlobalpingControlTarget = "ya.ru"

// GlobalpingSource probes targets via the public Globalping v1 REST API from RU probes.
// It is the only source enabled out-of-the-box without an external adapter gateway.
type GlobalpingSource struct {
	BaseURL       string
	Token         string // optional Globalping v1 API bearer token (anonymous when empty)
	HTTPClient    *http.Client
	Limit         int           // max RU probes requested per measurement (default 4)
	PollInterval  time.Duration // default 500ms; tests can set 1ms
	MaxPolls      int           // default 8
	ControlTarget string        // RU control target verified on the same probes (default "ya.ru")
	ControlOK     *bool         // optional override for testing control probe state
}

func redactTokenError(err error, token string) error {
	if err == nil || token == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, token) {
		return err
	}
	return errors.New(strings.ReplaceAll(msg, token, "[REDACTED]"))
}

func (s *GlobalpingSource) Name() string     { return SourceGlobalping }
func (s *GlobalpingSource) Tier() SourceTier { return TierPrimary }

type globalpingMeasurementReq struct {
	Type               string         `json:"type"`
	Target             string         `json:"target"`
	Locations          any            `json:"locations"` // []globalpingLocation or previous measurement ID string
	Limit              int            `json:"limit,omitempty"`
	MeasurementOptions map[string]any `json:"measurementOptions,omitempty"`
}

type globalpingLocation struct {
	Country string `json:"country"`
}

type globalpingProbeKey struct {
	ASN     uint32
	City    string
	Network string
}

func makeGlobalpingProbeKey(asn uint32, city, network string) globalpingProbeKey {
	return globalpingProbeKey{
		ASN:     asn,
		City:    strings.ToLower(strings.TrimSpace(city)),
		Network: strings.ToLower(strings.TrimSpace(network)),
	}
}

type globalpingCreateResp struct {
	ID string `json:"id"`
}

type globalpingMeasurementResp struct {
	ID      string                  `json:"id"`
	Status  string                  `json:"status"`
	Results []globalpingProbeResult `json:"results"`
}

type globalpingProbeResult struct {
	Probe struct {
		Country   string   `json:"country"`
		City      string   `json:"city"`
		ASN       uint32   `json:"asn"`
		Network   string   `json:"network"`
		IPAddress string   `json:"ipAddress,omitempty"`
		Resolvers []string `json:"resolvers,omitempty"`
	} `json:"probe"`
	Result struct {
		Status          string         `json:"status"` // finished, failed, offline
		RawOutput       string         `json:"rawOutput,omitempty"`
		StatusCode      int            `json:"statusCode,omitempty"`
		StatusCodeName  string         `json:"statusCodeName,omitempty"`
		ResolvedAddress string         `json:"resolvedAddress,omitempty"`
		Headers         map[string]any `json:"headers,omitempty"`
		TLS             *struct {
			Authorized bool   `json:"authorized"`
			Protocol   string `json:"protocol"`
			CipherName string `json:"cipherName"`
			Error      string `json:"error,omitempty"`
		} `json:"tls,omitempty"`
		Answers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"answers,omitempty"`
		Timings *struct {
			Total int64 `json:"total"`
			TCP   int64 `json:"tcp"`
			TLS   int64 `json:"tls"`
		} `json:"timings,omitempty"`
		Error string `json:"error,omitempty"`
	} `json:"result"`
}

// Probe executes DNS (A/AAAA) and HTTPS (TCP/443 + TLS SNI + HTTP) measurements via Globalping.
func (s *GlobalpingSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	baseURL := strings.TrimRight(s.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultGlobalpingBaseURL
	}
	client := httpClientOrDefault(s.HTTPClient)
	limit := s.Limit
	if limit <= 0 {
		limit = 4
	}
	pollInterval := s.PollInterval
	if pollInterval <= 0 {
		pollInterval = 500 * time.Millisecond
	}
	maxPolls := s.MaxPolls
	if maxPolls <= 0 {
		maxPolls = 8
	}

	probeTarget := strings.TrimSpace(target.Domain)
	if probeTarget == "" {
		probeTarget = strings.TrimSpace(target.IP)
	}
	if probeTarget == "" {
		reason := "EMPTY_TARGET"
		if strings.TrimSpace(target.Prefix) != "" {
			reason = "NO_CONCRETE_HOST_FOR_PREFIX"
		}
		return []Observation{unknownObservation(SourceGlobalping, TierPrimary, "globalping", now, reason)}
	}

	// Pin all subsequent measurements (AAAA, HTTP, control probe) to the exact
	// probe set selected by the first measurement via Globalping's measurementId
	// locations syntax so DNS, HTTP, and control results match the same RU probes.
	anchorMeasurementID := ""
	nextLocations := func() (any, int) {
		if anchorMeasurementID != "" {
			return anchorMeasurementID, 0
		}
		return []globalpingLocation{{Country: "RU"}}, limit
	}

	// Run DNS A and DNS AAAA (if domain) on the pinned RU probe set.
	dnsByProbe := map[globalpingProbeKey]DNSCheckResult{}
	dnsByASN := map[uint32]DNSCheckResult{}
	if strings.TrimSpace(target.Domain) != "" {
		for _, qType := range []string{"A", "AAAA"} {
			locs, reqLimit := nextLocations()
			mResp, err := s.runMeasurement(ctx, client, baseURL, globalpingMeasurementReq{
				Type:               "dns",
				Target:             target.Domain,
				Locations:          locs,
				Limit:              reqLimit,
				MeasurementOptions: map[string]any{"query": map[string]any{"type": qType}},
			}, pollInterval, maxPolls)
			if err != nil {
				continue
			}
			if anchorMeasurementID == "" && strings.TrimSpace(mResp.ID) != "" {
				anchorMeasurementID = strings.TrimSpace(mResp.ID)
			}
			for _, pr := range mResp.Results {
				if pr.Probe.ASN == 0 || !strings.EqualFold(pr.Probe.Country, "RU") {
					continue
				}
				pkey := makeGlobalpingProbeKey(pr.Probe.ASN, pr.Probe.City, pr.Probe.Network)
				entry := dnsByProbe[pkey]
				entry.Performed = true
				if pr.Result.Status != "finished" {
					if qType == "A" {
						entry.StatusA = "ERROR"
					} else {
						entry.StatusAAAA = "ERROR"
					}
					entry.Error = pr.Result.Error
				} else {
					var ips []string
					for _, ans := range pr.Result.Answers {
						if !strings.EqualFold(ans.Type, qType) {
							continue
						}
						if addr, err := netip.ParseAddr(strings.TrimSpace(ans.Value)); err == nil {
							addr = addr.Unmap()
							if !isPublicGlobalAddr(addr) {
								entry.Tampered = true
							}
							ips = append(ips, addr.String())
						}
					}
					sort.Strings(ips)
					if qType == "A" {
						entry.A = ips
						if entry.Tampered {
							entry.StatusA = "TAMPERED"
						} else if len(ips) > 0 {
							entry.StatusA = "OK"
						} else {
							entry.StatusA = "NODATA"
						}
					} else {
						entry.AAAA = ips
						if len(ips) > 0 {
							entry.StatusAAAA = "OK"
						} else {
							entry.StatusAAAA = "NO_AAAA"
						}
					}
				}
				dnsByProbe[pkey] = entry
				dnsByASN[pr.Probe.ASN] = entry
			}
		}
	}

	httpOpts := map[string]any{
		"protocol": "HTTPS",
		"port":     int(target.EffectivePort()),
		"request": map[string]any{
			"method": "GET",
			"path":   "/",
		},
	}
	if sni := target.EffectiveSNI(); sni != "" {
		httpOpts["request"].(map[string]any)["host"] = sni
	}
	httpLocs, httpLimit := nextLocations()
	mResp, err := s.runMeasurement(ctx, client, baseURL, globalpingMeasurementReq{
		Type:               "http",
		Target:             probeTarget,
		Locations:          httpLocs,
		Limit:              httpLimit,
		MeasurementOptions: httpOpts,
	}, pollInterval, maxPolls)
	if err != nil {
		return []Observation{unknownObservation(SourceGlobalping, TierPrimary, "globalping", now, "VANTAGE_UNAVAILABLE: "+err.Error())}
	}
	if len(mResp.Results) == 0 {
		return []Observation{unknownObservation(SourceGlobalping, TierPrimary, "globalping", now, "NO_RU_PROBES_AVAILABLE")}
	}
	if anchorMeasurementID == "" && strings.TrimSpace(mResp.ID) != "" {
		anchorMeasurementID = strings.TrimSpace(mResp.ID)
	}

	// Verify per-probe RU control target health on the exact same probe set unless
	// ControlOK is explicitly overridden by tests. Degraded probes fail closed to UNKNOWN.
	controlByProbe := map[globalpingProbeKey]bool{}
	controlByASN := map[uint32]bool{}
	var ctrlResults []globalpingProbeResult
	controlMeasurementOK := false
	if s.ControlOK == nil {
		ctrlTarget := strings.TrimSpace(s.ControlTarget)
		if ctrlTarget == "" {
			ctrlTarget = defaultGlobalpingControlTarget
		}
		ctrlLocs, ctrlLimit := nextLocations()
		ctrlResp, ctrlErr := s.runMeasurement(ctx, client, baseURL, globalpingMeasurementReq{
			Type:      "http",
			Target:    ctrlTarget,
			Locations: ctrlLocs,
			Limit:     ctrlLimit,
			MeasurementOptions: map[string]any{
				"protocol": "HTTPS",
				"port":     443,
				"request": map[string]any{
					"method": "HEAD",
					"path":   "/",
					"host":   ctrlTarget,
				},
			},
		}, pollInterval, maxPolls)
		if ctrlErr == nil && ctrlResp != nil {
			controlMeasurementOK = true
			ctrlResults = ctrlResp.Results
			for _, cr := range ctrlResp.Results {
				if cr.Probe.ASN == 0 || !strings.EqualFold(cr.Probe.Country, "RU") {
					continue
				}
				ok := cr.Result.Status == "finished" && cr.Result.StatusCode >= 100 && cr.Result.StatusCode < 600
				pkey := makeGlobalpingProbeKey(cr.Probe.ASN, cr.Probe.City, cr.Probe.Network)
				if prev, exists := controlByProbe[pkey]; exists {
					controlByProbe[pkey] = prev && ok
				} else {
					controlByProbe[pkey] = ok
				}
				if prev, exists := controlByASN[cr.Probe.ASN]; exists {
					controlByASN[cr.Probe.ASN] = prev && ok
				} else {
					controlByASN[cr.Probe.ASN] = ok
				}
			}
		}
	}

	out := make([]Observation, 0, len(mResp.Results))
	for i, pr := range mResp.Results {
		// Globalping v1 API does not expose probe.ipAddress for probe privacy.
		// NEVER substitute pr.Probe.Resolvers[0] (e.g. 1.1.1.1/8.8.8.8/private)
		// as EgressIP or mark it EgressVerified: true.
		egress := strings.TrimSpace(pr.Probe.IPAddress)
		egressVerified := false
		if egress != "" {
			if addr, err := netip.ParseAddr(egress); err == nil && isPublicGlobalAddr(addr.Unmap()) {
				egress = addr.Unmap().String()
				egressVerified = strings.EqualFold(pr.Probe.Country, "RU")
			} else {
				egress = ""
			}
		}
		city := strings.ToLower(strings.TrimSpace(pr.Probe.City))
		collector := fmt.Sprintf("globalping:%s:AS%d:%d", city, pr.Probe.ASN, i)
		pkey := makeGlobalpingProbeKey(pr.Probe.ASN, pr.Probe.City, pr.Probe.Network)

		probeControlOK := false
		if s.ControlOK != nil {
			probeControlOK = *s.ControlOK
		} else if controlMeasurementOK {
			if i < len(ctrlResults) && ctrlResults[i].Probe.ASN == pr.Probe.ASN && strings.EqualFold(ctrlResults[i].Probe.City, pr.Probe.City) {
				cr := ctrlResults[i]
				probeControlOK = cr.Result.Status == "finished" && cr.Result.StatusCode >= 100 && cr.Result.StatusCode < 600
			} else if ok, exists := controlByProbe[pkey]; exists {
				probeControlOK = ok
			} else if ok, exists := controlByASN[pr.Probe.ASN]; exists {
				probeControlOK = ok
			}
		}

		dnsResult, hasDNS := dnsByProbe[pkey]
		if !hasDNS {
			dnsResult = dnsByASN[pr.Probe.ASN]
		}
		obs := Observation{
			Source:         SourceGlobalping,
			Tier:           TierPrimary,
			Collector:      collector,
			RUASN:          pr.Probe.ASN,
			OperatorName:   strings.TrimSpace(pr.Probe.Network),
			EgressIP:       egress,
			EgressCountry:  strings.ToUpper(strings.TrimSpace(pr.Probe.Country)),
			EgressVerified: egressVerified,
			ControlOK:      probeControlOK && pr.Result.Status != "offline",
			ObservedAt:     now.UTC(),
			EvidenceURL:    fmt.Sprintf("%s/v1/measurements/%s?asn=%d&probe=%d", baseURL, mResp.ID, pr.Probe.ASN, i),
			DNS:            dnsResult,
			TCP443:         TCPCheckResult{Performed: true, Port: target.EffectivePort()},
			TLSSNI:         TLSCheckResult{Performed: true, SNI: target.EffectiveSNI()},
			HTTP:           HTTPCheckResult{Performed: true, URL: target.EffectiveHTTPURL()},
			Status:         ObsUnknown,
		}
		if !obs.ControlOK || pr.Result.Status == "offline" {
			obs.Status = ObsUnknown
			obs.UnknownReason = "GLOBALPING_PROBE_OFFLINE_OR_CONTROL_FAILED"
			out = append(out, obs)
			continue
		}
		if obs.DNS.Tampered {
			obs.Status = ObsUnreachable
			obs.FailureLayer = FailureDNSTampered
			obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
			out = append(out, obs)
			continue
		}

		if pr.Result.Timings != nil {
			obs.TCP443.LatencyMS = pr.Result.Timings.TCP
		}
		errLower := strings.ToLower(pr.Result.Error + " " + pr.Result.RawOutput)
		switch {
		case pr.Result.Status == "finished" && pr.Result.StatusCode > 0:
			obs.TCP443.Connected = true
			obs.TCP443.ErrorKind = "OK"
			if pr.Result.TLS != nil {
				obs.TLSSNI.HandshakeOK = pr.Result.TLS.Error == ""
				obs.TLSSNI.CertValid = pr.Result.TLS.Authorized
				obs.TLSSNI.TLSVersion = pr.Result.TLS.Protocol
				obs.TLSSNI.CipherSuite = pr.Result.TLS.CipherName
				obs.TLSSNI.Error = pr.Result.TLS.Error
				obs.TLSSNI.ErrorKind = "OK"
			} else {
				obs.TLSSNI.HandshakeOK = true
				obs.TLSSNI.CertValid = true
				obs.TLSSNI.ErrorKind = "OK"
			}
			obs.HTTP.StatusCode = pr.Result.StatusCode
			location := ""
			if pr.Result.Headers != nil {
				if v, ok := pr.Result.Headers["location"].(string); ok {
					location = v
				}
			}
			obs.HTTP.RedirectLocation = location
			if ind, blocked := detectBlockPage(pr.Result.StatusCode, location, pr.Result.RawOutput); blocked {
				obs.HTTP.Reachable = false
				obs.HTTP.BlockPageDetected = true
				obs.HTTP.BlockIndicator = ind
				obs.Status = ObsUnreachable
				obs.FailureLayer = FailureHTTPBlocked
			} else {
				obs.HTTP.Reachable = true
				obs.Status = ObsReachable
			}
		case pr.Result.TLS != nil && pr.Result.TLS.Error != "":
			obs.TCP443.Connected = true
			obs.TCP443.ErrorKind = "OK"
			obs.TLSSNI.HandshakeOK = false
			obs.TLSSNI.Error = pr.Result.TLS.Error
			obs.TLSSNI.SNIInterrupted = true
			obs.TLSSNI.ErrorKind = "SNI_RESET"
			obs.Status = ObsUnreachable
			obs.FailureLayer = FailureTLSSNI
		case strings.Contains(errLower, "tls") || strings.Contains(errLower, "sni") || strings.Contains(errLower, "econnreset"):
			obs.TCP443.Connected = true
			obs.TCP443.ErrorKind = "OK"
			obs.TLSSNI.HandshakeOK = false
			obs.TLSSNI.SNIInterrupted = true
			obs.TLSSNI.ErrorKind = "SNI_RESET"
			obs.TLSSNI.Error = strings.TrimSpace(pr.Result.Error)
			obs.Status = ObsUnreachable
			obs.FailureLayer = FailureTLSSNI
		case pr.Result.Status == "failed" || strings.Contains(errLower, "timeout") || strings.Contains(errLower, "etimedout") || strings.Contains(errLower, "econnrefused") || strings.Contains(errLower, "ehostunreach"):
			obs.TCP443.Connected = false
			obs.TCP443.Error = strings.TrimSpace(pr.Result.Error)
			obs.TCP443.ErrorKind = "TIMEOUT"
			if strings.Contains(errLower, "refused") {
				obs.TCP443.ErrorKind = "REFUSED"
			}
			obs.Status = ObsUnreachable
			obs.FailureLayer = FailureIPLayerDenied
		default:
			obs.Status = ObsUnknown
			obs.UnknownReason = "GLOBALPING_AMBIGUOUS_RESULT"
		}
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		out = append(out, obs)
	}
	return out
}

func (s *GlobalpingSource) runMeasurement(ctx context.Context, client *http.Client, baseURL string, body globalpingMeasurementReq, pollInterval time.Duration, maxPolls int) (*globalpingMeasurementResp, error) {
	token := strings.TrimSpace(s.Token)
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, redactTokenError(err, token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/measurements", bytes.NewReader(payload))
	if err != nil {
		return nil, redactTokenError(err, token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-reachability/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, redactTokenError(err, token)
	}
	raw, readErr := readLimited(resp.Body, defaultMaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, redactTokenError(readErr, token)
	}
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("globalping create HTTP %d", resp.StatusCode)
	}
	var created globalpingCreateResp
	if err := json.Unmarshal(raw, &created); err != nil || strings.TrimSpace(created.ID) == "" {
		return nil, fmt.Errorf("invalid globalping measurement id")
	}

	pollURL := fmt.Sprintf("%s/v1/measurements/%s", baseURL, url.PathEscape(created.ID))
	for attempt := 0; attempt < maxPolls; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(pollInterval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, redactTokenError(ctx.Err(), token)
			}
		}
		getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
		if err != nil {
			return nil, redactTokenError(err, token)
		}
		getReq.Header.Set("Accept", "application/json")
		if token != "" {
			getReq.Header.Set("Authorization", "Bearer "+token)
		}
		getResp, err := client.Do(getReq)
		if err != nil {
			return nil, redactTokenError(err, token)
		}
		getRaw, err := readLimited(getResp.Body, defaultMaxResponseBytes)
		_ = getResp.Body.Close()
		if err != nil {
			return nil, redactTokenError(err, token)
		}
		if getResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("globalping poll HTTP %d", getResp.StatusCode)
		}
		var doc globalpingMeasurementResp
		if err := json.Unmarshal(getRaw, &doc); err != nil {
			return nil, redactTokenError(err, token)
		}
		if doc.Status == "finished" {
			return &doc, nil
		}
	}
	return nil, fmt.Errorf("globalping measurement %s timed out", created.ID)
}

// =========================================================================
// 2. VPN Gate public RU relay source (PRIMARY_RU)
// =========================================================================

// VPNGateRelay represents one Russian public relay parsed from VPN Gate's CSV feed.
type VPNGateRelay struct {
	HostName     string
	IP           string
	Score        int64
	CountryShort string
	Operator     string
	RUASN        uint32
}

// VPNGateSource is a pluggable adapter for Russian public VPN Gate relays.
// VPN Gate does not expose a direct public HTTP probe API: it operates either
// via a configured tunnel VantageExecutor over the public relay directory CSV
// or via an external HTTP probe adapter gateway (V42_RU_PROBE_VPNGATE_URL / AdapterURL).
type VPNGateSource struct {
	Native      *NativeTunnel
	ListURL     string
	AdapterURL  string // optional pluggable HTTP probe adapter gateway (V42_RU_PROBE_VPNGATE_URL)
	HTTPClient  *http.Client
	MaxRelays   int
	ASNResolver func(ctx context.Context, ip string) (uint32, string, error)
	Executor    VantageExecutor
}

func (s *VPNGateSource) Name() string     { return SourceVPNGate }
func (s *VPNGateSource) Tier() SourceTier { return TierPrimary }

func (s *VPNGateSource) nativeTunnel() *NativeTunnel {
	if strings.TrimSpace(s.AdapterURL) != "" || s.Executor != nil {
		return nil
	}
	return s.Native
}

// ParseVPNGateRURelays parses the public VPN Gate CSV feed and returns active RU relays sorted by score.
func ParseVPNGateRURelays(r io.Reader) ([]VPNGateRelay, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 8192), defaultMaxResponseBytes)
	var header []string
	var relays []VPNGateRelay
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line == "*" || strings.HasPrefix(line, "*vpn_servers") {
			continue
		}
		if strings.HasPrefix(line, "#") {
			trimmed := strings.TrimPrefix(line, "#")
			cols, err := csv.NewReader(strings.NewReader(trimmed)).Read()
			if err == nil && len(cols) >= 7 {
				header = cols
			}
			continue
		}
		if len(header) == 0 {
			continue
		}
		row, err := csv.NewReader(strings.NewReader(line)).Read()
		if err != nil || len(row) < 7 {
			continue
		}
		idx := map[string]int{}
		for i, col := range header {
			idx[strings.TrimSpace(col)] = i
		}
		get := func(name string) string {
			i, ok := idx[name]
			if !ok || i >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[i])
		}
		cc := strings.ToUpper(get("CountryShort"))
		if cc != "RU" {
			continue
		}
		ipText := get("IP")
		addr, err := netip.ParseAddr(ipText)
		if err != nil || !isPublicGlobalAddr(addr.Unmap()) {
			continue
		}
		score, _ := strconv.ParseInt(get("Score"), 10, 64)
		relays = append(relays, VPNGateRelay{
			HostName:     get("HostName"),
			IP:           addr.Unmap().String(),
			Score:        score,
			CountryShort: cc,
			Operator:     get("Operator"),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sort.Slice(relays, func(i, j int) bool {
		if relays[i].Score != relays[j].Score {
			return relays[i].Score > relays[j].Score
		}
		return relays[i].IP < relays[j].IP
	})
	return relays, nil
}

// Probe executes target checks either via the configured pluggable AdapterURL
// gateway (V42_RU_PROBE_VPNGATE_URL) or by discovering RU relays from VPN Gate's
// CSV feed and running the 4-layer check through Executor.
func (s *VPNGateSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	if strings.TrimSpace(target.Domain) == "" && strings.TrimSpace(target.IP) == "" {
		reason := "EMPTY_TARGET"
		if strings.TrimSpace(target.Prefix) != "" {
			reason = "NO_CONCRETE_HOST_FOR_PREFIX"
		}
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, reason)}
	}
	if native := s.nativeTunnel(); native != nil {
		return native.probeBatch(ctx, s.Name(), []Target{target}, now)[0]
	}
	if s.Executor == nil {
		if strings.TrimSpace(s.AdapterURL) != "" {
			return probePublicJSONVantage(ctx, httpClientOrDefault(s.HTTPClient), SourceVPNGate, s.AdapterURL, target, now)
		}
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, "VPNGATE_EXECUTOR_NOT_CONFIGURED")}
	}
	listURL := s.ListURL
	if listURL == "" {
		listURL = defaultVPNGateListURL
	}
	client := httpClientOrDefault(s.HTTPClient)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, "VANTAGE_UNAVAILABLE: "+err.Error())}
	}
	resp, err := client.Do(req)
	if err != nil {
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, "VANTAGE_UNAVAILABLE: "+err.Error())}
	}
	raw, readErr := readLimited(resp.Body, defaultMaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, fmt.Sprintf("VPNGATE_DIRECTORY_HTTP_%d", resp.StatusCode))}
	}
	relays, err := ParseVPNGateRURelays(bytes.NewReader(raw))
	if err != nil || len(relays) == 0 {
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, "NO_RU_VPNGATE_RELAYS")}
	}
	maxRelays := s.MaxRelays
	if maxRelays <= 0 {
		maxRelays = 3
	}
	out := make([]Observation, 0, min(len(relays), maxRelays))
	seenASN := map[uint32]bool{}
	for _, relay := range relays {
		if len(out) >= maxRelays {
			break
		}
		ruASN := relay.RUASN
		opName := relay.Operator
		if s.ASNResolver != nil {
			resolvedASN, resolvedOp, err := s.ASNResolver(ctx, relay.IP)
			if err == nil && resolvedASN > 0 {
				ruASN = resolvedASN
				if resolvedOp != "" {
					opName = resolvedOp
				}
			}
		}
		if ruASN == 0 || seenASN[ruASN] {
			continue
		}
		seenASN[ruASN] = true
		vantage := VantageInfo{
			Source:         SourceVPNGate,
			Collector:      "vpngate:" + relay.HostName,
			RUASN:          ruASN,
			OperatorName:   opName,
			EgressIP:       relay.IP,
			EgressCountry:  "RU",
			EgressVerified: true,
			EvidenceURL:    listURL,
		}
		obs := s.Executor.Execute(ctx, vantage, target, now)
		obs.Source = SourceVPNGate
		obs.Tier = TierPrimary
		out = append(out, obs)
	}
	if len(out) == 0 {
		return []Observation{unknownObservation(SourceVPNGate, TierPrimary, "vpngate", now, "NO_VERIFIED_RU_ASN_RELAYS")}
	}
	return out
}

// =========================================================================
// 3. Obratno & Verified Public RU Vantage HTTP JSON Sources (PRIMARY_RU)
// =========================================================================

// PublicProbePayload is the canonical JSON schema returned by Obratno and other
// verified public RU vantage HTTP probe adapters.
type PublicProbePayload struct {
	VantageResults []PublicProbeEntry `json:"results"`
}

// PublicProbeEntry represents one RU vantage point observation in JSON form.
type PublicProbeEntry struct {
	Collector      string          `json:"collector"`
	RUASN          uint32          `json:"ru_asn"`
	OperatorName   string          `json:"operator_name,omitempty"`
	EgressIP       string          `json:"egress_ip"`
	EgressCountry  string          `json:"egress_country"`
	EgressVerified bool            `json:"egress_verified"`
	ControlOK      bool            `json:"control_ok"`
	ObservedAt     string          `json:"observed_at,omitempty"`
	EvidenceURL    string          `json:"evidence_url,omitempty"`
	DNS            DNSCheckResult  `json:"dns"`
	TCP443         TCPCheckResult  `json:"tcp443"`
	TLSSNI         TLSCheckResult  `json:"tls_sni"`
	HTTP           HTTPCheckResult `json:"http"`
	Status         string          `json:"status,omitempty"`
	FailureLayer   string          `json:"failure_layer,omitempty"`
	UnknownReason  string          `json:"unknown_reason,omitempty"`
}

// ObratnoSource is a pluggable adapter for Obratno RU vantage probes.
// Obratno does not expose an unauthenticated public HTTP API out-of-the-box;
// configure BaseURL via V42_RU_PROBE_OBRATNO_URL pointing to a compatible
// PublicProbePayload adapter gateway.
type ObratnoSource struct {
	Native     *NativeTunnel
	BaseURL    string
	HTTPClient *http.Client
}

func (s *ObratnoSource) Name() string     { return SourceObratno }
func (s *ObratnoSource) Tier() SourceTier { return TierPrimary }

func (s *ObratnoSource) nativeTunnel() *NativeTunnel {
	if strings.TrimSpace(s.BaseURL) != "" {
		return nil
	}
	return s.Native
}

// Probe executes a target check via Obratno's public RU vantage points.
func (s *ObratnoSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	if native := s.nativeTunnel(); native != nil {
		return native.probeBatch(ctx, s.Name(), []Target{target}, now)[0]
	}
	if strings.TrimSpace(s.BaseURL) == "" {
		return []Observation{unknownObservation(SourceObratno, TierPrimary, "obratno", now, "OBRATNO_ENDPOINT_NOT_CONFIGURED")}
	}
	return probePublicJSONVantage(ctx, httpClientOrDefault(s.HTTPClient), SourceObratno, s.BaseURL, target, now)
}

// PublicRUVantageEndpoint configures an additional verified public Russian vantage point.
type PublicRUVantageEndpoint struct {
	Name        string
	EndpointURL string
	Executor    VantageExecutor
	Vantage     VantageInfo
}

// PublicRUVantageSource queries one or more additional verified public Russian vantage points.
type PublicRUVantageSource struct {
	Endpoints  []PublicRUVantageEndpoint
	HTTPClient *http.Client
}

func (s *PublicRUVantageSource) Name() string     { return SourcePublicRUVantage }
func (s *PublicRUVantageSource) Tier() SourceTier { return TierPrimary }

// Probe queries every configured verified public RU vantage point.
func (s *PublicRUVantageSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	if len(s.Endpoints) == 0 {
		return []Observation{unknownObservation(SourcePublicRUVantage, TierPrimary, "public_ru_vantage", now, "NO_PUBLIC_RU_VANTAGES_CONFIGURED")}
	}
	client := httpClientOrDefault(s.HTTPClient)
	out := make([]Observation, 0, len(s.Endpoints))
	for _, ep := range s.Endpoints {
		if ep.Executor != nil {
			v := ep.Vantage
			if v.Source == "" {
				v.Source = SourcePublicRUVantage
			}
			if v.Collector == "" {
				v.Collector = ep.Name
			}
			obs := ep.Executor.Execute(ctx, v, target, now)
			obs.Source = SourcePublicRUVantage
			obs.Tier = TierPrimary
			out = append(out, obs)
			continue
		}
		if strings.TrimSpace(ep.EndpointURL) != "" {
			out = append(out, probePublicJSONVantage(ctx, client, SourcePublicRUVantage, ep.EndpointURL, target, now)...)
		}
	}
	return out
}

func probePublicJSONVantage(ctx context.Context, client *http.Client, sourceName, baseURL string, target Target, now time.Time) []Observation {
	if strings.TrimSpace(target.Domain) == "" && strings.TrimSpace(target.IP) == "" {
		reason := "EMPTY_TARGET"
		if strings.TrimSpace(target.Prefix) != "" {
			reason = "NO_CONCRETE_HOST_FOR_PREFIX"
		}
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, reason)}
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/") + "/check")
	if err != nil {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, "INVALID_ENDPOINT_URL")}
	}
	q := u.Query()
	if target.Domain != "" {
		q.Set("domain", target.Domain)
	}
	if target.IP != "" {
		q.Set("ip", target.IP)
	}
	if sni := target.EffectiveSNI(); sni != "" {
		q.Set("sni", sni)
	}
	q.Set("port", strconv.Itoa(int(target.EffectivePort())))
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, "REQUEST_BUILD_FAILED")}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-reachability/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, "VANTAGE_UNAVAILABLE: "+err.Error())}
	}
	raw, readErr := readLimited(resp.Body, defaultMaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, fmt.Sprintf("VANTAGE_HTTP_%d", resp.StatusCode))}
	}
	var payload PublicProbePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, "VANTAGE_INVALID_JSON")}
	}
	if len(payload.VantageResults) == 0 {
		return []Observation{unknownObservation(sourceName, TierPrimary, sourceName, now, "VANTAGE_EMPTY_RESULTS")}
	}
	out := make([]Observation, 0, len(payload.VantageResults))
	for i, item := range payload.VantageResults {
		obsTime := now.UTC()
		if item.ObservedAt != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, item.ObservedAt); err == nil {
				obsTime = parsed.UTC()
			}
		}
		collector := strings.TrimSpace(item.Collector)
		if collector == "" {
			collector = fmt.Sprintf("%s:AS%d:%d", sourceName, item.RUASN, i)
		}
		obs := Observation{
			Source:         sourceName,
			Tier:           TierPrimary,
			Collector:      collector,
			RUASN:          item.RUASN,
			OperatorName:   strings.TrimSpace(item.OperatorName),
			EgressIP:       strings.TrimSpace(item.EgressIP),
			EgressCountry:  strings.ToUpper(strings.TrimSpace(item.EgressCountry)),
			EgressVerified: item.EgressVerified,
			ControlOK:      item.ControlOK,
			ObservedAt:     obsTime,
			EvidenceURL:    item.EvidenceURL,
			DNS:            item.DNS,
			TCP443:         item.TCP443,
			TLSSNI:         item.TLSSNI,
			HTTP:           item.HTTP,
			Status:         parseObservationStatus(item.Status),
			FailureLayer:   FailureLayer(strings.TrimSpace(item.FailureLayer)),
			UnknownReason:  strings.TrimSpace(item.UnknownReason),
		}
		if obs.EvidenceURL == "" {
			obs.EvidenceURL = u.String()
		}
		if !obs.ControlOK {
			obs.Status = ObsUnknown
			if obs.UnknownReason == "" {
				obs.UnknownReason = "VANTAGE_CONTROL_FAILED"
			}
		} else if obs.Status == "" {
			obs.Status, obs.FailureLayer = deriveStatusFromChecks(obs)
		}
		obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
		out = append(out, obs)
	}
	return out
}

// =========================================================================
// 4. Auxiliary-only evidence sources: Cheburcheck & RKN Test (AUXILIARY_ONLY)
// =========================================================================

// AuxiliaryCheckPayload is the JSON schema parsed from Cheburcheck or RKN Test.
type AuxiliaryCheckPayload struct {
	Blocked      *bool  `json:"blocked,omitempty"`
	Reachable    *bool  `json:"reachable,omitempty"`
	Status       string `json:"status,omitempty"`
	FailureLayer string `json:"failure_layer,omitempty"`
	Details      string `json:"details,omitempty"`
	ObservedAt   string `json:"observed_at,omitempty"`
	EvidenceURL  string `json:"evidence_url,omitempty"`
}

// CheburcheckSource is a pluggable auxiliary-only adapter configured via
// V42_RU_AUX_CHEBURCHECK_URL (no direct public HTTP API out-of-the-box).
// It provides corroborating diagnostics only and can NEVER decide inclusion
// or exclusion without primary RU probes.
type CheburcheckSource struct {
	BaseURL    string
	HTTPClient *http.Client
}

func (s *CheburcheckSource) Name() string     { return SourceCheburcheck }
func (s *CheburcheckSource) Tier() SourceTier { return TierAuxiliary }

func (s *CheburcheckSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	if strings.TrimSpace(s.BaseURL) == "" {
		return []Observation{unknownObservation(SourceCheburcheck, TierAuxiliary, "cheburcheck", now, "AUXILIARY_ENDPOINT_NOT_CONFIGURED")}
	}
	return []Observation{probeAuxiliaryJSON(ctx, httpClientOrDefault(s.HTTPClient), SourceCheburcheck, s.BaseURL, target, now)}
}

// RKNTestSource is a pluggable auxiliary-only adapter configured via
// V42_RU_AUX_RKNTEST_URL (no direct public HTTP API out-of-the-box).
// It provides corroborating diagnostics only and can NEVER decide inclusion
// or exclusion without primary RU probes.
type RKNTestSource struct {
	BaseURL    string
	HTTPClient *http.Client
}

func (s *RKNTestSource) Name() string     { return SourceRKNTest }
func (s *RKNTestSource) Tier() SourceTier { return TierAuxiliary }

func (s *RKNTestSource) Probe(ctx context.Context, target Target, now time.Time) []Observation {
	if strings.TrimSpace(s.BaseURL) == "" {
		return []Observation{unknownObservation(SourceRKNTest, TierAuxiliary, "rkntest", now, "AUXILIARY_ENDPOINT_NOT_CONFIGURED")}
	}
	return []Observation{probeAuxiliaryJSON(ctx, httpClientOrDefault(s.HTTPClient), SourceRKNTest, s.BaseURL, target, now)}
}

func probeAuxiliaryJSON(ctx context.Context, client *http.Client, sourceName, baseURL string, target Target, now time.Time) Observation {
	obs := unknownObservation(sourceName, TierAuxiliary, sourceName, now, "")
	obs.AuxiliaryOnly = true
	u, err := url.Parse(strings.TrimRight(baseURL, "/") + "/check")
	if err != nil {
		obs.UnknownReason = "INVALID_AUXILIARY_URL"
		return obs
	}
	q := u.Query()
	if target.Domain != "" {
		q.Set("domain", target.Domain)
	}
	if target.IP != "" {
		q.Set("ip", target.IP)
	}
	u.RawQuery = q.Encode()
	obs.EvidenceURL = u.String()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		obs.UnknownReason = "AUXILIARY_REQUEST_FAILED"
		return obs
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		obs.UnknownReason = "AUXILIARY_UNAVAILABLE: " + err.Error()
		return obs
	}
	raw, readErr := readLimited(resp.Body, defaultMaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		obs.UnknownReason = fmt.Sprintf("AUXILIARY_HTTP_%d", resp.StatusCode)
		return obs
	}
	var payload AuxiliaryCheckPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		obs.UnknownReason = "AUXILIARY_INVALID_JSON"
		return obs
	}
	if payload.ObservedAt != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, payload.ObservedAt); err == nil {
			obs.ObservedAt = parsed.UTC()
		}
	}
	if payload.EvidenceURL != "" {
		obs.EvidenceURL = payload.EvidenceURL
	}
	obs.ControlOK = true
	obs.Notes = strings.TrimSpace(payload.Details)
	obs.FailureLayer = FailureLayer(strings.TrimSpace(payload.FailureLayer))
	switch {
	case payload.Blocked != nil && *payload.Blocked:
		obs.Status = ObsUnreachable
		if obs.FailureLayer == FailureNone {
			obs.FailureLayer = FailureHTTPBlocked
		}
	case payload.Reachable != nil && *payload.Reachable:
		obs.Status = ObsReachable
	case strings.EqualFold(payload.Status, "REACHABLE") || strings.EqualFold(payload.Status, "OK"):
		obs.Status = ObsReachable
	case strings.EqualFold(payload.Status, "BLOCKED") || strings.EqualFold(payload.Status, "UNREACHABLE"):
		obs.Status = ObsUnreachable
	default:
		obs.Status = ObsUnknown
		obs.UnknownReason = "AUXILIARY_AMBIGUOUS_STATUS"
	}
	obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
	return obs
}

// =========================================================================
// Helper utilities
// =========================================================================

func unknownObservation(source string, tier SourceTier, collector string, now time.Time, reason string) Observation {
	return Observation{
		Source:        source,
		Tier:          tier,
		AuxiliaryOnly: tier == TierAuxiliary,
		Collector:     collector,
		ObservedAt:    now.UTC(),
		Status:        ObsUnknown,
		UnknownReason: reason,
	}
}

func httpClientOrDefault(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{
		Timeout: defaultProbeHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return b, nil
}

func parseObservationStatus(raw string) ObservationStatus {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "REACHABLE", "OK":
		return ObsReachable
	case "UNREACHABLE", "BLOCKED", "DENIED":
		return ObsUnreachable
	case "UNKNOWN":
		return ObsUnknown
	default:
		return ""
	}
}

func deriveStatusFromChecks(obs Observation) (ObservationStatus, FailureLayer) {
	if obs.DNS.Performed && obs.DNS.Tampered {
		return ObsUnreachable, FailureDNSTampered
	}
	if obs.DNS.Performed && (obs.DNS.StatusA == "NXDOMAIN" || obs.DNS.StatusA == "BLOCKED") && len(obs.DNS.A) == 0 && len(obs.DNS.AAAA) == 0 {
		return ObsUnreachable, FailureDNSBlocked
	}
	if obs.TCP443.Performed && !obs.TCP443.Connected {
		return ObsUnreachable, FailureIPLayerDenied
	}
	if obs.TLSSNI.Performed && !obs.TLSSNI.HandshakeOK {
		return ObsUnreachable, FailureTLSSNI
	}
	if obs.HTTP.Performed {
		if obs.HTTP.BlockPageDetected || !obs.HTTP.Reachable {
			return ObsUnreachable, FailureHTTPBlocked
		}
		return ObsReachable, FailureNone
	}
	if obs.TCP443.Performed && obs.TCP443.Connected && (!obs.TLSSNI.Performed || obs.TLSSNI.HandshakeOK) {
		return ObsReachable, FailureNone
	}
	return ObsUnknown, FailureNone
}

func isPublicGlobalAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	// Reject CGNAT 100.64.0.0/10 and reserved/benchmark ranges.
	if addr.Is4() {
		for _, reserved := range []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.0.0.0/24"),
			netip.MustParsePrefix("198.18.0.0/15"),
			netip.MustParsePrefix("240.0.0.0/4"),
		} {
			if reserved.Contains(addr) {
				return false
			}
		}
	}
	return true
}

func isNXDomainOrBlockedDNS(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "nxdomain") || strings.Contains(msg, "no such host")
}

func classifyDialError(err error) string {
	if err == nil {
		return "OK"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "TIMEOUT"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "reset"):
		return "RESET"
	case strings.Contains(msg, "refused"):
		return "REFUSED"
	case strings.Contains(msg, "unreachable"):
		return "UNREACHABLE"
	default:
		return "ERROR"
	}
}

func classifyTLSError(err error) (string, bool) {
	if err == nil {
		return "OK", false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "SNI_TIMEOUT", true
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "reset") || strings.Contains(msg, "eof") || strings.Contains(msg, "broken pipe"):
		return "SNI_RESET", true
	case strings.Contains(msg, "certificate") || strings.Contains(msg, "x509"):
		return "CERT_ERROR", false
	default:
		return "HANDSHAKE_ERROR", true
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return ""
	}
}

func detectBlockPage(statusCode int, location, body string) (string, bool) {
	if statusCode == http.StatusUnavailableForLegalReasons {
		return "http_451_legal_block", true
	}
	combined := strings.ToLower(location + "\n" + body)
	for _, marker := range knownBlockIndicators {
		if strings.Contains(combined, marker) {
			return marker, true
		}
	}
	return "", false
}

func computeObservationEvidenceSHA(obs Observation) string {
	payload := map[string]any{
		"source":          obs.Source,
		"collector":       obs.Collector,
		"ru_asn":          obs.RUASN,
		"egress_ip":       obs.EgressIP,
		"egress_country":  obs.EgressCountry,
		"status":          obs.Status,
		"failure_layer":   obs.FailureLayer,
		"dns":             obs.DNS,
		"tcp443":          obs.TCP443,
		"tls_sni":         obs.TLSSNI,
		"http":            obs.HTTP,
		"observed_at_utc": obs.ObservedAt.UTC().Format(time.RFC3339Nano),
	}
	if obs.ExitReceipt != nil {
		payload["vpn_exit_receipt"] = obs.ExitReceipt
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
