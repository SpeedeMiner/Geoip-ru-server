package vpntunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type ExitIdentity struct {
	IP           string   `json:"ip"`
	Country      string   `json:"country"`
	ASN          uint32   `json:"asn"`
	Operator     string   `json:"operator,omitempty"`
	MetadataURLs []string `json:"metadata_urls"`
	BGPURL       string   `json:"bgp_url"`
}

type CanaryReceipt struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
}

type ExitReceipt struct {
	Before     ExitIdentity  `json:"before"`
	PreCanary  CanaryReceipt `json:"pre_canary"`
	PostCanary CanaryReceipt `json:"post_canary"`
	After      ExitIdentity  `json:"after"`
}

const canaryURL = "https://www.gstatic.com/generate_204"

func (r ExitReceipt) Verifies(ip string, asn uint32) bool {
	for _, exit := range []ExitIdentity{r.Before, r.After} {
		if !vpnPublicExit(ip) || asn == 0 || exit.IP != ip || exit.Country != "RU" ||
			exit.ASN != asn || len(exit.MetadataURLs) < 2 || exit.BGPURL == "" {
			return false
		}
	}
	return r.PreCanary.URL == canaryURL && r.PostCanary.URL == canaryURL &&
		r.PreCanary.StatusCode == http.StatusNoContent && r.PostCanary.StatusCode == http.StatusNoContent
}

var metadataURLs = []string{"https://ipinfo.io/json", "https://4.ident.me/json", "https://ipleak.net/json/"}

func verifyExit(ctx context.Context, fetch catalogFetch) (ExitIdentity, error) {
	const maxJSON = 64 << 10
	var exit ExitIdentity
	var candidateASN uint32
	for _, endpoint := range metadataURLs {
		var data struct {
			IP          string          `json:"ip"`
			Country     string          `json:"country"`
			CountryCode string          `json:"country_code"`
			Org         string          `json:"org"`
			CountryISO  string          `json:"country_iso"`
			CC          string          `json:"cc"`
			ASN         json.RawMessage `json:"asn"`
		}
		raw, err := fetch(ctx, endpoint, maxJSON)
		if err != nil || json.Unmarshal(raw, &data) != nil || !vpnPublicExit(data.IP) {
			continue
		}
		var country string
		for _, value := range []string{data.CountryCode, data.CountryISO, data.CC, data.Country} {
			code := strings.ToUpper(value)
			if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
				country = code
				break
			}
		}
		if country == "" {
			continue
		}
		if country != "RU" || (exit.IP != "" && exit.IP != data.IP) {
			return ExitIdentity{}, errors.New("exit identity conflict")
		}
		exit.IP, exit.Country = data.IP, country
		asn, _ := strconv.ParseUint(strings.TrimPrefix(strings.Trim(string(data.ASN), `"`), "AS"), 10, 32)
		if asn == 0 {
			first, org, _ := strings.Cut(data.Org, " ")
			if strings.HasPrefix(first, "AS") {
				asn, _ = strconv.ParseUint(strings.TrimPrefix(first, "AS"), 10, 32)
				exit.Operator = org
			}
		}
		if asn != 0 {
			if candidateASN != 0 && candidateASN != uint32(asn) {
				return ExitIdentity{}, errors.New("exit ASN conflict")
			}
			candidateASN = uint32(asn)
		}
		exit.MetadataURLs = append(exit.MetadataURLs, endpoint)
		if len(exit.MetadataURLs) == 2 {
			break
		}
	}
	if len(exit.MetadataURLs) < 2 {
		return ExitIdentity{}, errors.New("insufficient independent exit metadata")
	}
	exit.BGPURL = "https://stat.ripe.net/data/network-info/data.json?resource=" + exit.IP
	var response struct {
		Data struct {
			ASNs []json.Number `json:"asns"`
		} `json:"data"`
	}
	raw, err := fetch(ctx, exit.BGPURL, maxJSON)
	if err != nil || json.Unmarshal(raw, &response) != nil || len(response.Data.ASNs) != 1 {
		return ExitIdentity{}, errors.New("exit BGP origin unavailable or ambiguous")
	}
	asn, err := strconv.ParseUint(response.Data.ASNs[0].String(), 10, 32)
	if err != nil || asn == 0 || (candidateASN != 0 && candidateASN != uint32(asn)) {
		return ExitIdentity{}, errors.New("exit BGP origin conflict")
	}
	exit.ASN = uint32(asn)
	return exit, nil
}

func probeCanary(ctx context.Context, client *http.Client) (CanaryReceipt, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, canaryURL, nil)
	if err != nil {
		return CanaryReceipt{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return CanaryReceipt{}, err
	}
	defer resp.Body.Close()
	receipt := CanaryReceipt{URL: canaryURL, StatusCode: resp.StatusCode}
	if resp.StatusCode != http.StatusNoContent {
		return receipt, errors.New("canary did not return HTTP 204")
	}
	return receipt, nil
}

type Network struct {
	Resolver *net.Resolver
	Dialer   *net.Dialer
}

func tunnelNetwork(dialer *net.Dialer) Network {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address)
	}}
	return Network{Resolver: resolver, Dialer: dialer}
}

type Measurement struct {
	Relay   string
	ListURL string
	Receipt *ExitReceipt
	Reason  string
}

// Measure discovers one catalog and pairs a batch of checks with pre/post
// verification on each tunnel. The callback returns a commit function so
// caller data is only accepted after the post-checks and firewall cleanup.
func Measure(ctx context.Context, source, hintsPath string, probe func(context.Context, Network, ExitIdentity, string, string) func(*ExitReceipt)) []Measurement {
	catalogTransport := &http.Transport{}
	defer catalogTransport.CloseIdleConnections()
	requestTimeout := 4 * time.Second
	if source == "vpngate" {
		requestTimeout = 12 * time.Second
	}
	catalogClient := &http.Client{Transport: catalogTransport, Timeout: requestTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !sameHTTPSOrigin(via[0].URL, req.URL) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	fetchCatalog := func(ctx context.Context, address string, limit int64) ([]byte, error) {
		return fetchBounded(ctx, catalogClient, address, limit)
	}
	var listURL string
	var servers []server
	var err error
	discoverCtx, cancel := context.WithTimeout(ctx, 16*time.Second)
	switch source {
	case "vpngate":
		listURL = gateCatalogURL
		var raw []byte
		raw, err = fetchCatalog(discoverCtx, listURL, 16<<20)
		if err == nil {
			servers, err = parseGateCatalog(string(raw))
		}
	case "obratno":
		listURL = vpnObratnoListURL
		servers, err = discoverObratno(discoverCtx, fetchCatalog)
	default:
		err = errors.New("unsupported catalog")
	}
	cancel()
	catalogTransport.CloseIdleConnections()
	if err != nil || len(servers) == 0 {
		return []Measurement{{ListURL: listURL, Reason: "VPN_CATALOG_UNAVAILABLE"}}
	}
	var out []Measurement
	seenASN := map[uint32]bool{}
	for _, relay := range selectPool(servers, readHints(hintsPath), 4) {
		if ctx.Err() != nil || len(seenASN) == 2 {
			break
		}
		measurement := Measurement{Relay: relay.host, ListURL: listURL, Reason: "VPN_TUNNEL_UNAVAILABLE"}
		var commit func(*ExitReceipt)
		attemptErr, cleanupErr := withTunnel(ctx, relay, func(ctx context.Context, dialer *net.Dialer) {
			network := tunnelNetwork(dialer)
			transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				d := *dialer
				d.Resolver = network.Resolver
				return d.DialContext(ctx, "tcp4", addr)
			}}
			client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}}
			fetch := func(ctx context.Context, address string, limit int64) ([]byte, error) {
				return fetchBounded(ctx, client, address, limit)
			}
			before, err := verifyExit(ctx, fetch)
			if err != nil {
				measurement.Reason = "VPN_EXIT_UNVERIFIED"
				return
			}
			if seenASN[before.ASN] {
				measurement.Reason = "VPN_EXIT_ASN_ALREADY_OBSERVED"
				return
			}
			pre, err := probeCanary(ctx, client)
			if err != nil {
				measurement.Reason = "VPN_PRE_CANARY_FAILED"
				return
			}
			commit = probe(ctx, network, before, relay.host, listURL)
			post, err := probeCanary(ctx, client)
			if err != nil {
				measurement.Reason = "VPN_POST_CANARY_FAILED"
				return
			}
			after, err := verifyExit(ctx, fetch)
			if err != nil || before.IP != after.IP || before.ASN != after.ASN {
				measurement.Reason = "VPN_EXIT_CHANGED_OR_UNVERIFIED"
				return
			}
			measurement.Reason = ""
			measurement.Receipt = &ExitReceipt{before, pre, post, after}
		})
		if cleanupErr != nil {
			return append(out, Measurement{Relay: relay.host, ListURL: listURL, Reason: "VPN_FIREWALL_RESTORE_FAILED"})
		}
		if attemptErr != nil {
			measurement.Receipt = nil
			measurement.Reason = "VPN_TUNNEL_UNAVAILABLE"
		}
		if measurement.Receipt != nil {
			seenASN[measurement.Receipt.Before.ASN] = true
			commit(measurement.Receipt)
		}
		out = append(out, measurement)
	}
	if len(out) == 0 {
		out = append(out, Measurement{ListURL: listURL, Reason: "VPN_TUNNEL_UNAVAILABLE"})
	}
	return out
}
