package maint

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

// DefaultRUReachabilityRunner creates a bounded public-infrastructure RU
// reachability runner for advisory maintenance/audit contours (strictly
// outside geoip-v41.yml production builds).
func DefaultRUReachabilityRunner(client *http.Client, budget int) *reachability.Runner {
	return newRUReachabilityRunner(client, budget, "", false)
}

func nativeRUVPNEnabled(flag bool) bool {
	return flag || strings.TrimSpace(os.Getenv("V42_RU_VPN_TUNNEL")) == "1"
}

func newRUReachabilityRunner(client *http.Client, budget int, releaseDir string, nativeEnabled bool) *reachability.Runner {
	var native *reachability.NativeTunnel
	if nativeRUVPNEnabled(nativeEnabled) {
		native = &reachability.NativeTunnel{Script: os.Getenv("V42_RU_VPN_NETNS_SCRIPT")}
		if releaseDir != "" {
			native.HintsPath = filepath.Join(releaseDir, corporateOriginIndex)
		}
	}
	if budget <= 0 {
		budget = reachability.DefaultProbeBudget
	}
	sources := []reachability.ProbeSource{
		&reachability.GlobalpingSource{
			Token:      strings.TrimSpace(os.Getenv("GLOBALPING_TOKEN")),
			HTTPClient: client,
			Limit:      4,
		},
	}
	if vpngateURL := strings.TrimSpace(os.Getenv("V42_RU_PROBE_VPNGATE_URL")); vpngateURL != "" || native != nil {
		sources = append(sources, &reachability.VPNGateSource{
			Native:     native,
			AdapterURL: vpngateURL,
			HTTPClient: client,
		})
	}
	if obratnoURL := strings.TrimSpace(os.Getenv("V42_RU_PROBE_OBRATNO_URL")); obratnoURL != "" || native != nil {
		sources = append(sources, &reachability.ObratnoSource{
			Native:     native,
			BaseURL:    obratnoURL,
			HTTPClient: client,
		})
	}
	if publicURL := strings.TrimSpace(os.Getenv("V42_RU_PROBE_PUBLIC_URL")); publicURL != "" {
		sources = append(sources, &reachability.PublicRUVantageSource{
			Endpoints:  []reachability.PublicRUVantageEndpoint{{Name: "public_ru_vantage", EndpointURL: publicURL}},
			HTTPClient: client,
		})
	}
	if cheburURL := strings.TrimSpace(os.Getenv("V42_RU_AUX_CHEBURCHECK_URL")); cheburURL != "" {
		sources = append(sources, &reachability.CheburcheckSource{
			BaseURL:    cheburURL,
			HTTPClient: client,
		})
	}
	if rknURL := strings.TrimSpace(os.Getenv("V42_RU_AUX_RKNTEST_URL")); rknURL != "" {
		sources = append(sources, &reachability.RKNTestSource{
			BaseURL:    rknURL,
			HTTPClient: client,
		})
	}
	return &reachability.Runner{
		Sources: sources,
		Budget:  budget,
	}
}

// hostIPForPrefix returns a concrete host IP only for single-host prefixes
// (/32 for IPv4 or /128 for IPv6). Aggregated CIDR blocks (e.g. /24, /48) have
// no concrete host target and MUST NOT substitute the network address (.0 / ::).
func hostIPForPrefix(p netip.Prefix) string {
	p = p.Masked()
	addr := p.Addr().Unmap()
	if p.Bits() == addr.BitLen() {
		return addr.String()
	}
	return ""
}

func selectPrefixAndHostIP(prefixes []string) (string, string) {
	firstPrefix := ""
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		masked := p.Masked()
		if firstPrefix == "" {
			firstPrefix = masked.String()
		}
		if hostIP := hostIPForPrefix(masked); hostIP != "" {
			return masked.String(), hostIP
		}
	}
	if firstPrefix != "" {
		return firstPrefix, ""
	}
	if len(prefixes) > 0 {
		return strings.TrimSpace(prefixes[0]), ""
	}
	return "", ""
}

// QueueRUReachabilityFromDNSBGP extracts prioritized RU reachability probe
// targets from a DNS/BGP audit report: disputed findings (DISPUTED_ROUTE) and
// detected regressions (deltas_vs_previous / WAITING_FIX -> REGRESSION).
func QueueRUReachabilityFromDNSBGP(report map[string]any, now time.Time) []reachability.Target {
	if report == nil {
		return nil
	}
	domainPolicy := map[string]string{}
	domainIP := map[string]string{}
	if rows, ok := report["domains"].([]auditDomainRow); ok {
		for _, row := range rows {
			domainPolicy[row.Domain] = row.Policy
			if len(row.IPv4.IPs) > 0 {
				domainIP[row.Domain] = row.IPv4.IPs[0]
			} else if len(row.IPv6.IPs) > 0 {
				domainIP[row.Domain] = row.IPv6.IPs[0]
			}
		}
	}

	var targets []reachability.Target
	if findings, ok := report["findings"].([]map[string]any); ok {
		for _, f := range findings {
			domain, _ := f["domain"].(string)
			ip, _ := f["ip"].(string)
			prefix, _ := f["prefix"].(string)
			outcome, _ := f["outcome"].(string)
			if domain == "" && ip == "" {
				continue
			}
			var originASN uint32
			if asns, ok := f["origin_asns"].([]string); ok && len(asns) > 0 {
				if parsed, err := bgpindex.ParseASNToken(asns[0]); err == nil {
					originASN = parsed
				}
			}
			targets = append(targets, reachability.Target{
				ID:             fmt.Sprintf("dns-bgp:%s:%s", domain, ip),
				Domain:         domain,
				IP:             ip,
				Prefix:         prefix,
				SNI:            domain,
				Port:           443,
				OriginASN:      originASN,
				ExpectedPolicy: domainPolicy[domain],
				Reason:         reachability.ReasonDisputedRoute,
				ReasonDetail:   fmt.Sprintf("dns-bgp-audit %s finding", outcome),
				EnqueuedAt:     now.UTC(),
			})
		}
	}

	if deltas, ok := report["deltas_vs_previous"].([]map[string]any); ok {
		for _, d := range deltas {
			domain, _ := d["domain"].(string)
			previous, prevOK := d["previous"].([2]string)
			current, currOK := d["current"].([2]string)
			if domain == "" || !prevOK || !currOK || !reachabilityDeltaRegression(previous, current) {
				continue
			}
			targets = append(targets, reachability.Target{
				ID:             "dns-bgp-delta:" + domain,
				Domain:         domain,
				IP:             domainIP[domain],
				SNI:            domain,
				Port:           443,
				ExpectedPolicy: domainPolicy[domain],
				Reason:         reachability.ReasonRegression,
				ReasonDetail:   "control-domain outcome delta vs previous baseline",
				EnqueuedAt:     now.UTC(),
			})
		}
	}

	if verifs, ok := report["routing_verification"].([]routingVerification); ok {
		for _, v := range verifs {
			if v.Status != "WAITING_FIX" {
				continue
			}
			targets = append(targets, reachability.Target{
				ID:             fmt.Sprintf("routing-verify:%s:%s", v.Domain, v.IP),
				Domain:         v.Domain,
				IP:             v.IP,
				SNI:            v.Domain,
				Port:           443,
				ExpectedPolicy: domainPolicy[v.Domain],
				Reason:         reachability.ReasonRegression,
				ReasonDetail:   "unresolved routing verification regression (" + v.Outcome + ")",
				EnqueuedAt:     now.UTC(),
			})
		}
	}
	return targets
}

func reachabilityDeltaRegression(previous, current [2]string) bool {
	for i, after := range current {
		before := previous[i]
		if before == after {
			continue
		}
		if after == "FN" || after == "FP" || (after == "UNKNOWN" && (before == "TP" || before == "TN")) {
			return true
		}
	}
	return false
}

// QueueRUReachabilityFromMaintenanceState builds prioritized targets from
// managed findings state (BGP changes) and ASN research state (new candidates).
func QueueRUReachabilityFromMaintenanceState(findingsState, researchState map[string]any, now time.Time) []reachability.Target {
	var targets []reachability.Target
	bgpFindingTypes := map[string]bool{
		"MOAS_OR_ORIGIN_CHANGE":         true,
		"BGP_ANNOUNCEMENTS_DISAPPEARED": true,
		"ANOMALOUS_ROUTE_SPIKE":         true,
		"NEW_PREFIXES_DETECTED":         true,
	}

	if findingsState != nil {
		if store, ok := findingsState["findings"].(map[string]any); ok {
			keys := make([]string, 0, len(store))
			for k := range store {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				entry, _ := store[k].(map[string]any)
				if entry == nil {
					continue
				}
				kind := researchText(entry["type"])
				status := researchText(entry["status"])
				if !bgpFindingTypes[kind] || status == "RESOLVED" || status == "EXPECTED" {
					continue
				}
				asnVal, _ := planningASN(entry["asn"])
				domain := researchText(entry["domain"])
				prefixes := researchStrings(entry["prefixes"])
				prefix, ip := selectPrefixAndHostIP(prefixes)
				if prefix == "" && domain == "" && asnVal == 0 {
					continue
				}
				targets = append(targets, reachability.Target{
					ID:           "finding:" + k,
					Domain:       domain,
					IP:           ip,
					Prefix:       prefix,
					SNI:          domain,
					Port:         443,
					OriginASN:    asnVal,
					Reason:       reachability.ReasonBGPChange,
					ReasonDetail: fmt.Sprintf("finding %s (%s)", kind, status),
					EnqueuedAt:   now.UTC(),
				})
			}
		}
	}

	if researchState != nil {
		if candidates, ok := researchState["candidates"].(map[string]any); ok {
			keys := make([]string, 0, len(candidates))
			for k := range candidates {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				entry, _ := candidates[k].(map[string]any)
				if entry == nil {
					continue
				}
				status := researchText(entry["lifecycle_status"])
				if status != "RESEARCH_PENDING" && status != "RECHECK_PENDING" && status != "NEW" {
					continue
				}
				asnVal, _ := strconv.ParseUint(k, 10, 32)
				domain := researchText(entry["domain"])
				prefixes := researchStrings(entry["active_ipv4_prefixes"])
				if len(prefixes) == 0 {
					prefixes = researchStrings(entry["active_ipv6_prefixes"])
				}
				prefix, ip := selectPrefixAndHostIP(prefixes)
				if prefix == "" && domain == "" {
					continue
				}
				targets = append(targets, reachability.Target{
					ID:           fmt.Sprintf("candidate:AS%d:%s", asnVal, firstNonEmpty(prefix, domain)),
					Domain:       domain,
					IP:           ip,
					Prefix:       prefix,
					SNI:          domain,
					Port:         443,
					OriginASN:    uint32(asnVal),
					Reason:       reachability.ReasonNewCandidate,
					ReasonDetail: fmt.Sprintf("candidate AS%d (%s)", asnVal, status),
					EnqueuedAt:   now.UTC(),
				})
			}
		}
	}
	return targets
}

// buildReviewReachabilityTarget constructs a DISPUTED_ROUTE target for dated
// registries that require Russian vantage reachability confirmation.
func buildReviewReachabilityTarget(item reviewItem, prev map[string]any, now time.Time) (reachability.Target, bool) {
	switch item.File {
	case "v41-reviewed-reachable-cdn.tsv":
		addr := strings.TrimSpace(item.Row["address"])
		if addr == "" {
			return reachability.Target{}, false
		}
		target := reachability.Target{
			ID:                item.File + ":" + item.Entry,
			Port:              443,
			ExpectedPolicy:    "DIRECT_REQUIRED",
			Reason:            reachability.ReasonDisputedRoute,
			ReasonDetail:      "due review of v41-reviewed-reachable-cdn.tsv",
			EnqueuedAt:        now.UTC(),
			PreviousHoldState: prev,
		}
		if p, err := netip.ParsePrefix(addr); err == nil {
			target.Prefix = p.Masked().String()
			target.IP = hostIPForPrefix(p)
		} else if ip, err := netip.ParseAddr(addr); err == nil {
			target.IP = ip.Unmap().String()
			target.Prefix = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String()
		} else {
			target.Domain = addr
			target.SNI = addr
		}
		return target, true

	case "v41-reviewed-unreachable.tsv":
		cidr := strings.TrimSpace(item.Row["cidr"])
		if cidr == "" {
			return reachability.Target{}, false
		}
		target := reachability.Target{
			ID:                item.File + ":" + item.Entry,
			Prefix:            cidr,
			Port:              443,
			ExpectedPolicy:    "PROXY_REQUIRED",
			Reason:            reachability.ReasonDisputedRoute,
			ReasonDetail:      "due review of v41-reviewed-unreachable.tsv",
			EnqueuedAt:        now.UTC(),
			PreviousHoldState: prev,
		}
		if p, err := netip.ParsePrefix(cidr); err == nil {
			target.Prefix = p.Masked().String()
			target.IP = hostIPForPrefix(p)
		} else if ip, err := netip.ParseAddr(cidr); err == nil {
			target.IP = ip.Unmap().String()
			target.Prefix = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String()
		}
		return target, true

	default:
		return reachability.Target{}, false
	}
}

// EvaluateDisputedRoutesReachability executes bounded prioritized RU
// reachability checks for any combined set of disputed, regressing,
// BGP-changing, or candidate routes.
func EvaluateDisputedRoutesReachability(ctx context.Context, runner *reachability.Runner, targets []reachability.Target) reachability.BatchReport {
	if runner == nil {
		runner = DefaultRUReachabilityRunner(nil, reachability.DefaultProbeBudget)
	}
	return runner.Run(ctx, targets)
}
