package maint

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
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
	if budget <= 0 {
		budget = reachability.DefaultProbeBudget
	}
	sources := []reachability.ProbeSource{
		&reachability.GlobalpingSource{
			HTTPClient: client,
			Limit:      4,
		},
	}
	if obratnoURL := strings.TrimSpace(os.Getenv("V42_RU_PROBE_OBRATNO_URL")); obratnoURL != "" {
		sources = append(sources, &reachability.ObratnoSource{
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
			if domain == "" {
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
				prefixes := researchStrings(entry["prefixes"])
				prefix := ""
				ip := ""
				if len(prefixes) > 0 {
					prefix = prefixes[0]
					if p, err := netip.ParsePrefix(prefix); err == nil {
						ip = p.Masked().Addr().String()
					}
				}
				if prefix == "" && asnVal == 0 {
					continue
				}
				targets = append(targets, reachability.Target{
					ID:           "finding:" + k,
					IP:           ip,
					Prefix:       prefix,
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
				prefixes := researchStrings(entry["active_ipv4_prefixes"])
				if len(prefixes) == 0 {
					prefixes = researchStrings(entry["active_ipv6_prefixes"])
				}
				prefix := ""
				ip := ""
				if len(prefixes) > 0 {
					prefix = prefixes[0]
					if p, err := netip.ParsePrefix(prefix); err == nil {
						ip = p.Masked().Addr().String()
					}
				}
				if prefix == "" {
					continue
				}
				targets = append(targets, reachability.Target{
					ID:           fmt.Sprintf("candidate:AS%d:%s", asnVal, prefix),
					IP:           ip,
					Prefix:       prefix,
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
			target.IP = p.Masked().Addr().String()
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
			target.IP = p.Masked().Addr().String()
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
