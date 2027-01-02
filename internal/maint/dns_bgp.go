package maint

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type controlDomain struct {
	domain, category, policy, notes string
}

func readControlDomains(path string) ([]controlDomain, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	header[0] = strings.TrimPrefix(header[0], "\ufeff")
	if !slices.Equal(header, []string{"domain", "category", "expected_policy", "notes"}) {
		return nil, fmt.Errorf("invalid control domains header")
	}
	seen := map[string]bool{}
	var rows []controlDomain
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(row) != 4 {
			return nil, fmt.Errorf("invalid control domain column count")
		}
		rawDomain := row[0]
		trimmed := strings.TrimSpace(rawDomain)
		if trimmed == "" || trimmed != rawDomain {
			return nil, fmt.Errorf("invalid or padded control domain %q", rawDomain)
		}
		if trimmed != strings.ToLower(trimmed) {
			return nil, fmt.Errorf("uppercase control domain not allowed: %q", rawDomain)
		}
		if strings.HasSuffix(trimmed, ".") || !ruBlockedHost(trimmed) {
			return nil, fmt.Errorf("invalid control domain hostname: %q", rawDomain)
		}
		d := controlDomain{trimmed, strings.TrimSpace(row[1]), strings.TrimSpace(row[2]), strings.TrimSpace(row[3])}
		if d.domain == "" || d.category == "" || seen[d.domain] {
			return nil, fmt.Errorf("invalid or duplicate control domain: %q", rawDomain)
		}
		switch d.policy {
		case "DIRECT_REQUIRED", "PROXY_REQUIRED", "DOMAIN_POLICY", "UNKNOWN":
		default:
			return nil, fmt.Errorf("invalid expected domain policy")
		}
		seen[d.domain] = true
		rows = append(rows, d)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("empty control domain list")
	}
	return rows, nil
}

// ValidateControlDomainsFile validates a control domains TSV for strict
// lowercase hostnames, zero duplicates, valid policies, and LF/no-BOM encoding.
func ValidateControlDomainsFile(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return 0, fmt.Errorf("UTF-8 BOM not allowed in control domains file")
	}
	if strings.ContainsRune(string(raw), '\r') {
		return 0, fmt.Errorf("CRLF not allowed in control domains file")
	}
	rows, err := readControlDomains(path)
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}

type auditSourcePolicy struct {
	maxConcurrent       int
	minInterval         time.Duration
	endpointMinInterval time.Duration
	retry               bool
}

func auditSourceKey(host string) string {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "stat.ripe.net":
		return "ripestat"
	case "rdap.db.ripe.net":
		return "rdap"
	case "www.peeringdb.com", "peeringdb.com":
		return "peeringdb"
	case "internetdb.shodan.io":
		return "shodan"
	default:
		return ""
	}
}

func auditSourcePolicyForHost(host string) auditSourcePolicy {
	switch auditSourceKey(host) {
	case "ripestat":
		// RIPEstat permits eight concurrent requests per source IP. Keep this
		// process at four to leave headroom for other jobs sharing the IP.
		// https://stat.ripe.net/docs/data-api/ripestat-data-api
		return auditSourcePolicy{maxConcurrent: 4, retry: true}
	case "rdap":
		// RIPE Database publishes a limit of three simultaneous connections.
		// https://docs.db.ripe.net/RIPE-Database-Acceptable-Use-Policy/
		return auditSourcePolicy{maxConcurrent: 3, retry: true}
	case "peeringdb":
		// Anonymous PeeringDB access is limited to 20 requests/minute/IP.
		// Identical anonymous queries are limited to 2/minute.
		// https://docs.peeringdb.com/howto/work_within_peeringdbs_query_limits/
		return auditSourcePolicy{
			maxConcurrent:       1,
			minInterval:         3100 * time.Millisecond,
			endpointMinInterval: 30 * time.Second,
			retry:               false,
		}
	case "shodan":
		return auditSourcePolicy{maxConcurrent: 2, minInterval: 250 * time.Millisecond, retry: false}
	default:
		return auditSourcePolicy{retry: true}
	}
}

type auditRequestLimiter struct {
	slots               chan struct{}
	minInterval         time.Duration
	endpointMinInterval time.Duration
	mu                  sync.Mutex
	nextSlot            time.Time
	endpointNext        map[string]time.Time
	now                 func() time.Time
	sleep               func(context.Context, time.Duration) error
}

func newAuditRequestLimiter(policy auditSourcePolicy) *auditRequestLimiter {
	limiter := &auditRequestLimiter{
		minInterval:         policy.minInterval,
		endpointMinInterval: policy.endpointMinInterval,
	}
	if policy.maxConcurrent > 0 {
		limiter.slots = make(chan struct{}, policy.maxConcurrent)
	}
	if policy.endpointMinInterval > 0 {
		limiter.endpointNext = map[string]time.Time{}
	}
	return limiter
}

func (l *auditRequestLimiter) acquire(ctx context.Context) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	if l.slots != nil {
		select {
		case l.slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if l.slots != nil {
				<-l.slots
			}
		})
	}
	return release, nil
}

func (l *auditRequestLimiter) wait(ctx context.Context, endpoint string) error {
	if l == nil || (l.minInterval <= 0 && l.endpointMinInterval <= 0) {
		return ctx.Err()
	}
	l.mu.Lock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	slot := now
	if l.minInterval > 0 && l.nextSlot.After(slot) {
		slot = l.nextSlot
	}
	if l.endpointMinInterval > 0 {
		if next := l.endpointNext[endpoint]; next.After(slot) {
			slot = next
		}
	}
	if l.minInterval > 0 {
		l.nextSlot = slot.Add(l.minInterval)
	}
	if l.endpointMinInterval > 0 {
		l.endpointNext[endpoint] = slot.Add(l.endpointMinInterval)
	}
	l.mu.Unlock()

	delay := time.Until(slot)
	if l.now != nil {
		delay = slot.Sub(l.now())
	}
	if delay <= 0 {
		return ctx.Err()
	}
	if l.sleep != nil {
		return l.sleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

type auditJSONFetcher = asn.JSONFetcher

func auditFetcher(ctx context.Context, client *http.Client) auditJSONFetcher {
	return asn.AuditFetcher(ctx, client)
}

func auditInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

type auditDNS struct {
	a, aaaa, cname []string
	status4        string
	status6        string
	sourceError    bool
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func resolveAuditDNS(fetch auditJSONFetcher, domain, ecsSubnet string) auditDNS {
	out := auditDNS{a: []string{}, aaaa: []string{}, cname: []string{}}
	cnames := map[string]bool{}
	for _, family := range []struct {
		kind   string
		number int64
		ips    *[]string
		status *string
	}{
		{"A", 1, &out.a, &out.status4},
		{"AAAA", 28, &out.aaaa, &out.status6},
	} {
		*family.status = "DNS_UNAVAILABLE"
		query := url.Values{"name": {domain}, "type": {family.kind}}
		if ecsSubnet != "" {
			query.Set("edns_client_subnet", ecsSubnet)
		}
		doc, err := fetch("https://dns.google/resolve?" + query.Encode())
		if err != nil {
			out.sourceError = true
			continue
		}
		rcode, ok := auditInt(doc["Status"])
		if !ok || rcode < 0 || rcode > 65535 {
			out.sourceError = true
			continue
		}
		switch rcode {
		case 3:
			*family.status = "NXDOMAIN"
			continue
		case 2:
			*family.status = "SERVFAIL"
			out.sourceError = true
			continue
		case 0:
		default:
			*family.status = fmt.Sprintf("RCODE_%d", rcode)
			continue
		}
		var answers []any
		if raw := doc["Answer"]; raw != nil {
			var valid bool
			answers, valid = raw.([]any)
			if !valid {
				out.sourceError = true
				continue
			}
		}
		ips := map[string]bool{}
		valid := true
		for _, raw := range answers {
			row, ok := raw.(map[string]any)
			kind, typeOK := auditInt(row["type"])
			value, valueOK := row["data"].(string)
			if !ok || !typeOK || !valueOK {
				valid = false
				break
			}
			value = strings.TrimRight(strings.TrimSpace(value), ".")
			switch kind {
			case 5:
				if value != "" {
					cnames[value] = true
				}
			case family.number:
				addr, err := netip.ParseAddr(value)
				if err != nil || addr.Zone() != "" || addr.Is4In6() || (family.number == 1 && !addr.Is4()) || (family.number == 28 && !addr.Is6()) {
					valid = false
					break
				}
				ips[addr.String()] = true
			}
			if !valid {
				break
			}
		}
		if !valid {
			out.sourceError = true
			continue
		}
		*family.ips = sortedKeys(ips)
		if len(ips) > 0 {
			*family.status = "OK"
		} else if family.number == 28 {
			*family.status = "NO_AAAA"
		} else {
			*family.status = "NODATA"
		}
	}
	out.cname = sortedKeys(cnames)
	return out
}

type auditOrigin struct {
	asns          []string
	prefix        string
	failed        bool
	invalidPrefix bool
}

func resolveAuditOrigin(fetch auditJSONFetcher, ip string) auditOrigin {
	doc, err := fetch("https://stat.ripe.net/data/network-info/data.json?" + url.Values{"resource": {ip}}.Encode())
	if err != nil {
		return auditOrigin{failed: true}
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		return auditOrigin{failed: true}
	}
	var asns []any
	if raw := data["asns"]; raw != nil {
		var valid bool
		asns, valid = raw.([]any)
		if !valid {
			return auditOrigin{failed: true}
		}
	}
	set := map[string]bool{}
	for _, raw := range asns {
		s := fmt.Sprint(raw)
		n, err := strconv.ParseUint(s, 10, 32)
		if err == nil && n > 0 {
			set[fmt.Sprintf("AS%d", n)] = true
		}
	}
	prefix := ""
	if value, present := data["prefix"]; present && value != nil {
		raw, ok := value.(string)
		if !ok {
			return auditOrigin{invalidPrefix: true}
		}
		p, err := netip.ParsePrefix(raw)
		addr, addrErr := netip.ParseAddr(ip)
		if err == nil && addrErr == nil && !addr.Is4In6() && !p.Addr().Is4In6() && p == p.Masked() && p.Contains(addr) {
			prefix = p.String()
		} else {
			return auditOrigin{invalidPrefix: true}
		}
	}
	return auditOrigin{asns: sortedKeys(set), prefix: prefix}
}

type auditFamily struct {
	IPs            []string `json:"ips"`
	InRU           []string `json:"in_ru"`
	OutRU          []string `json:"out_ru"`
	DNSStatus      string   `json:"dns_status"`
	Outcome        string   `json:"outcome"`
	Classification string   `json:"classification,omitempty"`
}

func evaluateAuditFamily(policy string, ips []string, space ipset.Space, status string) auditFamily {
	f := auditFamily{IPs: ips, InRU: []string{}, OutRU: []string{}, DNSStatus: status, Outcome: "UNKNOWN"}
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if (addr.Is4() && space.V4.ContainsAddr(addr)) || (addr.Is6() && space.V6.ContainsAddr(addr)) {
			f.InRU = append(f.InRU, ip)
		} else {
			f.OutRU = append(f.OutRU, ip)
		}
	}
	switch {
	case policy == "DOMAIN_POLICY":
		f.Outcome = "DOMAIN_POLICY"
		f.Classification = "DOMAIN_SPECIFIC_POLICY_REVIEW"
	case policy == "UNKNOWN":
		f.Outcome = "UNKNOWN_POLICY"
	case len(ips) == 0 && status == "NO_AAAA":
		// Legitimate absence of an AAAA record (RCODE=NOERROR, empty answer)
		// is tracked separately from measurement unavailability (UNKNOWN) so it
		// neither inflates UNKNOWN nor distorts Precision/Recall.
		f.Outcome = "NO_AAAA"
		f.Classification = "NO_AAAA_RECORD"
	case len(ips) == 0:
	case policy == "DIRECT_REQUIRED" && len(f.OutRU) == 0:
		f.Outcome = "TP"
	case policy == "DIRECT_REQUIRED":
		f.Outcome = "FN"
	case policy == "PROXY_REQUIRED" && len(f.InRU) > 0:
		f.Outcome = "FP"
	case policy == "PROXY_REQUIRED":
		f.Outcome = "TN"
	}
	return f
}

type auditDomainRow struct {
	Domain       string      `json:"domain"`
	Category     string      `json:"category"`
	Policy       string      `json:"expected_policy"`
	PolicyReason string      `json:"policy_reason,omitempty"`
	PolicySource string      `json:"policy_source,omitempty"`
	CNAME        []string    `json:"cname"`
	ASNs         []string    `json:"origin_asns"`
	ASNState     string      `json:"asn_status"`
	IPv4         auditFamily `json:"ipv4"`
	IPv6         auditFamily `json:"ipv6"`
}

func auditRate(num, den int) any {
	if den == 0 {
		return nil
	}
	return math.RoundToEven(float64(num)*10000/float64(den)) / 10000
}

func auditMetrics(rows []auditDomainRow, ipv6 bool) map[string]any {
	counts := map[string]int{"TP": 0, "TN": 0, "FP": 0, "FN": 0, "NO_AAAA": 0, "DOMAIN_POLICY": 0, "UNKNOWN": 0}
	resolved := 0
	for _, row := range rows {
		f := row.IPv4
		if ipv6 {
			f = row.IPv6
		}
		if len(f.IPs) > 0 {
			resolved++
		}
		switch f.Outcome {
		case "UNKNOWN_POLICY":
			counts["UNKNOWN"]++
		case "NO_AAAA":
			counts["NO_AAAA"]++
		case "DOMAIN_POLICY":
			counts["DOMAIN_POLICY"]++
		default:
			if _, ok := counts[f.Outcome]; ok {
				counts[f.Outcome]++
			}
		}
	}
	tp, tn, fp, fn := counts["TP"], counts["TN"], counts["FP"], counts["FN"]
	unknown := counts["UNKNOWN"]
	evaluated := tp + tn + fp + fn
	m := map[string]any{
		"total_domains":     len(rows),
		"evaluated_domains": evaluated,
		"sample_size":       evaluated,
		"unknown":           unknown,
		"metrics_complete":  unknown == 0,
		"resolved_domains":  resolved,
		"resolved_share":    auditRate(resolved, len(rows)),
		"unknown_share":     auditRate(unknown, len(rows)),
		"no_aaaa_share":     auditRate(counts["NO_AAAA"], len(rows)),
	}
	for k, n := range counts {
		m[k] = n
	}
	m["recall"], m["precision"] = auditRate(tp, tp+fn), auditRate(tp, tp+fp)
	m["recall_lower_bound"], m["precision_lower_bound"] = auditRate(tp, tp+fn+unknown), auditRate(tp, tp+fp+unknown)
	m["specificity"], m["fpr"] = auditRate(tn, tn+fp), auditRate(fp, fp+tn)
	return m
}

// MissingAAAARouteGap describes a service already covered by RU in IPv4 whose
// AAAA route is missing from RU coverage.
type MissingAAAARouteGap struct {
	Domain                  string   `json:"domain"`
	Category                string   `json:"category"`
	IPv4InRU                []string `json:"ipv4_in_ru"`
	MissingAAAAIP           string   `json:"missing_aaaa_ip"`
	Prefix                  string   `json:"prefix"`
	CoveringPrefix          string   `json:"covering_prefix,omitempty"`
	MoreSpecificPrefix      string   `json:"more_specific_prefix,omitempty"`
	OriginASNs              []string `json:"origin_asns"`
	MoreSpecificOriginASNs  []string `json:"more_specific_origin_asns,omitempty"`
	MoreSpecificConflict    bool     `json:"more_specific_conflict,omitempty"`
	MoreSpecificGlobalGuard bool     `json:"more_specific_global_guard,omitempty"`
	HasGlobalGuardSubprefix bool     `json:"has_global_guard_subprefix,omitempty"`
	OriginUnavailable       bool     `json:"origin_source_unavailable,omitempty"`
}

// DiscoverMissingAAAARoutes scans DIRECT_REQUIRED domains that are already
// covered in IPv4 and automatically discovers missing AAAA routes, checking
// IPv6 BGP more-specifics to refine prefix and origin ASN attribution.
func DiscoverMissingAAAARoutes(domains []controlDomain, space ipset.Space, fetch auditJSONFetcher, ecsSubnet string, guards ...map[uint32]bool) []MissingAAAARouteGap {
	report := buildDNSBGPAudit(domains, space, fetch, nil, time.Now().UTC(), ecsSubnet, guards...)
	gaps, _ := report["missing_aaaa_routes"].([]MissingAAAARouteGap)
	if gaps == nil {
		return []MissingAAAARouteGap{}
	}
	return gaps
}

func buildDNSBGPAudit(domains []controlDomain, space ipset.Space, fetch auditJSONFetcher, previous []auditDomainRow, now time.Time, ecsSubnet string, guards ...map[uint32]bool) map[string]any {
	var guardMap map[uint32]bool
	if len(guards) > 0 {
		guardMap = guards[0]
	}
	rows := []auditDomainRow{}
	findings, deltas := []map[string]any{}, []map[string]any{}
	missingAAAA := []MissingAAAARouteGap{}
	origins := map[string]auditOrigin{}
	moreSpecificsCache := map[string]asn.IPv6MoreSpecificsReport{}
	errors := 0
	prior := map[string][2]string{}
	for _, row := range previous {
		prior[row.Domain] = [2]string{row.IPv4.Outcome, row.IPv6.Outcome}
	}
	for _, domain := range domains {
		dns := resolveAuditDNS(fetch, domain.domain, ecsSubnet)
		if dns.sourceError {
			errors++
		}
		ips := append(slices.Clone(dns.a), dns.aaaa...)
		asns := map[string]bool{}
		unavailable := false
		for _, ip := range ips[:min(16, len(ips))] {
			origin, ok := origins[ip]
			if !ok {
				origin = resolveAuditOrigin(fetch, ip)
				origins[ip] = origin
			}
			unavailable = unavailable || origin.failed
			for _, a := range origin.asns {
				asns[a] = true
			}
		}
		asnState := "ASN_UNKNOWN"
		switch {
		case len(asns) > 0:
			asnState = "OK"
		case unavailable:
			asnState = "SOURCE_UNAVAILABLE"
		case len(ips) == 0:
			asnState = "NO_IPS"
		}
		row := auditDomainRow{
			Domain: domain.domain, Category: domain.category, Policy: domain.policy,
			CNAME: dns.cname, ASNs: sortedKeys(asns), ASNState: asnState,
			IPv4: evaluateAuditFamily(domain.policy, dns.a, space, dns.status4),
			IPv6: evaluateAuditFamily(domain.policy, dns.aaaa, space, dns.status6),
		}
		if domain.policy == "DOMAIN_POLICY" {
			row.PolicyReason = domain.notes
			row.PolicySource = "control domain list"
		}
		rows = append(rows, row)
		for _, item := range []struct {
			family string
			value  auditFamily
		}{{"ipv4", row.IPv4}, {"ipv6", row.IPv6}} {
			if item.value.Outcome == "FP" || item.value.Outcome == "FN" {
				problemIPs := item.value.OutRU
				if item.value.Outcome == "FP" {
					problemIPs = item.value.InRU
				}
				ipv4CoveredIPv6Gap := item.family == "ipv6" && item.value.Outcome == "FN" && row.IPv4.Outcome == "TP" && len(row.IPv4.InRU) > 0
				for _, ip := range problemIPs {
					origin, ok := origins[ip]
					if !ok {
						origin = resolveAuditOrigin(fetch, ip)
						origins[ip] = origin
					}
					findingPrefix := origin.prefix
					findingASNs := origin.asns
					coveringPrefix := ""
					moreSpecificPrefix := ""
					var moreSpecificASNs []string
					moreSpecificConflict := false
					moreSpecificGlobalGuard := false
					hasGlobalGuardSubprefix := false
					var globalGuardRoutes []asn.IPv6MoreSpecificRoute
					if item.family == "ipv6" && origin.prefix != "" && !origin.invalidPrefix {
						if parentPfx, err := netip.ParsePrefix(origin.prefix); err == nil && parentPfx.Addr().Is6() {
							var expectedASN uint32
							if len(origin.asns) == 1 {
								if parsed, pErr := bgpindex.ParseASNToken(origin.asns[0]); pErr == nil {
									expectedASN = parsed
								}
							}
							cacheKey := origin.prefix + "|" + strconv.FormatUint(uint64(expectedASN), 10)
							msReport, cached := moreSpecificsCache[cacheKey]
							if !cached {
								msReport = asn.FetchIPv6MoreSpecifics(fetch, parentPfx, expectedASN, guardMap)
								moreSpecificsCache[cacheKey] = msReport
							}
							if msReport.SourceStatus == "AVAILABLE" {
								hasGlobalGuardSubprefix = msReport.HasGlobalGuardSubprefix
								globalGuardRoutes = msReport.GlobalGuardRoutes
								if len(msReport.MoreSpecifics) > 0 {
									if addr, aErr := netip.ParseAddr(ip); aErr == nil {
										if msPfx, msOrigins, found := asn.FindMostSpecificIPv6Route(msReport.MoreSpecifics, addr); found {
											coveringPrefix = origin.prefix
											moreSpecificPrefix = msPfx.String()
											moreSpecificASNs = asn.FormatOriginASNs(msOrigins)
											findingPrefix = moreSpecificPrefix
											if len(moreSpecificASNs) > 0 {
												findingASNs = moreSpecificASNs
											}
											for _, o := range msOrigins {
												if guardMap[o] {
													moreSpecificGlobalGuard = true
													break
												}
											}
											moreSpecificConflict = msReport.HasOriginConflict || moreSpecificGlobalGuard
										}
									}
								}
							}
						}
					}
					f := map[string]any{
						"domain":                    row.Domain,
						"family":                    item.family,
						"outcome":                   item.value.Outcome,
						"ip":                        ip,
						"prefix":                    findingPrefix,
						"origin_asns":               findingASNs,
						"origin_source_unavailable": origin.failed,
						"origin_invalid_prefix":     origin.invalidPrefix,
						"decision_reason":           "NEEDS_INVESTIGATION",
						"advisory_only":             true,
					}
					if coveringPrefix != "" {
						f["covering_prefix"] = coveringPrefix
						f["more_specific_prefix"] = moreSpecificPrefix
						f["more_specific_origin_asns"] = moreSpecificASNs
						f["more_specific_conflict"] = moreSpecificConflict
						if moreSpecificGlobalGuard {
							f["more_specific_global_guard"] = true
						}
					}
					if hasGlobalGuardSubprefix {
						f["has_global_guard_subprefix"] = true
						f["global_guard_routes"] = globalGuardRoutes
					}
					if ipv4CoveredIPv6Gap {
						f["ipv4_covered_ipv6_gap"] = true
						f["gap_kind"] = "MISSING_AAAA_FOR_IPV4_COVERED_SERVICE"
						missingAAAA = append(missingAAAA, MissingAAAARouteGap{
							Domain:                  row.Domain,
							Category:                row.Category,
							IPv4InRU:                slices.Clone(row.IPv4.InRU),
							MissingAAAAIP:           ip,
							Prefix:                  findingPrefix,
							CoveringPrefix:          coveringPrefix,
							MoreSpecificPrefix:      moreSpecificPrefix,
							OriginASNs:              slices.Clone(findingASNs),
							MoreSpecificOriginASNs:  slices.Clone(moreSpecificASNs),
							MoreSpecificConflict:    moreSpecificConflict,
							MoreSpecificGlobalGuard: moreSpecificGlobalGuard,
							HasGlobalGuardSubprefix: hasGlobalGuardSubprefix,
							OriginUnavailable:       origin.failed,
						})
					}
					findings = append(findings, f)
				}
			}
		}
		current := [2]string{row.IPv4.Outcome, row.IPv6.Outcome}
		if before, ok := prior[row.Domain]; ok && before != current {
			deltas = append(deltas, map[string]any{"domain": row.Domain, "previous": before, "current": current})
		}
	}
	v4, v6 := auditMetrics(rows, false), auditMetrics(rows, true)
	status := "PASS"
	switch {
	case len(domains) == 0 || errors == len(domains) || v4["resolved_domains"] == 0:
		status = "SOURCE_UNAVAILABLE"
	case errors > 0:
		status = "PARTIAL_SOURCE_UNAVAILABLE"
	case len(findings) > 0:
		status = "REVIEW_REQUIRED"
	}
	baseline := "MISSING_OR_EXPIRED"
	if previous != nil {
		baseline = "FOUND"
	}
	sort.Slice(missingAAAA, func(i, j int) bool {
		if missingAAAA[i].Domain != missingAAAA[j].Domain {
			return missingAAAA[i].Domain < missingAAAA[j].Domain
		}
		return missingAAAA[i].MissingAAAAIP < missingAAAA[j].MissingAAAAIP
	})
	report := map[string]any{
		"schema": "v42-dns-bgp-audit-v1", "generated_at": now.UTC().Format(time.RFC3339Nano), "baseline_status": baseline,
		"note":                "Control-domain sample only; not a global GeoIP accuracy claim. DOMAIN_POLICY and NO_AAAA are tracked separately from UNKNOWN and are not counted as GeoIP FN.",
		"status":              status,
		"metrics":             map[string]any{"ipv4": v4, "ipv6": v6},
		"deltas_vs_previous":  deltas,
		"domains":             rows,
		"findings":            findings,
		"missing_aaaa_routes": missingAAAA,
		"advisory_only":       true,
	}
	if ecsSubnet != "" {
		report["ecs_subnet"] = ecsSubnet
	}
	return report
}

func loadAuditDATSpaces(releaseDir string) (map[string]ipset.Space, *replay.ReleaseManifest, error) {
	manifest, err := replay.ParseAndValidateReleaseManifest(filepath.Join(releaseDir, replay.ReleaseManifestName), "", false)
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(releaseDir, "geoip_RU.dat")
	want := manifest.Assets["geoip_RU.dat"]
	asset, err := replay.DescribeAsset(path, want.Bytes)
	if err != nil || asset != want {
		return nil, nil, fmt.Errorf("release DAT size or SHA-256 mismatch")
	}
	cats, digest, err := gate.ReadStrictDAT(path)
	if err != nil || digest != want.SHA256 {
		return nil, nil, fmt.Errorf("invalid or unbound release DAT")
	}
	ru, ok := cats["RU"]
	if !ok || ru.IsEmpty() {
		return nil, nil, fmt.Errorf("release DAT lacks RU coverage")
	}
	return cats, manifest, nil
}

func loadAuditRUSpace(releaseDir string) (ipset.Space, error) {
	cats, _, err := loadAuditDATSpaces(releaseDir)
	if err != nil {
		return ipset.Space{}, err
	}
	return cats["RU"], nil
}

// DNSBGPAuditOptions configures advisory DNS/BGP audit execution and baseline persistence.
type DNSBGPAuditOptions struct {
	EnqueueResearchStatePath string
	DataDir                  string // Defaults to ".github/data".
	ECSSubnet                string
	ReleaseDir               string
	PreviousPath             string
	UpdateBaselinePath       string
	DomainsPath              string // Defaults to ".github/data/v42-dns-audit-domains.tsv"
	OutPath                  string
	SummaryPath              string
	EnableRUReachability     bool
	NativeTunnelEnabled      bool
	RUProbeMaxTargets        int
	ReachabilityRunner       *reachability.Runner
	HTTPClient               *http.Client
	Now                      func() time.Time
}

// readDNSBGPKnownASNs reads every ASN in the three managed registries.
func readDNSBGPKnownASNs(dataDir string) (map[uint32]bool, error) {
	if dataDir == "" {
		dataDir = ".github/data"
	}
	company, err := replay.ReadCompanyASNRegistry(filepath.Join(dataDir, "geoip_RU_company_asns.tsv"), nil, 1)
	if err != nil {
		return nil, err
	}
	known := make(map[uint32]bool, len(company))
	for asn := range company {
		known[asn] = true
	}
	for _, name := range []string{"v41-global-infrastructure-asns.tsv", "v42-verified-service-overlay.tsv"} {
		f, err := os.Open(filepath.Join(dataDir, name))
		if err != nil {
			return nil, err
		}
		r := csv.NewReader(f)
		r.Comma = '\t'
		header, err := r.Read()
		if err != nil || len(header) == 0 || !strings.EqualFold(strings.TrimPrefix(header[0], "\ufeff"), "asn") {
			f.Close()
			return nil, fmt.Errorf("invalid ASN registry header: %s", name)
		}
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			asn, err := bgpindex.ParseASNToken(row[0])
			if err != nil {
				f.Close()
				return nil, fmt.Errorf("%s: invalid ASN %q", name, row[0])
			}
			known[asn] = true
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	return known, nil
}

func enqueueDNSBGPTargets(report map[string]any, opts DNSBGPAuditOptions, now time.Time) error {
	report["enqueued_fn_asns"] = []string{}
	report["enqueued_fp_asns"] = []string{}
	if opts.EnqueueResearchStatePath == "" || report["status"] == "SOURCE_UNAVAILABLE" {
		return nil
	}
	rows := []map[string]any{}
	findings, _ := report["findings"].([]map[string]any)
	for _, finding := range findings {
		outcome, _ := finding["outcome"].(string)
		family, _ := finding["family"].(string)
		ip, ipErr := netip.ParseAddr(fmt.Sprint(finding["ip"]))
		prefix, prefixErr := netip.ParsePrefix(fmt.Sprint(finding["prefix"]))
		if (outcome != "FN" && outcome != "FP") || ipErr != nil || prefixErr != nil || ip.Is4In6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() || !prefix.Contains(ip) ||
			(family != "ipv4" && family != "ipv6") || (family == "ipv4") != ip.Is4() || finding["origin_invalid_prefix"] == true {
			continue
		}
		asns, _ := finding["origin_asns"].([]string)
		for _, token := range asns {
			asn, err := bgpindex.ParseASNToken(token)
			if err != nil {
				continue
			}
			reason := fmt.Sprintf("dns-bgp-audit %s: domain=%s family=%s ip=%s prefix=%s", outcome, finding["domain"], family, ip, prefix)
			if rule, ok := finding["decision_reason"].(string); ok && rule != "" {
				reason += " rule=" + rule
			}
			if source, ok := finding["decision_source"].(string); ok && source != "" {
				reason += " source=" + source
			}
			observation := map[string]any{"domain": finding["domain"], "family": family, "ip": ip.String(), "prefix": prefix.String(), "outcome": outcome, "origin_asn": asn}
			for _, field := range []string{"decision_reason", "decision_source", "attribution_confidence"} {
				if value, ok := finding[field].(string); ok && value != "" {
					observation[field] = value
				}
			}
			sources := []string{"dns-bgp-audit:" + strings.ToLower(outcome)}
			if finding["ipv4_covered_ipv6_gap"] == true {
				sources = append(sources, "dns-bgp-audit:missing-aaaa")
				reason += " gap=MISSING_AAAA_FOR_IPV4_COVERED_SERVICE"
			}
			rows = append(rows, map[string]any{"asn": asn, "organization": "", "presumed_group": "dns-bgp-audit", "discovery_sources": sources, "discovery_reasons": []string{reason}, "outcome": outcome, "routing_observation": observation})
		}
	}
	if len(rows) == 0 {
		return nil
	}
	state, err := loadResearchProgress(opts.EnqueueResearchStatePath)
	if err != nil {
		return err
	}
	candidates := state["candidates"].(map[string]any)
	before := map[uint32]string{}
	for _, row := range rows {
		asn := row["asn"].(uint32)
		raw, err := json.Marshal(candidates[strconv.FormatUint(uint64(asn), 10)])
		if err != nil {
			return err
		}
		before[asn] = string(raw)
	}
	enqueueResearchCandidates(state, rows, now)
	if datSHA, ok := report["release_dat_sha256"].(string); ok && len(datSHA) == 64 {
		for asn := range before {
			entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
			entry["dns_research_requested_dat_sha256"] = datSHA
		}
	}
	for _, row := range rows {
		asn := row["asn"].(uint32)
		entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		observations, ok := entry["dns_routing_observations"].(map[string]any)
		if entry["dns_routing_observations"] != nil && !ok {
			return fmt.Errorf("invalid routing observations for AS%d", asn)
		}
		if observations == nil {
			observations = map[string]any{}
			entry["dns_routing_observations"] = observations
		}
		observation := row["routing_observation"].(map[string]any)
		raw, err := json.Marshal(observation)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		key := hex.EncodeToString(digest[:])
		if observations[key] == nil {
			observation["observed_at"] = now.UTC().Format(time.RFC3339Nano)
			observations[key] = observation
		}
	}
	changed := map[uint32]bool{}
	for asn, previous := range before {
		raw, err := json.Marshal(candidates[strconv.FormatUint(uint64(asn), 10)])
		if err != nil {
			return err
		}
		if string(raw) != previous {
			changed[asn] = true
			entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
			entry["dns_research_requested_at"] = now.UTC().Format(time.RFC3339Nano)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	byOutcome := map[string]map[string]bool{"FN": {}, "FP": {}}
	for _, row := range rows {
		asn := row["asn"].(uint32)
		if changed[asn] {
			byOutcome[row["outcome"].(string)][fmt.Sprintf("AS%d", asn)] = true
		}
	}
	if err := saveResearchProgress(opts.EnqueueResearchStatePath, state, now); err != nil {
		return err
	}
	report["enqueued_fn_asns"] = sortedKeys(byOutcome["FN"])
	report["enqueued_fp_asns"] = sortedKeys(byOutcome["FP"])
	return nil
}

// RunDNSBGPAuditWithOptions runs the DNS/BGP audit and optionally updates
// the managed dns_bgp_audit_prev.json baseline without clobbering it on outage.
func RunDNSBGPAuditWithOptions(opts DNSBGPAuditOptions) error {
	if opts.ECSSubnet != "" {
		prefix, err := netip.ParsePrefix(opts.ECSSubnet)
		if err != nil || prefix != prefix.Masked() || prefix.String() != opts.ECSSubnet || prefix.Addr().Is4In6() ||
			(prefix.Addr().Is4() && (prefix.Bits() < 8 || prefix.Bits() > 24)) ||
			(prefix.Addr().Is6() && (prefix.Bits() < 24 || prefix.Bits() > 56)) {
			return fmt.Errorf("invalid ECS subnet %q: expected canonical IPv4 /8../24 or IPv6 /24../56 CIDR", opts.ECSSubnet)
		}
	}
	categories, manifest, err := loadAuditDATSpaces(opts.ReleaseDir)
	if err != nil {
		return err
	}
	space := categories["RU"]
	domainsPath := opts.DomainsPath
	if domainsPath == "" {
		domainsPath = ".github/data/v42-dns-audit-domains.tsv"
	}
	domains, err := readControlDomains(domainsPath)
	if err != nil {
		return err
	}
	var previous []auditDomainRow
	var verification []routingVerification
	if opts.PreviousPath != "" {
		raw, err := os.ReadFile(opts.PreviousPath)
		if err == nil {
			var doc struct {
				Domains      []auditDomainRow      `json:"domains"`
				Verification []routingVerification `json:"routing_verification"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || doc.Domains == nil {
				return fmt.Errorf("invalid previous DNS/BGP audit")
			}
			previous = doc.Domains
			verification = doc.Verification
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	guardPath := filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv")
	if _, statErr := os.Stat(guardPath); os.IsNotExist(statErr) && opts.DataDir == "" && opts.DomainsPath != "" {
		alt := filepath.Join(filepath.Dir(opts.DomainsPath), "v41-global-infrastructure-asns.tsv")
		if _, altErr := os.Stat(alt); altErr == nil {
			guardPath = alt
		}
	}
	guards, err := replay.LoadGlobalGuardASNs(guardPath)
	if err != nil {
		return err
	}
	report := buildDNSBGPAudit(domains, space, asn.AuditFetcher(ctx, client), previous, now, opts.ECSSubnet, guards)
	report["release_dat_sha256"] = manifest.Assets["geoip_RU.dat"].SHA256
	attributeDNSFindings(report["findings"].([]map[string]any), categories, dnsAuditRules(opts.ReleaseDir, manifest, opts.DataDir))
	policies := map[string]string{}
	for _, domain := range domains {
		policies[domain.domain] = domain.policy
	}
	report["routing_verification"] = verifyRoutingFindings(verification, report["findings"].([]map[string]any), space, manifest, policies)
	if opts.EnableRUReachability || nativeRUVPNEnabled(opts.NativeTunnelEnabled) || opts.ReachabilityRunner != nil {
		probeTargets := QueueRUReachabilityFromDNSBGP(report, now)
		if len(probeTargets) > 0 {
			runner := opts.ReachabilityRunner
			if runner == nil {
				runner = newRUReachabilityRunner(client, opts.RUProbeMaxTargets, opts.ReleaseDir, opts.NativeTunnelEnabled)
			} else if opts.RUProbeMaxTargets > 0 && runner.Budget <= 0 {
				runner.Budget = opts.RUProbeMaxTargets
			}
			if runner.Now == nil {
				runner.Now = func() time.Time { return now }
			}
			reachReport := EvaluateDisputedRoutesReachability(ctx, runner, probeTargets)
			report["ru_reachability"] = reachReport
			byDomainIP := map[string]reachability.TargetAssessment{}
			for _, a := range reachReport.Assessments {
				byDomainIP[a.Target.Domain+"|"+a.Target.IP] = a
			}
			if findings, ok := report["findings"].([]map[string]any); ok {
				for _, f := range findings {
					key := fmt.Sprint(f["domain"]) + "|" + fmt.Sprint(f["ip"])
					if a, ok := byDomainIP[key]; ok {
						f["ru_reachability_verdict"] = string(a.Verdict)
						f["ru_independent_asns"] = a.IndependentRUASNs
						f["ru_operator_divergence"] = a.OperatorDivergence.Detected
						f["ru_hold_active"] = a.HoldActive
					}
				}
			}
		}
	}
	if err := enqueueDNSBGPTargets(report, opts, now); err != nil {
		return err
	}
	if regPlan, regErr := PlanRegressionFixtures(report, RegressionFixtureOptions{
		AsOf:                 now,
		RoutingFixturesPath:  filepath.Join(dataDir, "v41-routing-fixtures.tsv"),
		GroundTruthPanelPath: filepath.Join(filepath.Dir(dataDir), "eval", "v42-ground-truth-panel.tsv"),
		ControlDomainsPath:   domainsPath,
		TelegramFeedPath:     filepath.Join(dataDir, "v41-telegram-official-cidrs.txt"),
	}); regErr == nil {
		report["regression_fixture_candidates"] = regPlan
	}
	if err := writeJSON(opts.OutPath, report); err != nil {
		return err
	}
	if opts.UpdateBaselinePath != "" && report["status"] != "SOURCE_UNAVAILABLE" {
		if err := writeJSON(opts.UpdateBaselinePath, report); err != nil {
			return err
		}
	}
	if opts.SummaryPath != "" {
		f, err := os.OpenFile(opts.SummaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(f, "## DNS/BGP Recall & Precision Audit (Control Sample)\n\n- Status: %s\n- Advisory findings: %d\n- Not a global accuracy claim. Precision and Recall are paired with sample_size and UNKNOWN; unavailable observations never improve metrics.\n\n%s", report["status"], len(report["findings"].([]map[string]any)), formatDNSBGPMetricsSummary(report))
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}
