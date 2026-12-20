package maint

import (
	"context"
	"encoding/csv"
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
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type controlDomain struct {
	domain, category, policy string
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
		d := controlDomain{strings.ToLower(strings.TrimSpace(row[0])), strings.TrimSpace(row[1]), strings.TrimSpace(row[2])}
		if d.domain == "" || d.category == "" || seen[d.domain] {
			return nil, fmt.Errorf("invalid or duplicate control domain")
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

type auditJSONFetcher func(string) (map[string]any, error)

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
	if delay <= 0 {
		return ctx.Err()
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

// auditFetcher retains the 8s HTTP timeout, a 250ms global safety interval,
// successful-response caching and bounded retries. Source-specific limits
// additionally respect each upstream's published concurrency/rate policy.
func auditFetcher(ctx context.Context, client *http.Client) auditJSONFetcher {
	var cacheMu sync.RWMutex
	cache := map[string]map[string]any{}
	var paceMu sync.Mutex
	var nextSlot time.Time
	limiters := map[string]*auditRequestLimiter{
		"ripestat":  newAuditRequestLimiter(auditSourcePolicyForHost("stat.ripe.net")),
		"rdap":      newAuditRequestLimiter(auditSourcePolicyForHost("rdap.db.ripe.net")),
		"peeringdb": newAuditRequestLimiter(auditSourcePolicyForHost("www.peeringdb.com")),
		"shodan":    newAuditRequestLimiter(auditSourcePolicyForHost("internetdb.shodan.io")),
	}
	shodanBreaker := &shodanRunBreaker{}
	pause := func(delay time.Duration) error {
		if delay <= 0 {
			return ctx.Err()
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
	reserveSlot := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		paceMu.Lock()
		now := time.Now()
		var wait time.Duration
		if now.Before(nextSlot) {
			wait = nextSlot.Sub(now)
			nextSlot = nextSlot.Add(250 * time.Millisecond)
		} else {
			nextSlot = now.Add(250 * time.Millisecond)
		}
		paceMu.Unlock()
		return pause(wait)
	}
	return func(endpoint string) (map[string]any, error) {
		cacheMu.RLock()
		doc, ok := cache[endpoint]
		cacheMu.RUnlock()
		if ok {
			return doc, nil
		}
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		key := auditSourceKey(parsed.Hostname())
		if key == "shodan" {
			if !shodanBreaker.Allow() {
				return nil, errShodanCircuitOpen
			}
			ip, err := netip.ParseAddr(strings.TrimPrefix(parsed.Path, "/"))
			if err != nil {
				return nil, err
			}
			limiter := limiters[key]
			release, err := limiter.acquire(ctx)
			if err != nil {
				return nil, err
			}
			defer release()
			if !shodanBreaker.Allow() {
				return nil, errShodanCircuitOpen
			}
			if err := limiter.wait(ctx, endpoint); err != nil {
				return nil, err
			}
			record, found, err := fetchShodanInternetDB(ctx, client, shodanBaseURL, shodanBreaker, ip)
			if err != nil {
				return nil, err
			}
			return map[string]any{"found": found, "tags": record.Tags}, nil
		}
		policy := auditSourcePolicyForHost(parsed.Hostname())
		limiter := limiters[key]
		for attempt := 0; attempt < 2; attempt++ {
			if err := reserveSlot(); err != nil {
				return nil, err
			}
			release, err := limiter.acquire(ctx)
			if err != nil {
				return nil, err
			}

			// A same-endpoint caller may have waited behind a successful fetch.
			// Recheck the cache before reserving another upstream request.
			cacheMu.RLock()
			doc, ok := cache[endpoint]
			cacheMu.RUnlock()
			if ok {
				release()
				return doc, nil
			}
			if err := limiter.wait(ctx, endpoint); err != nil {
				release()
				return nil, err
			}

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				release()
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "Geoip-ru-server-v42-audit/1.0")
			resp, requestErr := client.Do(req)
			retryable := requestErr != nil
			var responseErr error
			if requestErr == nil {
				const limit = 4 * 1024 * 1024
				raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && readErr == nil && len(raw) <= limit {
					doc, decodeErr := decodeStateJSON(raw)
					if decodeErr == nil {
						cacheMu.Lock()
						cache[endpoint] = doc
						cacheMu.Unlock()
						release()
						return doc, nil
					}
					retryable = true
				} else if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusTooManyRequests &&
					resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusServiceUnavailable &&
					resp.StatusCode != http.StatusGatewayTimeout {
					responseErr = fmt.Errorf("source HTTP %d", resp.StatusCode)
				} else {
					retryable = true
				}
			}
			release()
			if responseErr != nil {
				return nil, responseErr
			}
			if attempt == 0 && policy.retry && retryable {
				if err := pause(2 * time.Second); err != nil {
					return nil, err
				}
				continue
			}
			break
		}
		return nil, fmt.Errorf("audit source unavailable")
	}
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
				if err != nil || addr.Zone() != "" || (family.number == 1 && !addr.Is4()) || (family.number == 28 && !addr.Is6()) {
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
	asns   []string
	failed bool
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
	return auditOrigin{asns: sortedKeys(set)}
}

type auditFamily struct {
	IPs       []string `json:"ips"`
	InRU      []string `json:"in_ru"`
	OutRU     []string `json:"out_ru"`
	DNSStatus string   `json:"dns_status"`
	Outcome   string   `json:"outcome"`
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
	case policy == "UNKNOWN":
		f.Outcome = "UNKNOWN_POLICY"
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
	Domain   string      `json:"domain"`
	Category string      `json:"category"`
	Policy   string      `json:"expected_policy"`
	CNAME    []string    `json:"cname"`
	ASNs     []string    `json:"origin_asns"`
	ASNState string      `json:"asn_status"`
	IPv4     auditFamily `json:"ipv4"`
	IPv6     auditFamily `json:"ipv6"`
}

func auditRate(num, den int) any {
	if den == 0 {
		return nil
	}
	return math.RoundToEven(float64(num)*10000/float64(den)) / 10000
}

func auditMetrics(rows []auditDomainRow, ipv6 bool) map[string]any {
	counts := map[string]int{"TP": 0, "TN": 0, "FP": 0, "FN": 0, "UNKNOWN": 0}
	resolved := 0
	for _, row := range rows {
		f := row.IPv4
		if ipv6 {
			f = row.IPv6
		}
		if len(f.IPs) > 0 {
			resolved++
		}
		if _, ok := counts[f.Outcome]; ok {
			counts[f.Outcome]++
		}
	}
	m := map[string]any{"total_domains": len(rows), "resolved_domains": resolved, "resolved_share": auditRate(resolved, len(rows))}
	for k, n := range counts {
		m[k] = n
	}
	tp, tn, fp, fn := counts["TP"], counts["TN"], counts["FP"], counts["FN"]
	m["recall"], m["precision"] = auditRate(tp, tp+fn), auditRate(tp, tp+fp)
	m["specificity"], m["fpr"] = auditRate(tn, tn+fp), auditRate(fp, fp+tn)
	return m
}

func buildDNSBGPAudit(domains []controlDomain, space ipset.Space, fetch auditJSONFetcher, previous []auditDomainRow, now time.Time, ecsSubnet string) map[string]any {
	rows := []auditDomainRow{}
	findings, deltas := []map[string]any{}, []map[string]any{}
	origins := map[string]auditOrigin{}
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
			for _, asn := range origin.asns {
				asns[asn] = true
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
		rows = append(rows, row)
		for _, item := range []struct {
			family string
			value  auditFamily
		}{{"ipv4", row.IPv4}, {"ipv6", row.IPv6}} {
			if item.value.Outcome == "FP" || item.value.Outcome == "FN" {
				findings = append(findings, map[string]any{"domain": row.Domain, "family": item.family, "outcome": item.value.Outcome, "advisory_only": true})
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
	report := map[string]any{
		"schema": "v42-dns-bgp-audit-v1", "generated_at": now.UTC().Format(time.RFC3339Nano), "baseline_status": baseline,
		"note":   "Control-domain sample only; not a global GeoIP accuracy claim. DOMAIN_POLICY and NO_AAAA are not counted as GeoIP FN.",
		"status": status, "metrics": map[string]any{"ipv4": v4, "ipv6": v6},
		"deltas_vs_previous": deltas, "domains": rows, "findings": findings, "advisory_only": true,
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
	enqueued := []string{}
	report["enqueued_fn_asns"] = enqueued
	if opts.EnqueueResearchStatePath == "" || report["status"] == "SOURCE_UNAVAILABLE" {
		return nil
	}
	domainsByASN := map[uint32]map[string]bool{}
	for _, row := range report["domains"].([]auditDomainRow) {
		if row.Policy != "DIRECT_REQUIRED" || (row.IPv4.Outcome != "FN" && row.IPv6.Outcome != "FN") {
			continue
		}
		for _, token := range row.ASNs {
			asn, err := bgpindex.ParseASNToken(token)
			if err != nil {
				continue
			}
			if domainsByASN[asn] == nil {
				domainsByASN[asn] = map[string]bool{}
			}
			domainsByASN[asn][row.Domain] = true
		}
	}
	if len(domainsByASN) == 0 {
		return nil
	}
	known, err := readDNSBGPKnownASNs(opts.DataDir)
	if err != nil {
		return fmt.Errorf("read managed ASN registries: %w", err)
	}
	rows := []map[string]any{}
	for asn, domains := range domainsByASN {
		if known[asn] {
			continue
		}
		rows = append(rows, map[string]any{
			"asn": asn, "organization": "", "presumed_group": "dns-bgp-audit",
			"discovery_sources": []string{"dns-bgp-audit:fn"},
			"discovery_reasons": []string{"dns-bgp-audit FN: " + strings.Join(sortedKeys(domains), ",")},
		})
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
	for asn, previous := range before {
		raw, err := json.Marshal(candidates[strconv.FormatUint(uint64(asn), 10)])
		if err != nil {
			return err
		}
		if string(raw) != previous {
			enqueued = append(enqueued, fmt.Sprintf("AS%d", asn))
		}
	}
	if len(enqueued) == 0 {
		return nil
	}
	sort.Strings(enqueued)
	if err := saveResearchProgress(opts.EnqueueResearchStatePath, state, now); err != nil {
		return err
	}
	report["enqueued_fn_asns"] = enqueued
	return nil
}

// RunDNSBGPAudit evaluates actual DNS and BGP evidence against a verified
// production DAT. Findings remain advisory and never mutate a registry.
func RunDNSBGPAudit(releaseDir, previousPath, outPath, summaryPath string) error {
	return RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		ReleaseDir:   releaseDir,
		PreviousPath: previousPath,
		OutPath:      outPath,
		SummaryPath:  summaryPath,
	})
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
	space, err := loadAuditRUSpace(opts.ReleaseDir)
	if err != nil {
		return err
	}
	domainsPath := opts.DomainsPath
	if domainsPath == "" {
		domainsPath = ".github/data/v42-dns-audit-domains.tsv"
	}
	domains, err := readControlDomains(domainsPath)
	if err != nil {
		return err
	}
	var previous []auditDomainRow
	if opts.PreviousPath != "" {
		raw, err := os.ReadFile(opts.PreviousPath)
		if err == nil {
			var doc struct {
				Domains []auditDomainRow `json:"domains"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || doc.Domains == nil {
				return fmt.Errorf("invalid previous DNS/BGP audit")
			}
			previous = doc.Domains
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
	report := buildDNSBGPAudit(domains, space, auditFetcher(ctx, client), previous, now, opts.ECSSubnet)
	if err := enqueueDNSBGPTargets(report, opts, now); err != nil {
		return err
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
		_, err = fmt.Fprintf(f, "## DNS/BGP Recall & Precision Audit (Control Sample)\n\n- Status: %s\n- Advisory findings: %d\n- Not a global accuracy claim.\n", report["status"], len(report["findings"].([]map[string]any)))
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}
