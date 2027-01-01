package maint

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
)

const (
	defaultRegressionMinConfirmations = 2
	defaultRegressionEvidenceURL      = "https://github.com/SpeedeMiner/Geoip-ru-server/actions"
)

var (
	regSlugSanitizer = regexp.MustCompile(`[^a-z0-9]+`)
	regGTEntryIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	regGTUTCRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$`)
	regGTPriorityRe  = regexp.MustCompile(`^(?:0|[1-9]\d{0,5})$`)
	regGTHeader      = []string{
		"entry_id", "target_cidr", "af", "stratum", "expected_route", "scope",
		"entity_name", "provenance_source", "verified_at", "rationale",
	}
	regGTStrata = map[string]string{
		"RU_CORE_SERVICES":            "DIRECT",
		"RU_REGIONAL_AND_LOCAL_CLOUD": "DIRECT",
		"FOREIGN_AND_GLOBAL_SERVICES": "PROXY",
		"GLOBAL_CDN_HARD_EXCLUDED":    "PROXY",
		"PRIVATE_AND_SPECIAL":         "PRIVATE",
		"DISPUTED_OBSERVE_ONLY":       "OBSERVE",
	}
)

// RegressionGroundTruthRow mirrors a validated row of v42-ground-truth-panel.tsv
// without creating an import cycle between internal/maint and internal/audit.
type RegressionGroundTruthRow struct {
	EntryID          string       `json:"entry_id"`
	TargetCIDR       string       `json:"target_cidr"`
	AF               string       `json:"af"`
	Stratum          string       `json:"stratum"`
	ExpectedRoute    string       `json:"expected_route"`
	Scope            string       `json:"scope"`
	EntityName       string       `json:"entity_name"`
	ProvenanceSource string       `json:"provenance_source"`
	VerifiedAt       string       `json:"verified_at"`
	Rationale        string       `json:"rationale"`
	Priority         int          `json:"priority"`
	Prefix           netip.Prefix `json:"-"`
}

// RegressionFixtureOptions configures deterministic regression fixture generation.
type RegressionFixtureOptions struct {
	MinConfirmations     int
	AsOf                 time.Time
	RoutingFixturesPath  string
	GroundTruthPanelPath string
	ControlDomainsPath   string
	TelegramFeedPath     string
	Apply                bool
}

// RegressionFixtureDomainRow describes a control-domain addition in TSV-compatible form.
type RegressionFixtureDomainRow struct {
	Domain         string `json:"domain"`
	Category       string `json:"category"`
	ExpectedPolicy string `json:"expected_policy"`
	Notes          string `json:"notes"`
}

// RegressionFixtureCandidate represents a confirmed, deduplicated regression fixture ready for panel addition.
type RegressionFixtureCandidate struct {
	Domain            string                      `json:"domain"`
	Family            string                      `json:"family"`
	IP                string                      `json:"ip"`
	TargetCIDR        string                      `json:"target_cidr"`
	Outcome           string                      `json:"outcome"`
	ExpectedRoute     string                      `json:"expected_route"`
	ConfirmationCount int                         `json:"confirmation_count"`
	EvidenceURL       string                      `json:"evidence_url"`
	RoutingFixtureRow gate.RoutingFixtureRow      `json:"routing_fixture_row"`
	GroundTruthRow    RegressionGroundTruthRow    `json:"ground_truth_row"`
	DomainRow         *RegressionFixtureDomainRow `json:"domain_row,omitempty"`
}

// SkippedRegressionCandidate explains why a finding was not promoted to a regression fixture.
type SkippedRegressionCandidate struct {
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

// RegressionFixturePlan is the deterministic output of PlanRegressionFixtures.
type RegressionFixturePlan struct {
	Schema                  string                       `json:"schema"`
	GeneratedAt             string                       `json:"generated_at"`
	MinConfirmations        int                          `json:"min_confirmations"`
	Candidates              []RegressionFixtureCandidate `json:"candidates"`
	Skipped                 []SkippedRegressionCandidate `json:"skipped"`
	RoutingFixtureAdditions int                          `json:"routing_fixture_additions"`
	GroundTruthAdditions    int                          `json:"ground_truth_additions"`
	DomainAdditions         int                          `json:"domain_additions"`
}

func formatDNSBGPMetricsSummary(report map[string]any) string {
	metrics, _ := report["metrics"].(map[string]any)
	if len(metrics) == 0 {
		return ""
	}
	fmtRate := func(v any) string {
		f, ok := v.(float64)
		if !ok {
			return "N/A"
		}
		return fmt.Sprintf("%.2f%%", f*100)
	}
	fmtInt := func(v any) int {
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		default:
			return 0
		}
	}
	var b strings.Builder
	b.WriteString("| Family | Precision | Recall | Sample size | UNKNOWN | Total |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|\n")
	for _, af := range []string{"ipv4", "ipv6"} {
		m, ok := metrics[af].(map[string]any)
		if !ok {
			continue
		}
		prec := fmtRate(m["precision"])
		rec := fmtRate(m["recall"])
		unk := fmtInt(m["unknown"])
		if unk == 0 {
			unk = fmtInt(m["UNKNOWN"])
		}
		if unk > 0 {
			prec += fmt.Sprintf(" (LB %s)", fmtRate(m["precision_lower_bound"]))
			rec += fmt.Sprintf(" (LB %s)", fmtRate(m["recall_lower_bound"]))
		}
		sample := fmtInt(m["sample_size"])
		if sample == 0 {
			sample = fmtInt(m["evaluated_domains"])
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d |\n",
			af, prec, rec, sample, unk, fmtInt(m["total_domains"]))
	}
	return b.String()
}

func normalizeRegressionDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" || !ruBlockedHost(d) {
		return "", false
	}
	return d, true
}

func normalizeRegressionIP(raw string) (netip.Addr, netip.Prefix, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "%") {
		return netip.Addr{}, netip.Prefix{}, "", false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Is4In6() || addr.Zone() != "" {
		return netip.Addr{}, netip.Prefix{}, "", false
	}
	af := "ipv4"
	if addr.Is6() {
		af = "ipv6"
	}
	pfx := netip.PrefixFrom(addr, addr.BitLen())
	return addr, pfx, af, true
}

func regressionEntryID(af, domain, targetCIDR, expectedRoute string) string {
	slug := strings.Trim(regSlugSanitizer.ReplaceAllString(strings.ToLower(domain), "-"), "-")
	if len(slug) > 24 {
		slug = strings.TrimRight(slug[:24], "-")
	}
	if slug == "" {
		slug = "host"
	}
	sum := sha256.Sum256([]byte(domain + "|" + targetCIDR + "|" + expectedRoute))
	return fmt.Sprintf("reg-%s-%s-%s", af, slug, hex.EncodeToString(sum[:4]))
}

func extractEvidenceURL(finding map[string]any, verified []routingVerification, domain, ip string) string {
	for _, v := range verified {
		if v.Domain == domain && v.IP == ip {
			for _, candidate := range []string{v.VerifiedRun, v.ObservedRun} {
				if strings.HasPrefix(candidate, "https://") && !strings.ContainsAny(candidate, " \t\r\n#") {
					return candidate
				}
			}
		}
	}
	if src, ok := finding["decision_source"].(string); ok && strings.HasPrefix(src, "https://") && !strings.ContainsAny(src, " \t\r\n#") {
		return src
	}
	return defaultRegressionEvidenceURL
}

func extractConfirmationCount(finding map[string]any, verifiedMap map[string]routingVerification, domain, family, ip, outcome string) int {
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%s", domain, family, ip, outcome)
	best := 0
	if v, ok := verifiedMap[key]; ok {
		if v.ConfirmationCount > best {
			best = v.ConfirmationCount
		}
		if len(v.ConfirmedRuns) > best {
			best = len(v.ConfirmedRuns)
		}
	}
	if raw, ok := finding["confirmation_count"]; ok {
		switch n := raw.(type) {
		case int:
			if n > best {
				best = n
			}
		case int64:
			if int(n) > best {
				best = int(n)
			}
		case float64:
			if int(n) > best {
				best = int(n)
			}
		}
	}
	if best == 0 {
		best = 1
	}
	return best
}

func loadExistingRoutingAddrs(path, telegramFeedPath string, asOf time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	rows, err := gate.ReadRoutingFixtures(path, telegramFeedPath, asOf, nil)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, r := range rows {
		if addr, _, _, ok := normalizeRegressionIP(r.Address); ok {
			out[addr.String()] = true
		}
	}
	return out, nil
}

func readExistingGroundTruthPanel(path string) ([]RegressionGroundTruthRow, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return nil, false, fmt.Errorf("UTF-8 BOM not allowed in ground truth panel")
	}
	if strings.ContainsRune(string(raw), '\r') {
		return nil, false, fmt.Errorf("CRLF not allowed in ground truth panel")
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	r.LazyQuotes = false
	records, err := r.ReadAll()
	if err != nil {
		return nil, false, fmt.Errorf("read ground truth panel TSV: %w", err)
	}
	if len(records) == 0 {
		return nil, false, fmt.Errorf("invalid panel header")
	}
	hdr := records[0]
	hasPriority := false
	if len(hdr) == len(regGTHeader)+1 && hdr[len(regGTHeader)] == "priority" {
		hasPriority = true
	} else if len(hdr) != len(regGTHeader) {
		return nil, false, fmt.Errorf("invalid panel header")
	}
	if !slices.Equal(hdr[:len(regGTHeader)], regGTHeader) {
		return nil, false, fmt.Errorf("invalid panel header")
	}

	ids := map[string]bool{}
	entries := make([]RegressionGroundTruthRow, 0, len(records)-1)
	for idx, rec := range records[1:] {
		lineNum := idx + 2
		if len(rec) != len(hdr) {
			return nil, false, fmt.Errorf("missing or malformed field at line %d", lineNum)
		}
		for _, v := range rec {
			if v == "" || v != strings.TrimSpace(v) {
				return nil, false, fmt.Errorf("missing or malformed field at line %d", lineNum)
			}
		}
		eid := rec[0]
		if !regGTEntryIDRe.MatchString(eid) || eid != strings.ToLower(eid) || ids[eid] {
			return nil, false, fmt.Errorf("duplicate, uppercase, or invalid entry_id: %s", eid)
		}
		ids[eid] = true
		cidr := rec[1]
		if !strings.Contains(cidr, "/") || strings.Contains(cidr, "%") || cidr != strings.ToLower(cidr) {
			return nil, false, fmt.Errorf("invalid target_cidr for %s: %q", eid, cidr)
		}
		p, err := netip.ParsePrefix(cidr)
		if err != nil || p != p.Masked() || p.String() != cidr {
			return nil, false, fmt.Errorf("non-canonical target_cidr for %s: %q", eid, cidr)
		}
		af := rec[2]
		if (af == "ipv4" && !p.Addr().Is4()) || (af == "ipv6" && !p.Addr().Is6()) || (af != "ipv4" && af != "ipv6") {
			return nil, false, fmt.Errorf("AF mismatch: %s", eid)
		}
		stratum, expectedRoute := rec[3], rec[4]
		if regGTStrata[stratum] != expectedRoute {
			return nil, false, fmt.Errorf("invalid stratum/route: %s", eid)
		}
		wantScope := "PREFIX"
		if p.Bits() == p.Addr().BitLen() {
			wantScope = "HOST"
		}
		if rec[5] != wantScope {
			return nil, false, fmt.Errorf("invalid scope: %s", eid)
		}
		stamp := rec[8]
		if !regGTUTCRe.MatchString(stamp) {
			return nil, false, fmt.Errorf("invalid UTC verified_at: %s", eid)
		}
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			return nil, false, fmt.Errorf("invalid UTC verified_at: %s", eid)
		}
		prioStr := "0"
		if hasPriority {
			prioStr = rec[10]
		}
		if !regGTPriorityRe.MatchString(prioStr) {
			return nil, false, fmt.Errorf("invalid priority: %s", eid)
		}
		prio, _ := strconv.Atoi(prioStr)
		entries = append(entries, RegressionGroundTruthRow{
			EntryID:          eid,
			TargetCIDR:       cidr,
			AF:               af,
			Stratum:          stratum,
			ExpectedRoute:    expectedRoute,
			Scope:            rec[5],
			EntityName:       rec[6],
			ProvenanceSource: rec[7],
			VerifiedAt:       stamp,
			Rationale:        rec[9],
			Priority:         prio,
			Prefix:           p,
		})
	}
	if len(entries) == 0 {
		return nil, false, fmt.Errorf("empty panel")
	}
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			a, b := entries[i], entries[j]
			if a.Prefix.Addr().Is4() != b.Prefix.Addr().Is4() || !a.Prefix.Overlaps(b.Prefix) {
				continue
			}
			parent, child := a, b
			if !(b.Prefix.Bits() >= a.Prefix.Bits() && a.Prefix.Contains(b.Prefix.Addr())) {
				parent, child = b, a
			}
			if a.Prefix == b.Prefix || child.Priority <= parent.Priority {
				return nil, false, fmt.Errorf("overlap without explicit higher child priority: %s, %s", a.EntryID, b.EntryID)
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].EntryID < entries[j].EntryID
	})
	return entries, hasPriority, nil
}

func loadExistingGroundTruthPanel(path string) ([]RegressionGroundTruthRow, map[string]bool, bool, error) {
	ids := map[string]bool{}
	if path == "" {
		return nil, ids, false, nil
	}
	entries, hasPriority, err := readExistingGroundTruthPanel(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ids, false, nil
		}
		return nil, nil, false, err
	}
	for _, e := range entries {
		ids[e.EntryID] = true
	}
	return entries, ids, hasPriority, nil
}

func loadExistingControlDomains(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	rows, err := readControlDomains(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, r := range rows {
		out[strings.ToLower(r.domain)] = true
	}
	return out, nil
}

func groundTruthAlreadyCovered(entries []RegressionGroundTruthRow, pfx netip.Prefix, expectedRoute string) (bool, int) {
	maxParentPrio := -1
	for _, e := range entries {
		if e.Prefix == pfx {
			return true, 0
		}
		if e.Prefix.Addr().Is4() == pfx.Addr().Is4() && e.Prefix.Bits() <= pfx.Bits() && e.Prefix.Contains(pfx.Addr()) {
			if e.ExpectedRoute == expectedRoute {
				return true, 0
			}
			if e.Priority > maxParentPrio {
				maxParentPrio = e.Priority
			}
		}
	}
	if maxParentPrio >= 0 {
		return false, maxParentPrio + 10
	}
	return false, 0
}

func extractReportFindings(report map[string]any) []map[string]any {
	if raw, ok := report["findings"].([]map[string]any); ok {
		return raw
	}
	if rawAny, ok := report["findings"].([]any); ok {
		out := make([]map[string]any, 0, len(rawAny))
		for _, item := range rawAny {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func extractRoutingVerifications(report map[string]any) []routingVerification {
	if raw, ok := report["routing_verification"].([]routingVerification); ok {
		return raw
	}
	if rawAny, ok := report["routing_verification"].([]any); ok {
		b, err := json.Marshal(rawAny)
		if err != nil {
			return nil
		}
		var out []routingVerification
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		return out
	}
	return nil
}

// PlanRegressionFixtures deterministically converts confirmed, reproducible DNS/BGP
// findings into deduplicated Golden Routing Fixtures, Ground Truth sentinels, and
// control-domain additions while rejecting single flaps, outages, and disputed routes.
func PlanRegressionFixtures(report map[string]any, opts RegressionFixtureOptions) (*RegressionFixturePlan, error) {
	minConf := opts.MinConfirmations
	if minConf <= 0 {
		minConf = defaultRegressionMinConfirmations
	}
	asOf := opts.AsOf.UTC()
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}
	plan := &RegressionFixturePlan{
		Schema:           "v42-regression-fixture-plan-v1",
		GeneratedAt:      asOf.Format(time.RFC3339),
		MinConfirmations: minConf,
		Candidates:       []RegressionFixtureCandidate{},
		Skipped:          []SkippedRegressionCandidate{},
	}
	if report == nil {
		return plan, nil
	}
	if status, _ := report["status"].(string); status == "SOURCE_UNAVAILABLE" {
		plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
			Reason: "SOURCE_UNAVAILABLE",
		})
		return plan, nil
	}

	existingAddrs, err := loadExistingRoutingAddrs(opts.RoutingFixturesPath, opts.TelegramFeedPath, asOf)
	if err != nil {
		return nil, err
	}
	existingGT, existingGTIDs, gtHasPriority, err := loadExistingGroundTruthPanel(opts.GroundTruthPanelPath)
	if err != nil {
		return nil, err
	}
	existingDomains, err := loadExistingControlDomains(opts.ControlDomainsPath)
	if err != nil {
		return nil, err
	}

	verifications := extractRoutingVerifications(report)
	verifiedMap := make(map[string]routingVerification, len(verifications))
	for _, v := range verifications {
		d, okD := normalizeRegressionDomain(v.Domain)
		addr, _, af, okIP := normalizeRegressionIP(v.IP)
		outcome := strings.ToUpper(strings.TrimSpace(v.Outcome))
		if !okD || !okIP || (outcome != "FP" && outcome != "FN") {
			continue
		}
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s", d, af, addr.String(), outcome)
		verifiedMap[key] = v
	}

	verifiedDate := asOf.Format(time.DateOnly)
	reviewAfter := asOf.AddDate(0, 0, 90).Format(time.DateOnly)
	verifiedAt := asOf.Format(time.RFC3339)

	batchAddrs := map[string]bool{}
	batchDomains := map[string]bool{}
	findings := extractReportFindings(report)
	for _, f := range findings {
		rawDomain, _ := f["domain"].(string)
		rawIP, _ := f["ip"].(string)
		outcome := strings.ToUpper(strings.TrimSpace(fmt.Sprint(f["outcome"])))
		domain, okD := normalizeRegressionDomain(rawDomain)
		addr, pfx, af, okIP := normalizeRegressionIP(rawIP)
		if !okD || !okIP || (outcome != "FP" && outcome != "FN") {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  strings.TrimSpace(rawDomain),
				IP:      strings.TrimSpace(rawIP),
				Outcome: outcome,
				Reason:  "INVALID_NORMALIZATION",
			})
			continue
		}
		if f["origin_source_unavailable"] == true || f["origin_invalid_prefix"] == true {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      addr.String(),
				Outcome: outcome,
				Reason:  "SOURCE_UNAVAILABLE",
			})
			continue
		}
		if verdict := strings.ToUpper(strings.TrimSpace(fmt.Sprint(f["ru_reachability_verdict"]))); verdict == "HOLD" || verdict == "UNKNOWN" || verdict == "OPERATOR_DIVERGENCE" {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      addr.String(),
				Outcome: outcome,
				Reason:  "REACHABILITY_HOLD",
			})
			continue
		}
		conf := extractConfirmationCount(f, verifiedMap, domain, af, addr.String(), outcome)
		if conf < minConf {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      addr.String(),
				Outcome: outcome,
				Reason:  "SINGLE_FLAP_UNCONFIRMED",
			})
			continue
		}

		ipStr := addr.String()
		expectedRoute := "DIRECT"
		stratum := "RU_CORE_SERVICES"
		policyStr := "DIRECT_REQUIRED"
		if outcome == "FP" {
			expectedRoute = "PROXY"
			stratum = "FOREIGN_AND_GLOBAL_SERVICES"
			policyStr = "PROXY_REQUIRED"
		}

		if batchAddrs[ipStr] {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      ipStr,
				Outcome: outcome,
				Reason:  "DUPLICATE_IN_BATCH",
			})
			continue
		}

		gtCovered, childPrio := groundTruthAlreadyCovered(existingGT, pfx, expectedRoute)
		rfExists := existingAddrs[ipStr]
		if !gtCovered && childPrio > 0 && !gtHasPriority {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      ipStr,
				Outcome: outcome,
				Reason:  "OVERLAP_REQUIRES_PRIORITY_COLUMN",
			})
			gtCovered = true
			if rfExists {
				continue
			}
		}
		if rfExists && gtCovered {
			plan.Skipped = append(plan.Skipped, SkippedRegressionCandidate{
				Domain:  domain,
				IP:      ipStr,
				Outcome: outcome,
				Reason:  "DUPLICATE_EXISTING_PANEL",
			})
			continue
		}

		evidenceURL := extractEvidenceURL(f, verifications, domain, ipStr)
		entryID := regressionEntryID(af, domain, pfx.String(), expectedRoute)
		if existingGTIDs[entryID] {
			gtCovered = true
		}

		var rfRow gate.RoutingFixtureRow
		if !rfExists {
			rfRow = gate.RoutingFixtureRow{
				Service:      fmt.Sprintf("Regression %s %s", domain, strings.ToUpper(af)),
				Address:      ipStr,
				Expected:     expectedRoute,
				EvidenceType: "SNAPSHOT_POLICY",
				EvidenceURL:  evidenceURL,
				VerifiedDate: verifiedDate,
				ReviewAfter:  reviewAfter,
			}
			plan.RoutingFixtureAdditions++
		}

		var gtRow RegressionGroundTruthRow
		if !gtCovered {
			gtRow = RegressionGroundTruthRow{
				EntryID:          entryID,
				TargetCIDR:       pfx.String(),
				AF:               af,
				Stratum:          stratum,
				ExpectedRoute:    expectedRoute,
				Scope:            "HOST",
				EntityName:       fmt.Sprintf("Regression %s", domain),
				ProvenanceSource: evidenceURL,
				VerifiedAt:       verifiedAt,
				Rationale:        fmt.Sprintf("Auto-generated regression sentinel from confirmed DNS/BGP %s (%d confirmations)", outcome, conf),
				Priority:         childPrio,
				Prefix:           pfx,
			}
			plan.GroundTruthAdditions++
			existingGT = append(existingGT, gtRow)
			existingGTIDs[entryID] = true
		}

		var domRow *RegressionFixtureDomainRow
		if opts.ControlDomainsPath != "" && !existingDomains[domain] && !batchDomains[domain] {
			domRow = &RegressionFixtureDomainRow{
				Domain:         domain,
				Category:       "regression",
				ExpectedPolicy: policyStr,
				Notes:          fmt.Sprintf("Auto-generated regression domain from confirmed %s (%s)", outcome, ipStr),
			}
			batchDomains[domain] = true
			plan.DomainAdditions++
		}

		batchAddrs[ipStr] = true
		plan.Candidates = append(plan.Candidates, RegressionFixtureCandidate{
			Domain:            domain,
			Family:            af,
			IP:                ipStr,
			TargetCIDR:        pfx.String(),
			Outcome:           outcome,
			ExpectedRoute:     expectedRoute,
			ConfirmationCount: conf,
			EvidenceURL:       evidenceURL,
			RoutingFixtureRow: rfRow,
			GroundTruthRow:    gtRow,
			DomainRow:         domRow,
		})
	}

	sort.Slice(plan.Candidates, func(i, j int) bool {
		a, b := plan.Candidates[i], plan.Candidates[j]
		if a.TargetCIDR != b.TargetCIDR {
			return a.TargetCIDR < b.TargetCIDR
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Outcome < b.Outcome
	})
	sort.Slice(plan.Skipped, func(i, j int) bool {
		a, b := plan.Skipped[i], plan.Skipped[j]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		return a.Reason < b.Reason
	})
	return plan, nil
}

func appendValidatedTSV(path string, lines []string, validate func(tmpPath string) error) error {
	if len(lines) == 0 || path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if len(content) > 0 && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += strings.Join(lines, "\n") + "\n"

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".regfix-*"+filepath.Ext(path))
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := validate(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := fileutil.WriteAtomicFile(path, []byte(content), 0o644); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Remove(tmpPath)
	return nil
}

// ApplyRegressionFixtures appends planned fixtures to the target TSV panels with strict LF/UTF-8
// encoding and validates each file via its canonical panel reader before replacing it.
func ApplyRegressionFixtures(plan *RegressionFixturePlan, opts RegressionFixtureOptions) error {
	if plan == nil || len(plan.Candidates) == 0 {
		return nil
	}
	asOf := opts.AsOf.UTC()
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}

	var rfLines, gtLines, domLines []string
	gtHasPriority := false
	if opts.GroundTruthPanelPath != "" {
		if raw, err := os.ReadFile(opts.GroundTruthPanelPath); err == nil {
			firstLine, _, _ := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			gtHasPriority = strings.HasSuffix(firstLine, "\tpriority")
		}
	}

	for _, c := range plan.Candidates {
		if c.RoutingFixtureRow.Address != "" && opts.RoutingFixturesPath != "" {
			r := c.RoutingFixtureRow
			rfLines = append(rfLines, strings.Join([]string{
				r.Service, r.Address, r.Expected, r.EvidenceType, r.EvidenceURL, r.VerifiedDate, r.ReviewAfter,
			}, "\t"))
		}
		if c.GroundTruthRow.EntryID != "" && opts.GroundTruthPanelPath != "" {
			if c.GroundTruthRow.Priority > 0 && !gtHasPriority {
				continue
			}
			g := c.GroundTruthRow
			cols := []string{
				g.EntryID, g.TargetCIDR, g.AF, g.Stratum, g.ExpectedRoute, g.Scope,
				g.EntityName, g.ProvenanceSource, g.VerifiedAt, g.Rationale,
			}
			if gtHasPriority {
				cols = append(cols, strconv.Itoa(g.Priority))
			}
			gtLines = append(gtLines, strings.Join(cols, "\t"))
		}
		if c.DomainRow != nil && opts.ControlDomainsPath != "" {
			d := c.DomainRow
			domLines = append(domLines, strings.Join([]string{
				d.Domain, d.Category, d.ExpectedPolicy, d.Notes,
			}, "\t"))
		}
	}

	if err := appendValidatedTSV(opts.RoutingFixturesPath, rfLines, func(tmp string) error {
		_, err := gate.ReadRoutingFixtures(tmp, opts.TelegramFeedPath, asOf, nil)
		return err
	}); err != nil {
		return fmt.Errorf("apply routing fixtures: %w", err)
	}
	if err := appendValidatedTSV(opts.GroundTruthPanelPath, gtLines, func(tmp string) error {
		_, _, err := readExistingGroundTruthPanel(tmp)
		return err
	}); err != nil {
		return fmt.Errorf("apply ground truth panel: %w", err)
	}
	if err := appendValidatedTSV(opts.ControlDomainsPath, domLines, func(tmp string) error {
		_, err := ValidateControlDomainsFile(tmp)
		return err
	}); err != nil {
		return fmt.Errorf("apply control domains: %w", err)
	}
	return nil
}

// RenderRegressionFixtureUpdates applies confirmed, deduplicated regression
// fixture candidates to temporary copies of the existing control panels and
// returns in-memory updated contents and repo-relative touched file paths
// without mutating files on disk.
func RenderRegressionFixtureUpdates(plan *RegressionFixturePlan, opts RegressionFixtureOptions, existingOverrides map[string]string) (map[string]string, []string, int, error) {
	if plan == nil || len(plan.Candidates) == 0 {
		return nil, nil, 0, nil
	}
	minConf := plan.MinConfirmations
	if minConf < defaultRegressionMinConfirmations {
		minConf = defaultRegressionMinConfirmations
	}
	if opts.MinConfirmations > minConf {
		minConf = opts.MinConfirmations
	}
	asOf := opts.AsOf.UTC()
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}

	tmpDir, err := os.MkdirTemp("", "v42-regfix-*")
	if err != nil {
		return nil, nil, 0, err
	}
	defer os.RemoveAll(tmpDir)

	type panelSpec struct {
		srcPath  string
		baseName string
		relPath  string
	}
	panels := []panelSpec{
		{srcPath: opts.RoutingFixturesPath, baseName: "v41-routing-fixtures.tsv", relPath: ".github/data/v41-routing-fixtures.tsv"},
		{srcPath: opts.GroundTruthPanelPath, baseName: "v42-ground-truth-panel.tsv", relPath: ".github/eval/v42-ground-truth-panel.tsv"},
		{srcPath: opts.ControlDomainsPath, baseName: "v42-dns-audit-domains.tsv", relPath: ".github/data/v42-dns-audit-domains.tsv"},
	}

	origBytes := map[string][]byte{}
	tmpPaths := map[string]string{}
	for _, p := range panels {
		if p.srcPath == "" {
			continue
		}
		var data []byte
		if existingOverrides != nil {
			if ov, ok := existingOverrides[p.baseName]; ok {
				data = []byte(ov)
			}
		}
		if data == nil {
			raw, rErr := os.ReadFile(p.srcPath)
			if rErr != nil {
				if os.IsNotExist(rErr) {
					continue
				}
				return nil, nil, 0, rErr
			}
			data = raw
		}
		tmpFile := filepath.Join(tmpDir, p.baseName)
		if wErr := os.WriteFile(tmpFile, data, 0o644); wErr != nil {
			return nil, nil, 0, wErr
		}
		origBytes[p.baseName] = data
		tmpPaths[p.baseName] = tmpFile
	}

	existingAddrs, err := loadExistingRoutingAddrs(tmpPaths["v41-routing-fixtures.tsv"], opts.TelegramFeedPath, asOf)
	if err != nil {
		return nil, nil, 0, err
	}
	existingGT, existingGTIDs, gtHasPriority, err := loadExistingGroundTruthPanel(tmpPaths["v42-ground-truth-panel.tsv"])
	if err != nil {
		return nil, nil, 0, err
	}
	existingDomains, err := loadExistingControlDomains(tmpPaths["v42-dns-audit-domains.tsv"])
	if err != nil {
		return nil, nil, 0, err
	}

	filtered := &RegressionFixturePlan{
		Schema:           plan.Schema,
		GeneratedAt:      plan.GeneratedAt,
		MinConfirmations: minConf,
		Candidates:       []RegressionFixtureCandidate{},
	}
	batchAddrs := map[string]bool{}
	batchGTIDs := map[string]bool{}
	batchDomains := map[string]bool{}

	for _, c := range plan.Candidates {
		if c.ConfirmationCount < minConf {
			continue
		}
		domain, okD := normalizeRegressionDomain(c.Domain)
		if !okD {
			continue
		}
		addr, pfx, af, okIP := normalizeRegressionIP(c.IP)
		if !okIP {
			continue
		}
		ipStr := addr.String()
		if batchAddrs[ipStr] {
			continue
		}

		candCopy := c
		candCopy.Domain = domain
		candCopy.Family = af
		candCopy.IP = ipStr
		candCopy.TargetCIDR = pfx.String()

		hasPanelDelta := false
		if candCopy.RoutingFixtureRow.Address != "" && tmpPaths["v41-routing-fixtures.tsv"] != "" {
			if rfAddr, _, _, rfOK := normalizeRegressionIP(candCopy.RoutingFixtureRow.Address); rfOK && !existingAddrs[rfAddr.String()] {
				candCopy.RoutingFixtureRow.Address = rfAddr.String()
				existingAddrs[rfAddr.String()] = true
				hasPanelDelta = true
			} else {
				candCopy.RoutingFixtureRow = gate.RoutingFixtureRow{}
			}
		} else {
			candCopy.RoutingFixtureRow = gate.RoutingFixtureRow{}
		}

		if candCopy.GroundTruthRow.EntryID != "" && tmpPaths["v42-ground-truth-panel.tsv"] != "" {
			gtRow := candCopy.GroundTruthRow
			gtRow.EntryID = strings.ToLower(strings.TrimSpace(gtRow.EntryID))
			covered, childPrio := groundTruthAlreadyCovered(existingGT, pfx, gtRow.ExpectedRoute)
			if gtRow.Priority > 0 {
				childPrio = gtRow.Priority
			}
			if covered || existingGTIDs[gtRow.EntryID] || batchGTIDs[gtRow.EntryID] || (childPrio > 0 && !gtHasPriority) {
				candCopy.GroundTruthRow = RegressionGroundTruthRow{}
			} else {
				gtRow.TargetCIDR = pfx.String()
				gtRow.AF = af
				gtRow.Priority = childPrio
				gtRow.Prefix = pfx
				candCopy.GroundTruthRow = gtRow
				existingGT = append(existingGT, gtRow)
				existingGTIDs[gtRow.EntryID] = true
				batchGTIDs[gtRow.EntryID] = true
				hasPanelDelta = true
			}
		} else {
			candCopy.GroundTruthRow = RegressionGroundTruthRow{}
		}

		if candCopy.DomainRow != nil && tmpPaths["v42-dns-audit-domains.tsv"] != "" {
			domNorm, domOK := normalizeRegressionDomain(candCopy.DomainRow.Domain)
			if domOK && !existingDomains[domNorm] && !batchDomains[domNorm] {
				domCopy := *candCopy.DomainRow
				domCopy.Domain = domNorm
				candCopy.DomainRow = &domCopy
				existingDomains[domNorm] = true
				batchDomains[domNorm] = true
				hasPanelDelta = true
			} else {
				candCopy.DomainRow = nil
			}
		} else {
			candCopy.DomainRow = nil
		}

		if !hasPanelDelta {
			continue
		}
		batchAddrs[ipStr] = true
		filtered.Candidates = append(filtered.Candidates, candCopy)
	}

	if len(filtered.Candidates) == 0 {
		return nil, nil, 0, nil
	}

	tmpOpts := RegressionFixtureOptions{
		MinConfirmations:     minConf,
		AsOf:                 asOf,
		RoutingFixturesPath:  tmpPaths["v41-routing-fixtures.tsv"],
		GroundTruthPanelPath: tmpPaths["v42-ground-truth-panel.tsv"],
		ControlDomainsPath:   tmpPaths["v42-dns-audit-domains.tsv"],
		TelegramFeedPath:     opts.TelegramFeedPath,
		Apply:                true,
	}
	if err := ApplyRegressionFixtures(filtered, tmpOpts); err != nil {
		return nil, nil, 0, err
	}

	updatedContents := map[string]string{}
	touchedFiles := []string{}
	for _, p := range panels {
		tmpFile, ok := tmpPaths[p.baseName]
		if !ok {
			continue
		}
		after, rErr := os.ReadFile(tmpFile)
		if rErr != nil {
			return nil, nil, 0, rErr
		}
		if string(after) != string(origBytes[p.baseName]) {
			updatedContents[p.baseName] = string(after)
			touchedFiles = append(touchedFiles, p.relPath)
		}
	}
	sort.Strings(touchedFiles)
	return updatedContents, touchedFiles, len(filtered.Candidates), nil
}
