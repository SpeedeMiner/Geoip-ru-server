package planning

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

// The pinned admission caps apply to proposed review batches, not to production.
const planningRules = "v42-auto-research-v3-lineage-go-advisory"
const pinnedPlanningRules = "v42-auto-research-v3-lineage"

const (
	sharedInfraBatchMinASNs = 5
	sharedInfraBatchMaxWait = 7 * 24 * time.Hour
)

func planningDecode[T any](v any) (T, error) {
	var out T
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

// Python uses compact UTF-8 for evidence fingerprints and spaced ASCII JSON
// for maintenance action IDs, batch fingerprints and signal ordering.
func planningJSON(v any, ascii bool) string {
	return maintstate.PlanningJSON(v, ascii)
}

func planningHash(v any) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(planningJSON(v, false))))
}

func planningASCIIHash(v any) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(planningJSON(v, true))))
}

func admissionEvidenceFingerprint(entries []map[string]any) string {
	ordered := append([]map[string]any{}, entries...)
	sort.Slice(ordered, func(i, j int) bool {
		a, _ := planningASN(ordered[i]["asn"])
		b, _ := planningASN(ordered[j]["asn"])
		return a < b
	})
	payload := []map[string]any{}
	for _, entry := range ordered {
		dec, _ := entry["decision_record"].(map[string]any)
		asn, _ := planningASN(entry["asn"])
		stamp := researchText(dec["fetched_at"])
		if stamp == "" {
			stamp = researchText(entry["last_researched_at"])
		}
		sortedStrings := func(v any) []string {
			values, _ := planningDecode[[]string](v)
			values = append([]string{}, values...)
			sort.Strings(values)
			return values
		}
		sortedSignals := func(v any) []map[string]string {
			values, _ := planningDecode[[]map[string]string](v)
			values = append([]map[string]string{}, values...)
			sort.SliceStable(values, func(i, j int) bool {
				return planningJSON(values[i], true) < planningJSON(values[j], true)
			})
			return values
		}
		payload = append(payload, map[string]any{
			"asn": asn, "recommended_class": researchText(entry["recommended_class"]),
			"proposed_group": researchText(entry["proposed_group"]), "organization": researchText(entry["organization"]),
			"rules_version": researchText(dec["rules_version"]), "fetched_at": stamp,
			"sources": sortedStrings(dec["sources"]), "country_signals": sortedSignals(dec["country_signals"]),
			"ownership_signals":    sortedSignals(dec["ownership_signals"]),
			"active_ipv4_prefixes": sortedStrings(entry["active_ipv4_prefixes"]),
			"active_ipv6_prefixes": sortedStrings(entry["active_ipv6_prefixes"]),
		})
	}
	return planningHash(payload)
}

func planningFresh(stamp any, now time.Time) string {
	t := researchTime(stamp)
	if t.IsZero() || t.Before(now.AddDate(0, 0, -14)) {
		return "stale_or_missing_evidence_timestamp"
	}
	if t.After(now.Add(5 * time.Minute)) {
		return "future_evidence_timestamp"
	}
	return ""
}

func dnsFPOnlyDiscovery(entry map[string]any) bool {
	sources := researchStrings(entry["evidence_sources"])
	return len(sources) == 1 && sources[0] == "dns-bgp-audit:fp"
}

// Use the same claim-specific lineage checks as the evaluator, never cached counts.
func admissionReviewEvidence(entry map[string]any, asn uint32, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time) (map[string]any, []netip.Prefix, string) {
	if guards[asn] {
		return nil, nil, "global_guard_forbidden"
	}
	if known[asn] {
		return nil, nil, "already_in_registry"
	}
	if dnsFPOnlyDiscovery(entry) {
		return nil, nil, "dns_fp_requires_separate_admission_evidence"
	}
	if entry["lifecycle_status"] != "MANUAL_REVIEW" || entry["automatic_admission"] != false {
		return nil, nil, "not_advisory_review_candidate"
	}
	class := researchText(entry["recommended_class"])
	if class != "CORE_CORPORATE" && class != "LOCAL_CLOUD" && class != "SHARED_INFRA" {
		return nil, nil, "unsupported_class"
	}
	country := researchText(entry["regional_affiliation"])
	if country != "RU" && country != "BY" && country != "KZ" {
		return nil, nil, "nonregional_affiliation"
	}
	if entry["evidence_status"] != "SUFFICIENT" || entry["ownership_confidence"] != "HIGH" || entry["regional_confidence"] != "HIGH" || entry["announcement_status"] != "ACTIVE" {
		return nil, nil, "insufficient_evidence_or_announcements"
	}
	if class != "SHARED_INFRA" && entry["false_direct_risk"] != "LOW" {
		return nil, nil, "false_direct_risk"
	}
	dec, ok := entry["decision_record"].(map[string]any)
	if !ok || dec["rules_version"] != planningRules {
		return nil, nil, "rules_version_mismatch"
	}
	for _, key := range []string{"conflicts", "mandatory_source_errors"} {
		values, err := planningDecode[[]string](dec[key])
		if err != nil || values == nil || len(values) != 0 {
			return nil, nil, key
		}
	}
	stamp := researchText(dec["fetched_at"])
	if stamp == "" {
		stamp = researchText(entry["last_researched_at"])
	}
	if reason := planningFresh(stamp, now); reason != "" {
		return nil, nil, reason
	}
	sources, err := planningDecode[[]string](dec["sources"])
	if err != nil || !containsPlanningString(sources, "ripestat:announced-prefixes") {
		return nil, nil, "missing_announcement_source"
	}
	v4, err4 := planningDecode[[]string](entry["active_ipv4_prefixes"])
	v6, err6 := planningDecode[[]string](entry["active_ipv6_prefixes"])
	geo, geoErr := planningDecode[[]map[string]string](dec["country_signals"])
	owner, ownerErr := planningDecode[[]map[string]string](dec["ownership_signals"])
	if err4 != nil || err6 != nil || geoErr != nil || ownerErr != nil || len(v4)+len(v6) == 0 {
		return nil, nil, "invalid_evidence_records"
	}
	evidence := map[string]any{"asn": asn, "fetched_at": stamp, "sources": sources, "ipv4_prefixes": v4, "ipv6_prefixes": v6, "country_signals": geo, "ownership_signals": owner}
	ind := researchIndependence(evidence)
	regional := ind["regional"].(map[string]any)
	ownership := ind["ownership"].(map[string]any)
	if regional["status"] == "CONFLICT" || ownership["status"] == "CONFLICT" {
		return nil, nil, "conflicting_evidence_lineages"
	}
	if ind["effective_independent_count"].(int) < 2 {
		return nil, nil, "insufficient_independent_families"
	}
	matches := func(summary map[string]any, want string) bool {
		values := summary["values"].([]string)
		return summary["status"] == "CORROBORATED" && len(values) == 1 && values[0] == want && want != ""
	}
	if !matches(regional, country) {
		return nil, nil, "insufficient_independent_regional_evidence"
	}
	if !matches(ownership, strings.ToLower(normalizeResearchGroup(researchText(entry["organization"]), asn))) {
		return nil, nil, "insufficient_independent_ownership_evidence"
	}
	coverage, err := computeExactResearchCoverage(v4, v6, masks)
	if err != nil || coverage["coverage_status"] != "EXACT" {
		return nil, nil, "missing_or_incomplete_coverage_data"
	}
	prefixes := make([]netip.Prefix, 0, len(v4)+len(v6))
	for _, raw := range append(append([]string{}, v4...), v6...) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, nil, "invalid_announcement"
		}
		if p.Addr().Is6() && p.Bits() < 29 {
			return nil, nil, fmt.Sprintf("ipv6_prefix_too_broad_/%d", p.Bits())
		}
		prefixes = append(prefixes, p)
	}
	return map[string]any{"asn": asn, "organization": entry["organization"], "proposed_group": entry["proposed_group"], "recommended_class": class, "coverage": coverage, "source_independence": ind, "decision_record": dec, "active_ipv4_prefixes": v4, "active_ipv6_prefixes": v6, "automatic_admission": false, "lifecycle_status": "MANUAL_REVIEW"}, prefixes, ""
}

func containsPlanningString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// ceil(interval length / 2^80), summed over the canonical IPv6 intervals.
func planningSlash48Units(space ipset.Space) uint64 {
	var total uint64
	for _, r := range space.V6.Ranges() {
		_, borrow := bits.Sub64(r.End.Lo, r.Start.Lo, 0)
		hi, _ := bits.Sub64(r.End.Hi, r.Start.Hi, borrow)
		total += (hi >> 16) + 1
	}
	return total
}

func planAdmissionReview(state map[string]any, known, guards map[uint32]bool, masks researchCoverageMasks, blockers []string, now time.Time) (map[string]any, error) {
	candidates, ok := state["candidates"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid research candidates")
	}
	asns := make([]uint32, 0, len(candidates))
	for key, raw := range candidates {
		n, err := strconv.ParseUint(key, 10, 32)
		entry, ok := raw.(map[string]any)
		if err != nil || n == 0 || !ok || fmt.Sprint(entry["asn"]) != key {
			return nil, fmt.Errorf("invalid candidate %q", key)
		}
		asns = append(asns, uint32(n))
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	selected := []uint32{}
	entries, deferred := []map[string]any{}, []map[string]any{}
	evidenceEntries := []map[string]any{}
	var batchV4, batchProtected, batchUnits, batchProtectedV6Units uint64
	batchV6 := new(big.Int)
	batchV6Prefixes := 0
	var proposed ipset.Space
	for _, asn := range asns {
		entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		if entry["lifecycle_status"] != "MANUAL_REVIEW" {
			continue
		}
		row, prefixes, reason := admissionReviewEvidence(entry, asn, known, guards, masks, now)
		var space ipset.Space
		var v4, protected, units, protectedV6Units uint64
		var v6Uncov *big.Int
		var v6Count int
		if reason == "" {
			var err error
			space, err = ipset.FromPrefixes(prefixes)
			if err != nil {
				return nil, err
			}
			coverage := row["coverage"].(map[string]any)
			v4, err = strconv.ParseUint(fmt.Sprint(coverage["uncovered_v4_ips"]), 10, 64)
			if err != nil {
				return nil, err
			}
			var okV6 bool
			v6Uncov, okV6 = parseCoverageBigInt(coverage["uncovered_v6_ips"])
			if !okV6 {
				return nil, fmt.Errorf("invalid uncovered_v6_ips for AS%d", asn)
			}
			units, v6Count = planningSlash48Units(space), len(row["active_ipv6_prefixes"].([]string))
			if row["recommended_class"] != "SHARED_INFRA" {
				protected, err = strconv.ParseUint(space.V4.Count(), 10, 64)
				if err != nil {
					return nil, err
				}
				protectedV6Units = units
			}
			switch {
			case v4 > 1_000_000:
				reason = "exceeds_single_asn_ipv4_budget"
			case protected > 1_000_000:
				reason = "exceeds_single_asn_protected_ipv4_budget"
			case units > 65_536:
				reason = "exceeds_single_asn_ipv6_volume"
			case len(blockers) > 0:
				reason = "planning_blocked"
			case len(selected) >= 25:
				reason = "batch_asn_cap_reached"
			case batchV4+v4 > 2_000_000:
				reason = "batch_ipv4_cap_reached"
			case batchProtected+protected > 2_000_000:
				reason = "batch_protected_ipv4_cap_reached"
			case batchV6Prefixes+v6Count > 100:
				reason = "batch_ipv6_cap_reached"
			case batchUnits+units > 262_144:
				reason = "batch_ipv6_volume_cap_reached"
			}
		}
		if reason != "" {
			item := map[string]any{"asn": asn, "reason": reason}
			if sub := scopedIPv6SubprefixPreservation(entry, asn, guards, &masks, reason); sub != nil {
				item["scoped_ipv6_subprefix_preservation"] = sub
			}
			deferred = append(deferred, item)
			continue
		}
		selected = append(selected, asn)
		entries = append(entries, row)
		evidenceEntries = append(evidenceEntries, entry)
		batchV4 += v4
		batchV6.Add(batchV6, v6Uncov)
		batchProtected += protected
		batchUnits += units
		batchProtectedV6Units += protectedV6Units
		batchV6Prefixes += v6Count
		// SHARED_INFRA is classification-only, not a DIRECT proposal.
		if row["recommended_class"] != "SHARED_INFRA" {
			proposed = proposed.Union(space.Subtract(masks.ru.Union(*masks.private).Union(*masks.effective).Union(*masks.mandatory).Union(*masks.admission)))
		}
	}
	fp := ""
	if len(entries) > 0 {
		fp = admissionEvidenceFingerprint(evidenceEntries)
	}
	return map[string]any{
		"has_changes": false, "automatic_admission": false, "decision": "MANUAL_REVIEW", "mode": "isolated-dry-run",
		"selected_asns": selected, "selected_entries": entries, "deferred": deferred, "blockers": blockers,
		"review_fingerprint": fp, "batch_uncovered_v4_ips": batchV4, "batch_uncovered_v6_ips": batchV6.String(),
		"batch_protected_v4_ips": batchProtected, "batch_protected_v6_slash48_units": batchProtectedV6Units,
		"batch_v6_prefixes": batchV6Prefixes, "batch_v6_slash48_units": batchUnits,
		"ipv6_only_batch":         batchV4 == 0 && batchV6.Sign() > 0,
		"potential_direct_v4_ips": json.Number(proposed.V4.Count()), "potential_direct_v6_ips": proposed.V6.Count(),
	}, nil
}

const (
	// DefaultMaxAdmissionBatchASNs is the hard per-PR ASN cap.
	DefaultMaxAdmissionBatchASNs = 25
	defaultMaxASNIPv4IPs         = 1_000_000
	defaultMaxBatchIPv4IPs       = 2_000_000
	defaultMaxASNProtectedV4IPs  = 1_000_000
	defaultMaxBatchProtectedV4   = 2_000_000
	defaultMaxBatchIPv6Prefixes  = 100
	defaultMinIPv6PrefixLen      = 29
	defaultMaxASNIPv6Units       = 65_536
	defaultMaxBatchIPv6Units     = 262_144
)

// ASNAdmissionPlanOptions configures RunASNAdmissionPlanWithOptions.
type ASNAdmissionPlanOptions struct {
	StatePath       string
	AuditPath       string
	DataDir         string
	CompanyTXTPath  string
	ReleaseDir      string
	BaseSHA         string
	Branch          string
	MaxBatchASNs    int
	SetMaxBatchASNs bool
	Blockers        []string
	AsOf            string
	DryRun          bool
	OutPath         string
	Now             func() time.Time
}

func canonicalAdmissionEvidenceURL(asn uint32, entry map[string]any) string {
	dec, _ := entry["decision_record"].(map[string]any)
	sources, _ := planningDecode[[]string](dec["sources"])
	if containsPlanningString(sources, "rdap:ripe-autnum") {
		return fmt.Sprintf("https://rdap.db.ripe.net/autnum/%d", asn)
	}
	return fmt.Sprintf("https://stat.ripe.net/AS%d", asn)
}

func admissionPolicyClassForTSV(recClass string) string {
	if recClass == "CORE_CORPORATE" {
		return "CORE_CORPORATE"
	}
	return "SHARED_INFRA"
}

func admissionPolicyNoteForClass(recClass string) string {
	switch recClass {
	case "CORE_CORPORATE":
		return "Dedicated corporate/first-party origin"
	case "LOCAL_CLOUD":
		return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks; LOCAL_CLOUD"
	default:
		return "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks"
	}
}

func appendAdmissionRegistryLines(original string, additions []string) string {
	if len(additions) == 0 {
		return original
	}
	base := strings.TrimRight(original, "\r\n") + "\n"
	return base + strings.Join(additions, "\n") + "\n"
}

func extractPlanBlockers(auditPath string, extra []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, b := range extra {
		add(b)
	}
	if auditPath == "" {
		sort.Strings(out)
		return out, nil
	}
	rep, err := readJSONMap(auditPath)
	if err != nil {
		if os.IsNotExist(err) {
			sort.Strings(out)
			return out, nil
		}
		return nil, fmt.Errorf("read audit report: %w", err)
	}
	if rawBlockers, ok := rep["blockers"]; ok && rawBlockers != nil {
		decoded, decErr := planningDecode[[]string](rawBlockers)
		if decErr == nil {
			for _, b := range decoded {
				add(b)
			}
		}
	}
	if status := strings.ToUpper(strings.TrimSpace(researchText(rep["status"]))); status == "BLOCKED" || status == "FAIL" {
		add("audit_status_" + strings.ToLower(status))
	}
	sort.Strings(out)
	return out, nil
}

func parseCoverageUint64(v any) (uint64, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		u, err := strconv.ParseUint(n.String(), 10, 64)
		return u, err == nil
	case float64:
		if n < 0 || n != float64(uint64(n)) {
			return 0, false
		}
		return uint64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case uint64:
		return n, true
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(n), 10, 64)
		return u, err == nil
	default:
		return 0, false
	}
}

func parseCoverageBigInt(v any) (*big.Int, bool) {
	if v == nil {
		return nil, false
	}
	raw := strings.TrimSpace(fmt.Sprint(v))
	if raw == "" {
		return nil, false
	}
	n, ok := new(big.Int).SetString(raw, 10)
	if !ok || n.Sign() < 0 {
		return nil, false
	}
	return n, true
}

func hasUncoveredIPv6InCoverage(coverage map[string]any) bool {
	if coverage == nil {
		return false
	}
	if coverage["potentially_admissible_v6_ips"] != nil {
		if n, ok := parseCoverageBigInt(coverage["potentially_admissible_v6_ips"]); ok {
			return n.Sign() > 0
		}
		return false
	}
	if n, ok := parseCoverageBigInt(coverage["uncovered_v6_ips"]); ok {
		return n.Sign() > 0
	}
	return false
}

// scopedIPv6SubprefixPreservation computes a fail-closed confirmed subprefix
// preservation proposal when whole-ASN admission is blocked because an ASN
// announces a broad IPv6 prefix (< /29) or exceeds the single-ASN IPv6 volume
// cap. It never opens unconfirmed sibling space inside the broad parent.
func scopedIPv6SubprefixPreservation(entry map[string]any, asn uint32, guards map[uint32]bool, masks *researchCoverageMasks, reason string) *maintasn.IPv6SubprefixPreservationResult {
	if !strings.HasPrefix(reason, "ipv6_prefix_too_broad_") && reason != "exceeds_single_asn_ipv6_volume" {
		return nil
	}
	rawConfirmed := entry["confirmed_ipv6_subprefixes"]
	if rawConfirmed == nil {
		return nil
	}
	confirmed, err := planningDecode[[]maintasn.ConfirmedIPv6Subprefix](rawConfirmed)
	if err != nil || len(confirmed) == 0 {
		return nil
	}
	v6, err := planningDecode[[]string](entry["active_ipv6_prefixes"])
	if err != nil || len(v6) == 0 {
		return nil
	}
	var foreign []string
	if rawForeign := entry["foreign_ipv6_more_specifics"]; rawForeign != nil {
		var fErr error
		foreign, fErr = planningDecode[[]string](rawForeign)
		if fErr != nil {
			return &maintasn.IPv6SubprefixPreservationResult{
				Status:                   "INVALID_INPUT",
				ParentCIDRs:              []string{},
				PreservedCIDRs:           []string{},
				RejectedSubprefixes:      []maintasn.RejectedIPv6Subprefix{},
				PreservedV6IPs:           "0",
				UnconfirmedExcludedV6IPs: "0",
				DeniedExcludedV6IPs:      "0",
				Reason:                   "invalid_foreign_ipv6_more_specifics",
			}
		}
	}
	var asnMask maintasn.ResearchCoverageMasks
	if masks != nil {
		asnMask = asnMasks(*masks)
	}
	res := maintasn.PreserveConfirmedIPv6Subprefixes(maintasn.IPv6SubprefixPreservationInput{
		ParentPrefixes:              v6,
		Confirmed:                   confirmed,
		ExpectedASN:                 asn,
		Guards:                      guards,
		ForeignOrGuardMoreSpecifics: foreign,
		Masks:                       asnMask,
	})
	return &res
}

func hasUncoveredCoverage(coverage map[string]any) bool {
	for _, key := range []string{"uncovered_v4_ips", "uncovered_v6_ips"} {
		if n, ok := new(big.Int).SetString(fmt.Sprint(coverage[key]), 10); ok && n.Sign() > 0 {
			return true
		}
	}
	return false
}

func hasPostExclusionUncovered(coverage map[string]any) bool {
	if coverage["potentially_admissible_v4_ips"] != nil || coverage["potentially_admissible_v6_ips"] != nil {
		for _, key := range []string{"potentially_admissible_v4_ips", "potentially_admissible_v6_ips"} {
			if n, ok := new(big.Int).SetString(fmt.Sprint(coverage[key]), 10); ok && n.Sign() > 0 {
				return true
			}
		}
		return false
	}
	return hasUncoveredCoverage(coverage)
}

func validateAdmissionCandidate(
	entry map[string]any,
	asn uint32,
	known, guards map[uint32]bool,
	masks *researchCoverageMasks,
	now time.Time,
) (map[string]any, []netip.Prefix, uint64, uint64, string) {
	imported := len(researchStrings(entry["external_candidate_imports"])) != 0
	cachedCoverage, _ := entry["coverage"].(map[string]any)
	if imported && masks == nil && !hasUncoveredCoverage(cachedCoverage) {
		return nil, nil, 0, 0, "external_inventory_requires_separate_manual_admission"
	}
	if asn == 0 {
		return nil, nil, 0, 0, "invalid_asn"
	}
	if guards[asn] {
		return nil, nil, 0, 0, "global_guard_forbidden"
	}
	if known[asn] {
		return nil, nil, 0, 0, "already_in_registry"
	}
	// A false-DIRECT observation alone is not a reason to admit an ASN.
	// Other discovery sources and FN observations still require all normal
	// admission evidence, masks and budget checks below.
	if dnsFPOnlyDiscovery(entry) {
		return nil, nil, 0, 0, "dns_fp_requires_separate_admission_evidence"
	}
	// Foreign IXP discoveries can only enter the separately reviewed service
	// overlay. Never let a stale or differently classified record reach DIRECT.
	if len(ixpDiscoverySources(entry)) > 0 && !ixpRegionalCountry(researchText(entry["registration_country"])) {
		return nil, nil, 0, 0, "ixp_foreign_requires_overlay_review"
	}
	lifecycle := researchText(entry["lifecycle_status"])
	if lifecycle != "AUTO_APPROVED" && lifecycle != "MANUAL_REVIEW" {
		return nil, nil, 0, 0, "lifecycle_" + lifecycle
	}
	class := researchText(entry["recommended_class"])
	if class != "CORE_CORPORATE" && class != "LOCAL_CLOUD" && class != "SHARED_INFRA" {
		return nil, nil, 0, 0, "unsupported_class"
	}
	country := researchText(entry["regional_affiliation"])
	if country != "RU" && country != "BY" && country != "KZ" {
		return nil, nil, 0, 0, "nonregional_affiliation"
	}
	if entry["evidence_status"] != "SUFFICIENT" || entry["ownership_confidence"] != "HIGH" || entry["regional_confidence"] != "HIGH" || entry["announcement_status"] != "ACTIVE" {
		return nil, nil, 0, 0, "insufficient_evidence_or_announcements"
	}
	if class != "SHARED_INFRA" && entry["false_direct_risk"] != "LOW" {
		return nil, nil, 0, 0, "false_direct_risk"
	}
	dec, ok := entry["decision_record"].(map[string]any)
	if !ok {
		return nil, nil, 0, 0, "rules_version_mismatch"
	}
	rulesVer := researchText(dec["rules_version"])
	if rulesVer != planningRules && rulesVer != pinnedPlanningRules {
		return nil, nil, 0, 0, "rules_version_mismatch"
	}
	for _, key := range []string{"conflicts", "mandatory_source_errors"} {
		if raw, exists := dec[key]; exists && raw != nil {
			values, err := planningDecode[[]string](raw)
			if err != nil || len(values) != 0 {
				return nil, nil, 0, 0, key
			}
		}
	}
	stamp := researchText(dec["fetched_at"])
	if stamp == "" {
		stamp = researchText(entry["last_researched_at"])
	}
	if reason := planningFresh(stamp, now); reason != "" {
		return nil, nil, 0, 0, reason
	}
	sources, err := planningDecode[[]string](dec["sources"])
	if err != nil || !containsPlanningString(sources, "ripestat:announced-prefixes") {
		return nil, nil, 0, 0, "missing_announcement_source"
	}
	v4, err4 := planningDecode[[]string](entry["active_ipv4_prefixes"])
	v6, err6 := planningDecode[[]string](entry["active_ipv6_prefixes"])
	geo, geoErr := planningDecode[[]map[string]string](dec["country_signals"])
	owner, ownerErr := planningDecode[[]map[string]string](dec["ownership_signals"])
	if err4 != nil || err6 != nil || geoErr != nil || ownerErr != nil || len(v4)+len(v6) == 0 {
		return nil, nil, 0, 0, "invalid_evidence_records"
	}
	evidence := map[string]any{
		"asn": asn, "fetched_at": stamp, "sources": sources,
		"ipv4_prefixes": v4, "ipv6_prefixes": v6,
		"country_signals": geo, "ownership_signals": owner,
	}
	ind := researchIndependence(evidence)
	regional := ind["regional"].(map[string]any)
	ownership := ind["ownership"].(map[string]any)
	if regional["status"] == "CONFLICT" || ownership["status"] == "CONFLICT" {
		return nil, nil, 0, 0, "conflicting_evidence_lineages"
	}
	if ind["effective_independent_count"].(int) < 2 {
		return nil, nil, 0, 0, "insufficient_independent_families"
	}
	matches := func(summary map[string]any, want string) bool {
		values := summary["values"].([]string)
		return summary["status"] == "CORROBORATED" && len(values) == 1 && values[0] == want && want != ""
	}
	if !matches(regional, country) {
		return nil, nil, 0, 0, "insufficient_independent_regional_evidence"
	}
	// A Geofeed can corroborate RIR, but cannot replace it.
	if containsPlanningString(sources, "operator:geofeed") {
		rir := make([]map[string]string, 0, len(geo))
		for _, signal := range geo {
			_, _, family, _, _ := researchSourceSpec(signal["source"])
			if family == "RIR_REGISTRATION" {
				rir = append(rir, signal)
			}
		}
		evidence["country_signals"] = rir
		if values := revalidateResearchClaims(evidence, "country_signals", "REGIONAL_AFFILIATION")["values"].([]string); len(values) != 1 || values[0] != country {
			return nil, nil, 0, 0, "geofeed_requires_rir_regional_evidence"
		}
	}
	if !matches(ownership, strings.ToLower(normalizeResearchGroup(researchText(entry["organization"]), asn))) {
		return nil, nil, 0, 0, "insufficient_independent_ownership_evidence"
	}

	var coverage map[string]any
	if masks != nil && masks.ru != nil && masks.private != nil && masks.effective != nil && masks.mandatory != nil && masks.admission != nil {
		cov, covErr := computeExactResearchCoverage(v4, v6, *masks)
		if covErr != nil || cov["coverage_status"] != "EXACT" {
			return nil, nil, 0, 0, "missing_or_incomplete_coverage_data"
		}
		coverage = cov
	} else {
		cov, covOK := entry["coverage"].(map[string]any)
		if !covOK || cov["uncovered_v4_ips"] == nil || cov["uncovered_v6_ips"] == nil || cov["coverage_missing"] == true {
			return nil, nil, 0, 0, "missing_or_incomplete_coverage_data"
		}
		if st := researchText(cov["coverage_status"]); st != "" && st != "EXACT" {
			return nil, nil, 0, 0, "missing_or_incomplete_coverage_data"
		}
		coverage = cov
	}

	if imported && !hasUncoveredCoverage(coverage) {
		return nil, nil, 0, 0, "external_inventory_requires_separate_manual_admission"
	}
	uncovKey4, uncovKey6 := "uncovered_v4_ips", "uncovered_v6_ips"
	if masks != nil && masks.ru != nil && masks.private != nil && masks.effective != nil && masks.mandatory != nil && masks.admission != nil {
		if coverage["net_uncovered_after_exclusions_zero"] == true {
			return nil, nil, 0, 0, "fully_covered_monitoring_only"
		}
		uncovKey4, uncovKey6 = "potentially_admissible_v4_ips", "potentially_admissible_v6_ips"
	}
	uncovV4, okV4 := parseCoverageUint64(coverage[uncovKey4])
	uncovV6, okV6 := parseCoverageBigInt(coverage[uncovKey6])
	if !okV4 || !okV6 {
		return nil, nil, 0, 0, "missing_or_incomplete_coverage_data"
	}
	announcedCovV4, _ := parseCoverageUint64(coverage["announced_v4_ips"])

	prefixes := make([]netip.Prefix, 0, len(v4)+len(v6))
	for _, raw := range append(append([]string{}, v4...), v6...) {
		p, pErr := netip.ParsePrefix(strings.TrimSpace(raw))
		if pErr != nil {
			return nil, nil, 0, 0, "invalid_announcement"
		}
		if p.Addr().Is6() && p.Bits() < defaultMinIPv6PrefixLen {
			return nil, nil, 0, 0, fmt.Sprintf("ipv6_prefix_too_broad_/%d", p.Bits())
		}
		prefixes = append(prefixes, p)
	}

	row := map[string]any{
		"asn":                    asn,
		"organization":           entry["organization"],
		"proposed_group":         entry["proposed_group"],
		"recommended_class":      class,
		"false_direct_risk":      entry["false_direct_risk"],
		"manual_blockers":        entry["manual_blockers"],
		"manual_review_blockers": entry["manual_review_blockers"],
		"blockers":               entry["blockers"],
		"coverage":               coverage,
		"effective_uncovered_v6": uncovV6.String(),
		"source_independence":    ind,
		"decision_record":        dec,
		"active_ipv4_prefixes":   v4,
		"active_ipv6_prefixes":   v6,
		"lifecycle_status":       lifecycle,
	}
	return row, prefixes, uncovV4, announcedCovV4, ""
}

// sharedInfraBatchDeferred tracks the first validated observation of each
// classification-only candidate. Changed inputs restart its waiting period.
// A batch with positive uncovered IPv6 space (even when uncovered IPv4 is 0)
// provides net-new coverage value and is NOT deferred as a pure zero-gain batch.
func sharedInfraBatchDeferred(selected []map[string]any, candidates map[string]any, batchV4 uint64, now time.Time, dryRun bool) bool {
	hasUncoveredV6 := false
	for _, row := range selected {
		if cov, ok := row["coverage"].(map[string]any); ok && hasUncoveredIPv6InCoverage(cov) {
			hasUncoveredV6 = true
			break
		}
	}
	pureShared := len(selected) > 0 && batchV4 == 0 && !hasUncoveredV6
	for _, row := range selected {
		pureShared = pureShared && row["recommended_class"] == "SHARED_INFRA"
	}
	ready := map[string]struct{ since, fingerprint string }{}
	oldest := time.Time{}
	if pureShared {
		for _, row := range selected {
			asn, _ := planningASN(row["asn"])
			key := strconv.FormatUint(uint64(asn), 10)
			entry, _ := candidates[key].(map[string]any)
			fingerprint := planningHash(map[string]any{
				"class": row["recommended_class"], "organization": row["organization"],
				"ipv4": row["active_ipv4_prefixes"], "ipv6": row["active_ipv6_prefixes"],
			})
			since := researchTime(entry["shared_infra_ready_since"])
			if researchText(entry["shared_infra_ready_fingerprint"]) != fingerprint || since.IsZero() || since.After(now) {
				since = now
			}
			ready[key] = struct{ since, fingerprint string }{since.UTC().Format(time.RFC3339Nano), fingerprint}
			if oldest.IsZero() || since.Before(oldest) {
				oldest = since
			}
		}
	}
	deferBatch := pureShared && len(selected) < sharedInfraBatchMinASNs && now.Sub(oldest) <= sharedInfraBatchMaxWait
	if !dryRun {
		for key, raw := range candidates {
			entry, _ := raw.(map[string]any)
			if r, ok := ready[key]; ok && deferBatch {
				entry["shared_infra_ready_since"] = r.since
				entry["shared_infra_ready_fingerprint"] = r.fingerprint
			} else {
				delete(entry, "shared_infra_ready_since")
				delete(entry, "shared_infra_ready_fingerprint")
			}
		}
	}
	return deferBatch
}

// loadAdmissionResearchState loads v42-asn-research-state.json without rewriting
// AUTO_APPROVED candidates (preserving both Go MANUAL_REVIEW and Python AUTO_APPROVED).
func loadAdmissionResearchState(path string) (map[string]any, error) {
	if path == "" {
		return nil, fmt.Errorf("--state is required")
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{
			"schema":            "v42-asn-research-state-v1",
			"state_version":     0,
			"candidates":        map[string]any{},
			"admission_batches": map[string]any{},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	state, err := DecodeStateJSONStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("corrupt research state: %w", err)
	}
	if state["schema"] == nil {
		state["schema"] = "v42-asn-research-state-v1"
	}
	if state["candidates"] == nil {
		state["candidates"] = map[string]any{}
	}
	if _, ok := state["candidates"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid research candidates")
	}
	if state["admission_batches"] == nil {
		state["admission_batches"] = map[string]any{}
	}
	if _, ok := state["admission_batches"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid research admission_batches")
	}
	if state["state_version"] == nil {
		state["state_version"] = 0
	}
	return state, nil
}

// RunASNAdmissionPlanWithOptions evaluates eligible candidates from managed
// research state, enforces Global Guard, source independence, freshness,
// per-ASN and per-batch budgets, and computes synchronous registry diffs for
// geoip_RU_company_asns.tsv, geoip_RU_company_asns.txt, and
// geoip_RU_company_asn_policy.tsv without mutating production registries on disk.
func RunASNAdmissionPlanWithOptions(opts ASNAdmissionPlanOptions) error {
	now, err := parseAsOfTime(opts.AsOf, opts.Now)
	if err != nil {
		return err
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	branch := opts.Branch
	if branch == "" {
		branch = ManagedAdmissionBranch
	}
	maxBatchASNs := opts.MaxBatchASNs
	if !opts.SetMaxBatchASNs && maxBatchASNs == 0 {
		maxBatchASNs = DefaultMaxAdmissionBatchASNs
	}
	if maxBatchASNs < 1 || maxBatchASNs > DefaultMaxAdmissionBatchASNs {
		return fmt.Errorf("max_batch_asns (%d) must be within 1..%d", maxBatchASNs, DefaultMaxAdmissionBatchASNs)
	}

	state, err := loadAdmissionResearchState(opts.StatePath)
	if err != nil {
		return err
	}
	stateBefore, err := json.Marshal(state)
	if err != nil {
		return err
	}
	candidates, ok := state["candidates"].(map[string]any)
	if !ok {
		return fmt.Errorf("invalid research candidates")
	}

	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	known := map[uint32]bool{}
	for _, t := range targets {
		known[t.asn] = true
	}

	blockers, err := extractPlanBlockers(opts.AuditPath, opts.Blockers)
	if err != nil {
		return err
	}

	var masksPtr *researchCoverageMasks
	if opts.ReleaseDir != "" {
		hard, err := discoveryinput.ReadDiscoveryBlockFeed(opts.ReleaseDir, dataDir, filepath.Join(opts.ReleaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
		if err != nil {
			return fmt.Errorf("load discovery block feed: %w", err)
		}
		loaded := loadResearchCoverageFrom(opts.ReleaseDir, dataDir, &hard)
		if loaded.ru != nil && loaded.private != nil && loaded.effective != nil && loaded.mandatory != nil && loaded.admission != nil {
			masksPtr = &loaded
		} else {
			return fmt.Errorf("incomplete release coverage masks: %v", loaded.errors)
		}
	}

	tsvPath := filepath.Join(dataDir, companyPlanFile)
	policyPath := filepath.Join(dataDir, policyPlanFile)
	origTSVBytes, err := os.ReadFile(tsvPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", tsvPath, err)
	}
	origPolBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", policyPath, err)
	}
	// The TSV is canonical. The root TXT path is a mirror target only; it may
	// be stale or missing and must not block a deterministic plan.

	asns := make([]uint32, 0, len(candidates))
	for key, raw := range candidates {
		n, parseErr := strconv.ParseUint(key, 10, 32)
		entry, entryOK := raw.(map[string]any)
		if parseErr != nil || n == 0 || !entryOK {
			return fmt.Errorf("invalid candidate %q", key)
		}
		if entryASN, okASN := planningASN(entry["asn"]); !okASN || entryASN != uint32(n) {
			return fmt.Errorf("invalid candidate %q", key)
		}
		asns = append(asns, uint32(n))
	}
	hasUncovered := make(map[uint32]bool, len(asns))
	for _, asn := range asns {
		entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		if entry["lifecycle_status"] != "MANUAL_REVIEW" && entry["lifecycle_status"] != "AUTO_APPROVED" {
			continue
		}
		coverage, _ := entry["coverage"].(map[string]any)
		if masksPtr != nil {
			// Rank against the same release masks used to validate the candidate.
			v4, err4 := planningDecode[[]string](entry["active_ipv4_prefixes"])
			v6, err6 := planningDecode[[]string](entry["active_ipv6_prefixes"])
			coverage = nil
			if err4 == nil && err6 == nil {
				if exact, err := computeExactResearchCoverage(v4, v6, *masksPtr); err == nil && exact["coverage_status"] == "EXACT" {
					coverage = exact
				}
			}
		}
		if hasPostExclusionUncovered(coverage) {
			hasUncovered[asn] = true
		}
	}
	sort.Slice(asns, func(i, j int) bool {
		if hasUncovered[asns[i]] != hasUncovered[asns[j]] {
			return hasUncovered[asns[i]]
		}
		return asns[i] < asns[j]
	})

	selectedASNs := []uint32{}
	selectedEntries := []map[string]any{}
	evidenceEntries := []map[string]any{}
	deferred := []map[string]any{}
	admissionClasses := map[string]string{}
	var batchV4, batchProtected, batchUnits, batchProtectedV6Units uint64
	batchV6 := new(big.Int)
	batchV6Prefixes := 0

	for _, asn := range asns {
		entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		lifecycle := researchText(entry["lifecycle_status"])
		if lifecycle != "AUTO_APPROVED" && lifecycle != "MANUAL_REVIEW" {
			continue
		}
		row, prefixes, v4, announcedCovV4, reason := validateAdmissionCandidate(entry, asn, known, guards, masksPtr, now)
		var v6Uncov *big.Int
		if row != nil {
			v6Uncov, _ = parseCoverageBigInt(row["effective_uncovered_v6"])
		}
		if v6Uncov == nil {
			v6Uncov = new(big.Int)
		}
		var protected, units, protectedV6Units uint64
		var v6Count int
		if reason == "" {
			space, sErr := ipset.FromPrefixes(prefixes)
			if sErr != nil {
				return sErr
			}
			units = planningSlash48Units(space)
			v6Count = len(row["active_ipv6_prefixes"].([]string))
			if row["recommended_class"] != "SHARED_INFRA" {
				spaceV4, pErr := strconv.ParseUint(space.V4.Count(), 10, 64)
				if pErr != nil {
					return pErr
				}
				protected = spaceV4
				if announcedCovV4 > protected {
					protected = announcedCovV4
				}
				protectedV6Units = units
			}
			switch {
			case v4 > defaultMaxASNIPv4IPs:
				reason = "exceeds_single_asn_ipv4_budget"
			case protected > defaultMaxASNProtectedV4IPs:
				reason = "exceeds_single_asn_protected_ipv4_budget"
			case units > defaultMaxASNIPv6Units:
				reason = "exceeds_single_asn_ipv6_volume"
			case len(blockers) > 0:
				reason = "planning_blocked"
			case len(selectedASNs) >= maxBatchASNs:
				reason = "batch_asn_cap_reached"
			case batchV4+v4 > defaultMaxBatchIPv4IPs:
				reason = "batch_ipv4_cap_reached"
			case batchProtected+protected > defaultMaxBatchProtectedV4:
				reason = "batch_protected_ipv4_cap_reached"
			case batchV6Prefixes+v6Count > defaultMaxBatchIPv6Prefixes:
				reason = "batch_ipv6_cap_reached"
			case batchUnits+units > defaultMaxBatchIPv6Units:
				reason = "batch_ipv6_volume_cap_reached"
			}
		}
		if reason != "" {
			item := map[string]any{"asn": asn, "reason": reason}
			if sub := scopedIPv6SubprefixPreservation(entry, asn, guards, masksPtr, reason); sub != nil {
				item["scoped_ipv6_subprefix_preservation"] = sub
			}
			deferred = append(deferred, item)
			continue
		}
		selectedASNs = append(selectedASNs, asn)
		selectedEntries = append(selectedEntries, row)
		evidenceEntries = append(evidenceEntries, entry)
		admissionClasses[strconv.FormatUint(uint64(asn), 10)] = researchText(row["recommended_class"])
		batchV4 += v4
		batchV6.Add(batchV6, v6Uncov)
		batchProtected += protected
		batchUnits += units
		batchProtectedV6Units += protectedV6Units
		batchV6Prefixes += v6Count
	}

	origTSV, err := planningCanonicalCompanyRegistry(string(origTSVBytes))
	if err != nil {
		return fmt.Errorf("read %s: %w", tsvPath, err)
	}
	origPol := string(origPolBytes)
	newTSVLines := make([]string, 0, len(selectedEntries))
	newPolLines := make([]string, 0, len(selectedEntries))
	actions := make([]map[string]any, 0, len(selectedEntries))
	for _, entry := range selectedEntries {
		asn, _ := planningASN(entry["asn"])
		group := sanitizePlanningField(researchText(entry["proposed_group"]))
		if group == "" {
			group = fmt.Sprintf("AS%d", asn)
		}
		entity := sanitizePlanningField(researchText(entry["organization"]))
		if entity == "" {
			entity = fmt.Sprintf("AS%d", asn)
		}
		evidenceURL := canonicalAdmissionEvidenceURL(asn, entry)
		recClass := researchText(entry["recommended_class"])
		polClass := admissionPolicyClassForTSV(recClass)
		polNote := admissionPolicyNoteForClass(recClass)

		newTSVLines = append(newTSVLines, fmt.Sprintf("AS%d\t%s\t%s\t%s", asn, group, entity, evidenceURL))
		newPolLines = append(newPolLines, fmt.Sprintf("AS%d\t%s\t%s\t%s", asn, polClass, group, polNote))
		actions = append(actions, map[string]any{
			"action_type":       "ADD_ASN",
			"asn":               asn,
			"group":             group,
			"organization":      entity,
			"recommended_class": recClass,
			"policy_class":      polClass,
			"evidence_url":      evidenceURL,
		})
	}

	updatedTSV := appendAdmissionRegistryLines(origTSV, newTSVLines)
	updatedPol := appendAdmissionRegistryLines(origPol, newPolLines)

	deferShared := sharedInfraBatchDeferred(selectedEntries, candidates, batchV4, now, opts.DryRun)
	hasChanges := len(selectedASNs) > 0 && !deferShared
	if deferShared {
		actions = []map[string]any{}
	}
	fingerprint := ""
	batchID := ""
	updatedContents := map[string]string{}
	touchedFiles := []string{}
	if hasChanges {
		fingerprint = admissionEvidenceFingerprint(evidenceEntries)
		batchID = fmt.Sprintf("adm-%s-%s", now.UTC().Format("20060102T150405Z"), fingerprint[:12])
		updatedContents[companyPlanFile] = updatedTSV
		updatedContents[companyTXTPlanFile] = updatedTSV
		updatedContents[policyPlanFile] = updatedPol
		touchedFiles = []string{
			".github/data/" + policyPlanFile,
			".github/data/" + companyPlanFile,
			companyTXTPlanFile,
		}
		sort.Strings(touchedFiles)
	}

	if !opts.DryRun && opts.StatePath != "" {
		nowISO := now.UTC().Format(time.RFC3339)
		if hasChanges {
			batches := ensureMap(state, "admission_batches")
			asnsAny := make([]any, len(selectedASNs))
			for i, a := range selectedASNs {
				asnsAny[i] = int(a)
			}
			batches[batchID] = map[string]any{
				"batch_id":               batchID,
				"asns":                   asnsAny,
				"admission_classes":      toAnyStringMap(admissionClasses),
				"branch":                 branch,
				"pr_number":              nil,
				"pr_url":                 "",
				"head_sha":               "",
				"base_sha":               opts.BaseSHA,
				"evidence_fingerprint":   fingerprint,
				"created_at":             nowISO,
				"updated_at":             nowISO,
				"status":                 "ADMISSION_PLANNED",
				"ci_status":              "NOT_STARTED",
				"ci_checks":              map[string]any{},
				"auto_merge_enabled":     false,
				"merge_sha":              "",
				"publication_status":     "NOT_STARTED",
				"published_snapshot_tag": "",
				"published_at":           "",
				"error_reasons":          []any{},
				"next_check_at":          now.UTC().Add(6 * time.Hour).Format(time.RFC3339),
			}
			for _, asn := range selectedASNs {
				if cand, ok := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any); ok {
					cand["lifecycle_status"] = "ADMISSION_PLANNED"
					cand["admission_batch_id"] = batchID
					cand["state_changed_at"] = nowISO
					cand["next_recheck_at"] = now.UTC().Add(6 * time.Hour).Format(time.RFC3339)
				}
			}
		}
		for _, item := range deferred {
			reason := researchText(item["reason"])
			if strings.HasPrefix(reason, "exceeds_single_asn_ipv4_budget") || reason == "exceeds_single_asn_ipv6_volume" {
				if asn, ok := planningASN(item["asn"]); ok {
					if cand, ok := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any); ok {
						cand["lifecycle_status"] = "VALIDATION_FAILED"
						cand["deferred_reason"] = reason
						cand["state_changed_at"] = nowISO
						cand["next_recheck_at"] = now.UTC().Add(24 * time.Hour).Format(time.RFC3339)
					}
				}
			}
		}
		if _, err := persistStateIfChanged(opts.StatePath, state, stateBefore, now); err != nil {
			return err
		}
	}

	plan := map[string]any{
		"schema":                           "v42-admission-plan-v1",
		"generated_at":                     now.UTC().Format(time.RFC3339),
		"created_at":                       now.UTC().Format(time.RFC3339),
		"dry_run":                          opts.DryRun,
		"state_path":                       opts.StatePath,
		"audit_path":                       opts.AuditPath,
		"has_changes":                      hasChanges,
		"batch_id":                         batchID,
		"evidence_fingerprint":             fingerprint,
		"base_sha":                         opts.BaseSHA,
		"branch":                           branch,
		"selected_asns":                    selectedASNs,
		"admission_classes":                admissionClasses,
		"selected_entries":                 selectedEntries,
		"actions":                          actions,
		"deferred":                         deferred,
		"blockers":                         blockers,
		"batch_uncovered_v4_ips":           batchV4,
		"batch_uncovered_v6_ips":           batchV6.String(),
		"batch_protected_v4_ips":           batchProtected,
		"batch_protected_v6_slash48_units": batchProtectedV6Units,
		"batch_v6_prefixes":                batchV6Prefixes,
		"batch_v6_slash48_units":           batchUnits,
		"ipv6_only_batch":                  batchV4 == 0 && batchV6.Sign() > 0,
		"touched_files":                    touchedFiles,
		"updated_contents":                 updatedContents,
	}
	if deferShared {
		plan["reason"] = "deferred_shared_infra_batch"
	}
	return writeJSON(opts.OutPath, plan)
}
