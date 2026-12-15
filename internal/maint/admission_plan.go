package maint

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// The pinned admission caps apply to proposed review batches, not to production.
const planningRules = "v42-auto-research-v3-lineage-go-advisory"
const pinnedPlanningRules = "v42-auto-research-v3-lineage"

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
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err) // Internal JSON-compatible plan fields only.
	}
	raw := strings.TrimSuffix(b.String(), "\n")
	var out strings.Builder
	inString := false
	for i := 0; i < len(raw); {
		if inString && raw[i] == '\\' {
			// Go escapes these two Unicode separators even with EscapeHTML off.
			if !ascii && strings.HasPrefix(raw[i:], `\u2028`) {
				out.WriteRune('\u2028')
				i += 6
				continue
			}
			if !ascii && strings.HasPrefix(raw[i:], `\u2029`) {
				out.WriteRune('\u2029')
				i += 6
				continue
			}
			out.WriteString(raw[i : i+2])
			i += 2
			continue
		}
		r, n := utf8.DecodeRuneInString(raw[i:])
		i += n
		switch {
		case r == '"':
			inString = !inString
			out.WriteRune(r)
		case ascii && r >= 0x7f && r <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", r)
		case ascii && r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
		default:
			out.WriteRune(r)
			if ascii && !inString && (r == ':' || r == ',') {
				out.WriteByte(' ')
			}
		}
	}
	return out.String()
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

// Use the same claim-specific lineage checks as the evaluator, never cached counts.
func admissionReviewEvidence(entry map[string]any, asn uint32, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time) (map[string]any, []netip.Prefix, string) {
	if guards[asn] {
		return nil, nil, "global_guard_forbidden"
	}
	if known[asn] {
		return nil, nil, "already_in_registry"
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
	if !matches(ownership, strings.ToLower(strings.Join(strings.Fields(researchText(entry["organization"])), " "))) {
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
	var batchV4, batchProtected, batchUnits uint64
	batchV6Prefixes := 0
	var proposed ipset.Space
	for _, asn := range asns {
		entry := candidates[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		if entry["lifecycle_status"] != "MANUAL_REVIEW" {
			continue
		}
		row, prefixes, reason := admissionReviewEvidence(entry, asn, known, guards, masks, now)
		var space ipset.Space
		var v4, protected, units uint64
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
			if row["recommended_class"] != "SHARED_INFRA" {
				protected, err = strconv.ParseUint(space.V4.Count(), 10, 64)
				if err != nil {
					return nil, err
				}
			}
			units, v6Count = planningSlash48Units(space), len(row["active_ipv6_prefixes"].([]string))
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
			deferred = append(deferred, map[string]any{"asn": asn, "reason": reason})
			continue
		}
		selected = append(selected, asn)
		entries = append(entries, row)
		evidenceEntries = append(evidenceEntries, entry)
		batchV4 += v4
		batchProtected += protected
		batchUnits += units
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
		"review_fingerprint": fp, "batch_uncovered_v4_ips": batchV4, "batch_protected_v4_ips": batchProtected,
		"batch_v6_prefixes": batchV6Prefixes, "batch_v6_slash48_units": batchUnits,
		"potential_direct_v4_ips": json.Number(proposed.V4.Count()), "potential_direct_v6_ips": proposed.V6.Count(),
	}, nil
}
