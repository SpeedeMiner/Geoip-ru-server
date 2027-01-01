package asn

import (
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

// Count observations that still disagree with this release. Unknown inputs
// return -1 so that they remain in retry rather than being marked complete.
func pendingRoutingObservations(asn uint32, entry map[string]any, masks researchCoverageMasks, requested time.Time) int {
	if masks.RU == nil || masks.DatSHA == "" || len(masks.Errors) != 0 || requested.IsZero() {
		return -1
	}
	observations, ok := entry["dns_routing_observations"].(map[string]any)
	if !ok || len(observations) == 0 {
		return -1
	}
	count := 0
	for _, raw := range observations {
		obs, ok := raw.(map[string]any)
		if !ok {
			return -1
		}
		observed := researchTime(obs["observed_at"])
		if observed.IsZero() {
			return -1
		}
		if observed.After(requested) {
			continue
		}
		n, err := strconv.ParseUint(fmt.Sprint(obs["origin_asn"]), 10, 32)
		if err != nil || uint32(n) != asn {
			return -1
		}
		family, outcome := researchText(obs["family"]), researchText(obs["outcome"])
		ip, err := netip.ParseAddr(researchText(obs["ip"]))
		if err != nil || ip.Is4In6() {
			return -1
		}
		prefix, err := netip.ParsePrefix(researchText(obs["prefix"]))
		if err != nil || prefix != prefix.Masked() || !prefix.Contains(ip) || (family != "ipv4" && family != "ipv6") || (family == "ipv4") != ip.Is4() || (outcome != "FP" && outcome != "FN") {
			return -1
		}
		inRU := (ip.Is4() && masks.RU.V4.ContainsAddr(ip)) || (ip.Is6() && masks.RU.V6.ContainsAddr(ip))
		if (outcome == "FN" && !inRU) || (outcome == "FP" && inRU) {
			count++
		}
	}
	return count
}

// confirmRoutingObservations confirms the observed mismatch, not a particular
// policy edit. It never treats unavailable or incomplete research as proof.
func confirmRoutingObservations(asn uint32, entry, result map[string]any, masks researchCoverageMasks, requested time.Time) []map[string]any {
	out := []map[string]any{}
	if asn == 0 || requested.IsZero() || masks.RU == nil || masks.DatSHA == "" || len(masks.Errors) != 0 || result["evidence_status"] != "SUFFICIENT" || result["announcement_status"] != "ACTIVE" {
		return out
	}
	if researchText(entry["dns_research_requested_dat_sha256"]) != masks.DatSHA {
		return out
	}
	switch researchText(result["lifecycle_status"]) {
	case "SOURCE_UNAVAILABLE", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "NEEDS_INVESTIGATION":
		return out
	}
	coverage, _ := result["coverage"].(map[string]any)
	decision, _ := result["decision_record"].(map[string]any)
	if coverage["coverage_status"] != "EXACT" || coverage["dat_sha256"] != masks.DatSHA || len(researchStrings(decision["mandatory_source_errors"])) != 0 || len(researchStrings(decision["conflicts"])) != 0 {
		return out
	}
	fetched := researchTime(decision["fetched_at"])
	if fetched.IsZero() || fetched.Before(requested) {
		return out
	}
	observations, _ := entry["dns_routing_observations"].(map[string]any)
	keys := make(map[string]bool, len(observations))
	for key := range observations {
		keys[key] = true
	}
	for _, key := range sortedKeys(keys) {
		obs, ok := observations[key].(map[string]any)
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(fmt.Sprint(obs["origin_asn"]), 10, 32)
		if err != nil || uint32(n) != asn {
			continue
		}
		observed := researchTime(obs["observed_at"])
		if observed.IsZero() || observed.After(requested) {
			continue
		}
		family, ipText, prefixText, outcome := researchText(obs["family"]), researchText(obs["ip"]), researchText(obs["prefix"]), researchText(obs["outcome"])
		ip, err := netip.ParseAddr(ipText)
		if err != nil || ip.Is4In6() {
			continue
		}
		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil || prefix != prefix.Masked() || !prefix.Contains(ip) || (family != "ipv4" && family != "ipv6") || (family == "ipv4") != ip.Is4() || (outcome != "FP" && outcome != "FN") {
			continue
		}
		reason, source, confidence := researchText(obs["decision_reason"]), researchText(obs["decision_source"]), researchText(obs["attribution_confidence"])
		if reason == "" || reason == "NEEDS_INVESTIGATION" || source == "" || (confidence != "VERIFIED" && confidence != "VERIFIED_INPUT" && confidence != "MATCH_ONLY") {
			continue
		}
		announced := researchStrings(result["active_"+family+"_prefixes"])
		found := false
		for _, candidate := range announced {
			if candidate == prefix.String() {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		inRU := (ip.Is4() && masks.RU.V4.ContainsAddr(ip)) || (ip.Is6() && masks.RU.V6.ContainsAddr(ip))
		if (outcome == "FN" && inRU) || (outcome == "FP" && !inRU) {
			continue
		}
		snapshot := map[string]any{"observation_id": key, "observation": obs, "origin_asn": asn, "dat_sha256": masks.DatSHA, "research_fingerprint": researchText(result["fingerprint"]), "research_requested_at": requested.UTC().Format(time.RFC3339Nano), "research_fetched_at": fetched.UTC().Format(time.RFC3339Nano)}
		if snapshot["research_fingerprint"] == "" {
			continue
		}
		out = append(out, map[string]any{"status": "CONFIRMED", "rules_version": findingsRules, "evidence_snapshot": snapshot, "evidence_fingerprint": findingFingerprint(snapshot), "recommended_action": "INTERVAL_CORRECTION_REQUIRES_REVIEW"})
	}
	return out
}
