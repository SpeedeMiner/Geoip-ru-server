package planning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
)

// routingResearchActions only turns a confirmed, self-consistent observation
// into the existing interval-review disposition. It never admits a prefix.
func routingResearchActions(state map[string]any, known, guards map[uint32]bool, currentRU *ipset.Space, currentDAT string, now time.Time) []map[string]any {
	if currentRU == nil || currentDAT == "" {
		return []map[string]any{}
	}
	type candidateAction struct {
		at     time.Time
		action map[string]any
	}
	byObservation := map[string]candidateAction{}
	candidates, _ := state["candidates"].(map[string]any)
	keys := make([]string, 0, len(candidates))
	for key := range candidates {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		n, err := strconv.ParseUint(key, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != key {
			continue
		}
		asn := uint32(n)
		entry, ok := candidates[key].(map[string]any)
		if !ok {
			continue
		}
		entryASN, ok := planningASN(entry["asn"])
		if !ok || entryASN != asn {
			continue
		}
		observations, _ := entry["dns_routing_observations"].(map[string]any)
		results, _ := entry["dns_research_results"].(map[string]any)
		resultKeys := make([]string, 0, len(results))
		for k := range results {
			resultKeys = append(resultKeys, k)
		}
		sort.Strings(resultKeys)
		for _, resultKey := range resultKeys {
			result, ok := results[resultKey].(map[string]any)
			if !ok || result["evidence_status"] != "SUFFICIENT" || result["announcement_status"] != "ACTIVE" {
				continue
			}
			switch researchText(result["lifecycle_status"]) {
			case "SOURCE_UNAVAILABLE", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "NEEDS_INVESTIGATION":
				continue
			}
			resultASN, ok := planningASN(result["asn"])
			if !ok || resultASN != asn {
				continue
			}
			decision, _ := result["decision_record"].(map[string]any)
			coverage, _ := result["coverage"].(map[string]any)
			if decision["rules_version"] != planningRules || coverage["coverage_status"] != "EXACT" {
				continue
			}
			clean := true
			for _, field := range []string{"mandatory_source_errors", "conflicts"} {
				if raw := decision[field]; raw != nil {
					values, e := planningDecode[[]string](raw)
					if e != nil || len(values) != 0 {
						clean = false
					}
				}
			}
			if !clean {
				continue
			}
			fetched := researchTime(decision["fetched_at"])
			requested := researchTime(result["dns_research_requested_at"])
			if fetched.IsZero() || requested.IsZero() || fetched.Before(requested) || planningFresh(decision["fetched_at"], now) != "" {
				continue
			}
			confirmations, e := planningDecode[[]map[string]any](result["routing_confirmations"])
			if e != nil {
				continue
			}
			for _, confirmation := range confirmations {
				if (confirmation["status"] != "CONFIRMED" && confirmation["status"] != "POLICY_VIOLATION") || confirmation["rules_version"] != findingsRules || confirmation["recommended_action"] != "INTERVAL_CORRECTION_REQUIRES_REVIEW" {
					continue
				}
				snapshot, ok := confirmation["evidence_snapshot"].(map[string]any)
				if !ok {
					continue
				}
				fingerprint := researchText(confirmation["evidence_fingerprint"])
				if len(fingerprint) != 16 {
					continue
				}
				if _, e := hex.DecodeString(fingerprint); e != nil || fingerprint != maintasn.FindingFingerprint(snapshot) {
					continue
				}
				snapASN, ok := planningASN(snapshot["origin_asn"])
				if !ok || snapASN != asn || snapshot["research_fingerprint"] != result["fingerprint"] || !researchTime(snapshot["research_requested_at"]).Equal(requested) || !researchTime(snapshot["research_fetched_at"]).Equal(fetched) {
					continue
				}
				dat := researchText(snapshot["dat_sha256"])
				if len(dat) != 64 || dat != coverage["dat_sha256"] || dat != currentDAT || dat != entry["dns_research_requested_dat_sha256"] {
					continue
				}
				if _, e := hex.DecodeString(dat); e != nil {
					continue
				}
				obsID := researchText(snapshot["observation_id"])
				obs, _ := snapshot["observation"].(map[string]any)
				stored, _ := observations[obsID].(map[string]any)
				if obs == nil || stored == nil || planningHash(obs) != planningHash(stored) {
					continue
				}
				identity := map[string]any{}
				for k, v := range obs {
					if k != "observed_at" {
						identity[k] = v
					}
				}
				raw, e := json.Marshal(identity)
				if e != nil {
					continue
				}
				digest := sha256.Sum256(raw)
				if obsID != hex.EncodeToString(digest[:]) {
					continue
				}
				origin, ok := planningASN(obs["origin_asn"])
				if !ok || origin != asn {
					continue
				}
				family, ipText, prefixText, outcome := researchText(obs["family"]), researchText(obs["ip"]), researchText(obs["prefix"]), researchText(obs["outcome"])
				ip, e := netip.ParseAddr(ipText)
				if e != nil || ip.Is4In6() {
					continue
				}
				prefix, e := netip.ParsePrefix(prefixText)
				if e != nil || prefix != prefix.Masked() || !prefix.Contains(ip) || (family != "ipv4" && family != "ipv6") || (family == "ipv4") != ip.Is4() || (outcome != "FP" && outcome != "FN") {
					continue
				}
				inRU := (ip.Is4() && currentRU.V4.ContainsAddr(ip)) || (ip.Is6() && currentRU.V6.ContainsAddr(ip))
				if (outcome == "FN" && inRU) || (outcome == "FP" && !inRU) {
					continue
				}
				if outcome == "FN" && !known[asn] && !guards[asn] {
					continue
				} // New FN ASNs use the existing admission planner.
				reason, source, confidence := researchText(obs["decision_reason"]), researchText(obs["decision_source"]), researchText(obs["attribution_confidence"])
				if reason == "" || reason == "NEEDS_INVESTIGATION" || source == "" || (confidence != "VERIFIED" && confidence != "VERIFIED_INPUT" && confidence != "MATCH_ONLY") {
					continue
				}
				observed := researchTime(obs["observed_at"])
				if observed.IsZero() || observed.After(requested) {
					continue
				}
				announced := researchStrings(result["active_"+family+"_prefixes"])
				found := false
				for _, p := range announced {
					if p == prefixText {
						found = true
						break
					}
				}
				if !found {
					continue
				}
				context := map[string]any{"prefix": prefixText, "family": family, "ip": ipText, "origin_asn": asn, "domain": researchText(obs["domain"]), "outcome": outcome, "decision_reason": reason, "decision_source": source, "attribution_confidence": confidence}
				key := fmt.Sprintf("AS%d:%s", asn, obsID)
				previous, exists := byObservation[key]
				if exists && (previous.at.After(fetched) || (previous.at.Equal(fetched) && researchText(previous.action["evidence_fingerprint"]) >= fingerprint)) {
					continue
				}
				byObservation[key] = candidateAction{at: fetched, action: map[string]any{"action_type": "INTERVAL_CORRECTION_REQUIRES_REVIEW", "target_file": "", "source": "dns_bgp_research", "source_key": key, "subject_asn": asn, "original_record": context, "reason": fmt.Sprintf("Confirmed %s routing mismatch for %s (%s)", outcome, prefixText, reason), "rules_version": planningRules, "evidence_fingerprint": fingerprint, "evidence_fetched_at": fetched.UTC().Format(time.RFC3339Nano), "routing_observation": context}}
			}
		}
	}
	ids := make([]string, 0, len(byObservation))
	for id := range byObservation {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, byObservation[id].action)
	}
	return out
}
