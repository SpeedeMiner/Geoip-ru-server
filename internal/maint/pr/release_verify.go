package pr

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type publishedReleaseSnapshot struct {
	releaseDir         string
	dataDir            string
	datOK              bool
	ruSpace            ipset.Space
	manifestOK         bool
	policyManifest     map[string]any
	releaseManifest    *replay.ReleaseManifest
	releaseManifestMap map[string]any
}

// loadPublishedReleaseSnapshot reads and validates already-downloaded artifacts
// from releaseDir without performing network calls. Missing, unreadable,
// malformed, or digest-mismatched artifacts fail safe with datOK/manifestOK=false.
func loadPublishedReleaseSnapshot(releaseDir, dataDir string) *publishedReleaseSnapshot {
	snap := &publishedReleaseSnapshot{
		releaseDir: releaseDir,
		dataDir:    dataDir,
	}
	if strings.TrimSpace(releaseDir) == "" {
		return snap
	}

	relPath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	_, statErr := os.Stat(relPath)
	if statErr == nil {
		relMan, err := replay.ParseAndValidateReleaseManifest(relPath, "", false)
		relMap, mapErr := readJSONMap(relPath)
		if err != nil || mapErr != nil {
			return snap
		}
		snap.releaseManifest = relMan
		snap.releaseManifestMap = relMap

		if want, ok := relMan.Assets["geoip_RU.dat"]; ok {
			datPath := filepath.Join(releaseDir, "geoip_RU.dat")
			if asset, err := replay.DescribeAsset(datPath, want.Bytes); err == nil && asset == want {
				if cats, digest, err := gate.ReadStrictDAT(datPath); err == nil && digest == want.SHA256 && !cats["RU"].IsEmpty() {
					snap.ruSpace = cats["RU"]
					snap.datOK = true
				}
			}
		}

		if want, ok := relMan.Assets["geoip_RU_v41_manifest.json"]; ok {
			pmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
			if asset, err := replay.DescribeAsset(pmPath, want.Bytes); err == nil && asset == want {
				if pm, err := readJSONMap(pmPath); err == nil {
					snap.policyManifest = pm
					snap.manifestOK = true
				}
			}
		}
		return snap
	}

	if !os.IsNotExist(statErr) {
		return snap
	}

	datPath := filepath.Join(releaseDir, "geoip_RU.dat")
	if cats, _, err := gate.ReadStrictDAT(datPath); err == nil && !cats["RU"].IsEmpty() {
		snap.ruSpace = cats["RU"]
		snap.datOK = true
	}
	pmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	if pm, err := readJSONMap(pmPath); err == nil {
		snap.policyManifest = pm
		snap.manifestOK = true
	}
	return snap
}

func nestedMap(m map[string]any, keys ...string) map[string]any {
	cur := m
	for _, k := range keys {
		if cur == nil {
			return nil
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func nestedString(m map[string]any, keys ...string) string {
	if len(keys) == 0 || m == nil {
		return ""
	}
	cur := m
	for _, k := range keys[:len(keys)-1] {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	return strings.TrimSpace(researchText(cur[keys[len(keys)-1]]))
}

func extractPrefixesFromAny(v any) ([]netip.Prefix, bool) {
	if v == nil {
		return nil, true
	}
	var rawList []string
	switch tv := v.(type) {
	case string:
		if s := strings.TrimSpace(tv); s != "" {
			rawList = []string{s}
		}
	case []string:
		rawList = tv
	case []any:
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				rawList = append(rawList, trimmed)
			}
		}
	default:
		return nil, false
	}
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, false
		}
		out = append(out, p.Masked())
	}
	return out, true
}

func extractPrefixesFromFields(m map[string]any, keys ...string) ([]netip.Prefix, bool) {
	if m == nil {
		return nil, true
	}
	var out []netip.Prefix
	for _, k := range keys {
		ps, ok := extractPrefixesFromAny(m[k])
		if !ok {
			return nil, false
		}
		out = append(out, ps...)
	}
	return out, true
}

func prefixesToSpace(prefixes []netip.Prefix) (ipset.Space, bool) {
	if len(prefixes) == 0 {
		return ipset.Space{}, false
	}
	masked := make([]netip.Prefix, len(prefixes))
	for i, p := range prefixes {
		if !p.IsValid() {
			return ipset.Space{}, false
		}
		masked[i] = p.Masked()
	}
	sp, err := ipset.FromPrefixes(masked)
	if err != nil || sp.IsEmpty() {
		return ipset.Space{}, false
	}
	return sp, true
}

func manifestTargetSHA(policyManifest map[string]any, targetBase string) string {
	switch targetBase {
	case companyPlanFile:
		return nestedString(policyManifest, "shared_infra_admission", "input_sha256", "company_registry")
	case policyPlanFile:
		if sha := nestedString(policyManifest, "shared_infra_admission", "input_sha256", "company_policy"); sha != "" {
			return sha
		}
		return nestedString(policyManifest, "input_sha256", "corporate_asn_policy")
	case overlayPlanFile:
		if sha := nestedString(policyManifest, "input_sha256", "verified_service_overlay"); sha != "" {
			return sha
		}
		return nestedString(policyManifest, "service_sources", "verified-service-overlay", "input_sha256")
	case telegramPlanFile:
		return nestedString(policyManifest, "telegram_official", "input_sha256")
	case planningStaticFile:
		return nestedString(policyManifest, "shared_infra_admission", "input_sha256", "static_overrides")
	case planningRetentionFile:
		return nestedString(policyManifest, "temporary_release_retention", "input_sha256")
	case planningBYOIPFile:
		return nestedString(policyManifest, "input_sha256", "reviewed_corporate_byoip")
	case planningRegionalFile:
		return nestedString(policyManifest, "input_sha256", "regional_admission_exclusions")
	case "v41-reviewed-ipv6-admission-exclusions.tsv":
		return nestedString(policyManifest, "input_sha256", "reviewed_ipv6_admission_exclusions")
	case "v41-reviewed-unreachable.tsv":
		return nestedString(policyManifest, "input_sha256", "reviewed_unreachable")
	case "v41-reviewed-reachable-cdn.tsv":
		return nestedString(policyManifest, "input_sha256", "reviewed_reachable_cdn")
	case "v41-reviewed-operator-prefixes.tsv":
		return nestedString(policyManifest, "input_sha256", "reviewed_operator_prefixes")
	case "v41-routing-fixtures.tsv":
		return nestedString(policyManifest, "input_sha256", "routing_fixtures")
	default:
		return ""
	}
}

func isExclusionTarget(targetBase string) bool {
	switch targetBase {
	case planningRegionalFile, "v41-reviewed-ipv6-admission-exclusions.tsv", "v41-reviewed-unreachable.tsv":
		return true
	default:
		return false
	}
}

func (s *publishedReleaseSnapshot) verifyTargetFileSHA(targetBase string) (checked bool, matched bool) {
	if s == nil || !s.manifestOK || strings.TrimSpace(targetBase) == "" {
		return false, false
	}
	want := manifestTargetSHA(s.policyManifest, targetBase)
	if want == "" {
		return false, false
	}
	got, _, err := replay.SHA256File(filepath.Join(s.dataDir, targetBase))
	if err != nil {
		return true, false
	}
	return true, got == want
}

func (s *publishedReleaseSnapshot) verifyPublishedEntry(state map[string]any) func(asn int) bool {
	return func(asn int) bool {
		if s == nil || state == nil {
			return false
		}
		cands, ok := state["candidates"].(map[string]any)
		if !ok || cands == nil {
			return false
		}
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok || cand == nil {
			return false
		}
		class := strings.TrimSpace(researchText(cand["recommended_class"]))
		if class == "" {
			class = strings.TrimSpace(researchText(cand["policy_class"]))
		}

		// Classification-only SHARED_INFRA entries are verified via policy manifest SHAs
		// because their prefixes are not required to be added to RU.
		if class == "SHARED_INFRA" {
			if !s.manifestOK {
				return false
			}
			companyPolicySHA := manifestTargetSHA(s.policyManifest, policyPlanFile)
			if companyPolicySHA == "" {
				return false
			}
			if s.dataDir != "" {
				gotPolicy, _, err := replay.SHA256File(filepath.Join(s.dataDir, policyPlanFile))
				if err != nil || gotPolicy != companyPolicySHA {
					return false
				}
				if companyRegSHA := manifestTargetSHA(s.policyManifest, companyPlanFile); companyRegSHA != "" {
					regPath := filepath.Join(s.dataDir, companyPlanFile)
					if _, statErr := os.Stat(regPath); statErr == nil {
						gotReg, _, err := replay.SHA256File(regPath)
						if err != nil || gotReg != companyRegSHA {
							return false
						}
					} else if !os.IsNotExist(statErr) {
						return false
					}
				}
			}
			return true
		}

		// DIRECT / CORE_CORPORATE candidates must have their confirmed prefixes present in geoip_RU.dat.
		if !s.datOK {
			return false
		}
		prefixes, ok := extractPrefixesFromFields(cand, "active_ipv4_prefixes", "active_ipv6_prefixes")
		if !ok {
			return false
		}
		if len(prefixes) == 0 {
			if ev := nestedMap(cand, "research_evidence"); ev != nil {
				prefixes, ok = extractPrefixesFromFields(ev, "ipv4_prefixes", "ipv6_prefixes")
				if !ok {
					return false
				}
			}
		}
		if len(prefixes) == 0 {
			prefixes, ok = extractPrefixesFromFields(cand, "ipv4_prefixes", "ipv6_prefixes", "confirmed_prefixes")
			if !ok {
				return false
			}
		}
		sp, ok := prefixesToSpace(prefixes)
		if !ok {
			return false
		}
		return sp.Subtract(s.ruSpace).IsEmpty()
	}
}

func (s *publishedReleaseSnapshot) verifyPublishedFix(
	publishedManifest map[string]any,
	findingsState map[string]any,
	isAncestor func(a, b string) bool,
) func(batch map[string]any, actions []map[string]any) bool {
	return func(batch map[string]any, actions []map[string]any) bool {
		if s == nil || len(actions) == 0 {
			return false
		}
		findings := nestedMap(findingsState, "findings")

		for _, action := range actions {
			if action == nil {
				return false
			}
			kind := strings.TrimSpace(researchText(action["action_type"]))
			targetBase := actionTargetBase(action)

			switch kind {
			case "REMOVE_STALE_RULE":
				if !s.datOK {
					return false
				}
				if isCorrectiveGlobalGuardRemoval(action) || strings.Contains(researchText(action["reason"]), "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP") {
					conflicts, ok := extractPrefixesFromFields(action, "overlap_prefixes", "conflicting_prefixes")
					if !ok {
						return false
					}
					if orig, hasOrig := action["original_record"].(map[string]any); hasOrig && orig != nil {
						more, ok := extractPrefixesFromFields(orig, "prefix", "cidr", "prefixes", "cidrs")
						if !ok {
							return false
						}
						conflicts = append(conflicts, more...)
					}
					if key := strings.TrimSpace(researchText(action["source_key"])); key != "" && findings != nil {
						if f, ok := findings[key].(map[string]any); ok && f != nil {
							more, ok := extractPrefixesFromFields(f, "overlap_prefixes", "prefixes", "cidrs")
							if !ok {
								return false
							}
							conflicts = append(conflicts, more...)
						}
					}
					prefixChecked := false
					if len(conflicts) > 0 {
						sp, ok := prefixesToSpace(conflicts)
						if !ok || !s.ruSpace.Intersect(sp).IsEmpty() {
							return false
						}
						prefixChecked = true
					}
					shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase)
					if shaChecked && !shaMatched {
						return false
					}
					if !prefixChecked && !shaChecked {
						return false
					}
				} else {
					if !s.manifestOK {
						return false
					}
					shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase)
					if !shaChecked || !shaMatched {
						return false
					}
				}

			case "SYNC_TELEGRAM_OFFICIAL_CIDRS":
				if !s.datOK {
					return false
				}
				prop, ok := action["proposed_record"].(map[string]any)
				if !ok || prop == nil {
					return false
				}
				cidrs, ok := extractPrefixesFromFields(prop, "cidrs")
				if !ok {
					return false
				}
				sp, ok := prefixesToSpace(cidrs)
				if !ok || !s.ruSpace.Intersect(sp).IsEmpty() {
					return false
				}
				if shaChecked, shaMatched := s.verifyTargetFileSHA(telegramPlanFile); shaChecked && !shaMatched {
					return false
				}

			case "UPDATE_VERIFIED_PREFIXES":
				if !s.datOK {
					return false
				}
				var prefixes []netip.Prefix
				if prop, ok := action["proposed_record"].(map[string]any); ok && prop != nil {
					ps, ok := extractPrefixesFromFields(prop, "prefix", "cidr", "prefixes", "cidrs")
					if !ok {
						return false
					}
					prefixes = ps
				}
				if len(prefixes) > 0 {
					sp, ok := prefixesToSpace(prefixes)
					if !ok {
						return false
					}
					if isExclusionTarget(targetBase) {
						if !s.ruSpace.Intersect(sp).IsEmpty() {
							return false
						}
					} else {
						if !sp.Subtract(s.ruSpace).IsEmpty() {
							return false
						}
					}
					if shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase); shaChecked && !shaMatched {
						return false
					}
				} else {
					if !s.manifestOK {
						return false
					}
					shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase)
					if !shaChecked || !shaMatched {
						return false
					}
				}

			case "RENEW_REVIEW_DATE":
				if !s.manifestOK {
					return false
				}
				effectiveManifest := publishedManifest
				if effectiveManifest == nil {
					effectiveManifest = s.releaseManifestMap
				}
				if !IsMergePublished(researchText(batch["merge_sha"]), effectiveManifest, true, isAncestor) {
					return false
				}
				if shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase); shaChecked && !shaMatched {
					return false
				}

			default:
				if !s.datOK || !s.manifestOK {
					return false
				}
				shaChecked, shaMatched := s.verifyTargetFileSHA(targetBase)
				if !shaChecked || !shaMatched {
					return false
				}
			}
		}
		return true
	}
}
