package planning

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

/*
Fixed coverage is an explicitly isolated, class-aware interval model of the
authoritative policy (P01-P12), not the production builder. Every operand that
a modeled registry controls (core/cloud/overlay classes, BYOIP, CDN, static,
HOLD, regional/IPv6 exclusions, reviewed unreachable) is re-read from the
before/after registry bytes, and the hard (P08), admission (P09), optional
global-guard (P10) and optional IPv6-guard (P11) exclusions are recomputed from
them. Operands owned by other sources enter as explicit fixed lists. Anything
that cannot be recomputed is reported in "unvalidated", never as a PASS.
*/
type planningFixedCoverage struct {
	Origins        map[string][]string `json:"asn_prefixes"`
	OtherDirect    []string            `json:"other_direct"`
	OtherProtected []string            `json:"other_protected"`
	BGPLossDirect  []string            `json:"bgp_loss_direct"`
	// Optional recomputation inputs: nil means "not modeled".
	Antifilter       []string `json:"antifilter_subnet"`
	GlobalProviders  []string `json:"global_providers"`
	GlobalExceptions []string `json:"global_origin_exceptions"`
	IPv6Positive     []string `json:"ipv6_positive"`
	HoldActive       []string `json:"hold_active"`
}

func planningPrefixSpace(values []string) (ipset.Space, error) {
	if values == nil {
		return ipset.Space{}, fmt.Errorf("missing explicit fixed-input prefix list")
	}
	prefixes := []netip.Prefix{}
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p != p.Masked() || p.Bits() == 0 {
			return ipset.Space{}, fmt.Errorf("invalid fixed-input prefix %q", value)
		}
		prefixes = append(prefixes, p)
	}
	return ipset.FromPrefixes(prefixes)
}

func planningOptionalSpace(values []string) (*ipset.Space, error) {
	if values == nil {
		return nil, nil
	}
	space, err := planningPrefixSpace(values)
	return &space, err
}

type planningFixedSpaces struct {
	otherDirect, otherProtected                                 ipset.Space
	antifilter, globalProviders, globalExceptions, ipv6Positive *ipset.Space
	holdActive                                                  *ipset.Space
}

func parsePlanningFixed(fixed *planningFixedCoverage) (planningFixedSpaces, error) {
	var fs planningFixedSpaces
	var err error
	if fs.otherDirect, err = planningPrefixSpace(fixed.OtherDirect); err != nil {
		return fs, err
	}
	if fs.otherProtected, err = planningPrefixSpace(fixed.OtherProtected); err != nil {
		return fs, err
	}
	for _, field := range []struct {
		values []string
		dst    **ipset.Space
	}{{fixed.Antifilter, &fs.antifilter}, {fixed.GlobalProviders, &fs.globalProviders}, {fixed.GlobalExceptions, &fs.globalExceptions}, {fixed.IPv6Positive, &fs.ipv6Positive}, {fixed.HoldActive, &fs.holdActive}} {
		if *field.dst, err = planningOptionalSpace(field.values); err != nil {
			return fs, err
		}
	}
	if fs.globalProviders != nil && fs.globalExceptions == nil {
		return fs, fmt.Errorf("global_providers requires an explicit global_origin_exceptions list")
	}
	return fs, nil
}

type planningOperands struct {
	core, cloud, overlay                      ipset.Space
	byoip, cdn, static, hold, geoRaw, unreach ipset.Space
	absent                                    []string
}

// planningClassSpaces reads the class membership from the policy and overlay
// registries and attaches the fixed origin prefixes of every member ASN.
func planningClassSpaces(contents map[string]string, origins map[string][]string, guards map[uint32]bool) (core, cloud, overlay ipset.Space, err error) {
	for _, target := range []string{policyPlanFile, overlayPlanFile} {
		rows, rerr := planningRowsFromText(target, contents[target])
		if rerr != nil {
			return core, cloud, overlay, rerr
		}
		for id, row := range rows {
			asn, ok := planningASN(row["asn"])
			if !ok {
				return core, cloud, overlay, fmt.Errorf("invalid protected ASN")
			}
			if guards[asn] {
				continue
			}
			isCore := target == policyPlanFile && row["policy_class"] == "CORE_CORPORATE"
			isCloud := target == policyPlanFile && !isCore && strings.Contains(researchText(row["note"]), "LOCAL_CLOUD")
			if target == policyPlanFile && !isCore && !isCloud {
				continue
			}
			space, serr := planningPrefixSpace(origins[id])
			if serr != nil {
				return core, cloud, overlay, fmt.Errorf("missing or invalid fixed origins for %s: %w", id, serr)
			}
			switch {
			case isCore:
				core = core.Union(space)
			case isCloud:
				cloud = cloud.Union(space)
			default:
				if row["excluded_prefixes"] != "-" {
					raw := strings.Split(researchText(row["excluded_prefixes"]), ",")
					for i := range raw {
						raw[i] = strings.TrimSpace(raw[i])
					}
					excluded, xerr := planningPrefixSpace(raw)
					if xerr != nil {
						return core, cloud, overlay, xerr
					}
					space = space.Subtract(excluded)
				}
				overlay = overlay.Union(space)
			}
		}
	}
	return core, cloud, overlay, nil
}

func planningModelOperands(contents map[string]string, fs planningFixedSpaces, origins map[string][]string, masks researchCoverageMasks, guards map[uint32]bool, now time.Time, strict map[string]bool, checkBaseline bool) (planningOperands, error) {
	var op planningOperands
	var err error
	if op.core, op.cloud, op.overlay, err = planningClassSpaces(contents, origins, guards); err != nil {
		return op, err
	}
	var geo ipset.Space
	geoPresent := false
	for _, name := range planningModeledFiles {
		content, ok := contents[name]
		if !ok {
			op.absent = append(op.absent, name)
			continue
		}
		rows, err := planningParseRegistry(name, content, now, strict[name])
		if err != nil {
			return op, err
		}
		space, err := planningRegistryRowsSpace(name, rows)
		if err != nil {
			return op, err
		}
		switch name {
		case planningStaticFile:
			op.static = space
		case planningRetentionFile:
			op.hold = space
			if fs.holdActive != nil {
				op.hold = space.Intersect(*fs.holdActive)
			}
		case planningBYOIPFile:
			op.byoip = space
		case planningCDNFile:
			op.cdn = space
		case planningUnreachFile:
			op.unreach = space
		default:
			geo, geoPresent = geo.Union(space), true
		}
	}
	op.geoRaw = *masks.admission
	if geoPresent {
		if checkBaseline && !geo.Equal(*masks.admission) {
			return op, fmt.Errorf("fixture admission mask does not match the regional/IPv6 exclusion registries")
		}
		op.geoRaw = geo
	}
	return op, nil
}

type planningModelState struct {
	final, protected, protectedRaw, hard, admission, independent ipset.Space
	corporate, cloud                                             ipset.Space
}

// evaluatePlanningModel mirrors computeAuthoritativePolicy's operand algebra.
func evaluatePlanningModel(op planningOperands, fs planningFixedSpaces, masks researchCoverageMasks) (planningModelState, error) {
	var s planningModelState
	corporate := op.core.Union(op.byoip)
	protectedCore := fs.otherProtected.Union(corporate).Union(op.cloud).Union(op.overlay)
	independent := protectedCore.Union(op.cdn).Union(op.static)
	additions := protectedCore.Union(op.cdn).Union(op.hold)
	hard := masks.mandatory.Union(*masks.effective)
	if fs.antifilter != nil {
		hard = hard.Union(fs.antifilter.Subtract(corporate).Subtract(op.cloud))
	}
	geography := op.geoRaw.Subtract(op.cdn).Subtract(corporate)
	admission := geography.Union(op.unreach.Subtract(protectedCore))
	final := fs.otherDirect.Union(op.static).Union(additions).Subtract(*masks.private).Subtract(hard).Subtract(admission)
	if fs.globalProviders != nil {
		final = final.Subtract(final.Intersect(*fs.globalProviders).Subtract(independent).Subtract(*fs.globalExceptions))
	}
	if fs.ipv6Positive != nil {
		positive := fs.ipv6Positive.Union(independent)
		blocks := []netip.Prefix{}
		for _, block := range final.V6.ToCIDRs() {
			one, err := ipset.FromPrefixes([]netip.Prefix{block})
			if err != nil {
				return s, err
			}
			if one.Intersect(positive).IsEmpty() {
				blocks = append(blocks, block)
			}
		}
		mask, err := ipset.FromPrefixes(blocks)
		if err != nil {
			return s, err
		}
		final = final.Subtract(mask)
	}
	s.protectedRaw = fs.otherProtected.Union(op.core).Union(op.byoip).Union(op.cloud).Union(op.overlay)
	s.protected = s.protectedRaw.Subtract(*masks.private).Subtract(hard).Subtract(admission)
	s.final, s.hard, s.admission, s.independent, s.corporate, s.cloud = final, hard, admission, independent, corporate, op.cloud
	if !s.protected.Subtract(final).IsEmpty() {
		return s, fmt.Errorf("protected coverage lost inside one fixed-input state")
	}
	if !final.Intersect(*masks.private).IsEmpty() || !final.Intersect(*masks.mandatory).IsEmpty() {
		return s, fmt.Errorf("PRIVATE or mandatory exclusion precedence violated")
	}
	return s, nil
}

var planningCoverageFiles = func() map[string]bool {
	out := map[string]bool{companyPlanFile: true, companyTXTPlanFile: true, policyPlanFile: true, overlayPlanFile: true, planningRoutingFile: true, planningOperatorFile: true}
	for _, name := range planningModeledFiles {
		out[name] = true
	}
	return out
}()

func planningSpaceDelta(after, before ipset.Space) map[string]any {
	added, removed := after.Diff(before)
	return map[string]any{"added_v4_ips": added.V4.Count(), "added_v6_ips": added.V6.Count(), "removed_v4_ips": removed.V4.Count(), "removed_v6_ips": removed.V6.Count()}
}

func comparePlanningCoverage(before, after map[string]string, actions []map[string]any, guards map[uint32]bool, maskRows map[string][]string, fixed *planningFixedCoverage, now time.Time) (map[string]any, error) {
	// Do not infer a production eligibility change from a registry row alone.
	names := make([]string, 0, len(after))
	for name := range after {
		names = append(names, name)
	}
	sort.Strings(names)
	unsupported, changed := []string{}, map[string]bool{}
	modeledChange := false
	for _, name := range names {
		if before[name] == after[name] {
			continue
		}
		if planningCoverageFiles[name] {
			modeledChange, changed[name] = true, true
		} else {
			unsupported = append(unsupported, name)
		}
	}
	if !modeledChange && len(unsupported) != 0 {
		return map[string]any{"status": "UNVALIDATED", "reason": "registry_not_modeled", "targets": unsupported}, nil
	}
	if fixed == nil {
		return nil, fmt.Errorf("maintenance preview requires explicit fixed_coverage")
	}
	masks, err := planningFixtureMasks(maskRows)
	if err != nil {
		return nil, err
	}
	fs, err := parsePlanningFixed(fixed)
	if err != nil {
		return nil, err
	}
	beforeOp, err := planningModelOperands(before, fs, fixed.Origins, masks, guards, now, nil, true)
	if err != nil {
		return nil, err
	}
	beforeState, err := evaluatePlanningModel(beforeOp, fs, masks)
	if err != nil {
		return nil, err
	}
	if !beforeState.final.Equal(*masks.ru) {
		return nil, fmt.Errorf("fixed-input baseline does not reproduce fixture RU coverage")
	}
	partialHardOverlap := func(raw ipset.Space) bool {
		return !raw.Intersect(*masks.mandatory).IsEmpty() && !raw.Subtract(masks.private.Union(*masks.mandatory)).Intersect(beforeState.protectedRaw).IsEmpty()
	}
	for _, action := range actions {
		if action["action_type"] != "REMOVE_STALE_RULE" {
			continue
		}
		target := researchText(action["target_file"])
		orig, _ := action["original_record"].(map[string]any)
		switch target {
		case companyPlanFile, policyPlanFile, overlayPlanFile:
			// A mandatory partial overlap never authorizes removing the whole ASN.
			asn, ok := planningASN(orig["asn"])
			if !ok {
				return nil, fmt.Errorf("missing ASN for removal")
			}
			if guards[asn] {
				continue
			}
			id := fmt.Sprintf("AS%d", asn)
			raw, err := planningPrefixSpace(fixed.Origins[id])
			if err != nil {
				return nil, err
			}
			if partialHardOverlap(raw) {
				return nil, fmt.Errorf("partial hard overlap requires interval correction, not whole-ASN removal: %s", id)
			}
		case planningBYOIPFile:
			raw, err := planningPrefixSpace([]string{researchText(orig["prefix"])})
			if err != nil {
				return nil, err
			}
			if partialHardOverlap(raw) {
				return nil, fmt.Errorf("partial hard overlap requires interval correction, not whole-prefix removal: %s", researchText(orig["prefix"]))
			}
		}
	}
	afterOp, err := planningModelOperands(after, fs, fixed.Origins, masks, guards, now, changed, false)
	if err != nil {
		return nil, err
	}
	afterState, err := evaluatePlanningModel(afterOp, fs, masks)
	if err != nil {
		return nil, err
	}
	for _, action := range actions {
		if action["action_type"] != "REMOVE_STALE_RULE" || action["target_file"] != planningStaticFile {
			continue
		}
		withoutBGP, err := planningPrefixSpace(fixed.BGPLossDirect)
		if err != nil {
			return nil, err
		}
		orig, _ := action["original_record"].(map[string]any)
		removed, err := planningPrefixSpace([]string{researchText(orig["cidr"])})
		if err != nil {
			return nil, err
		}
		denied := masks.private.Union(afterState.hard).Union(afterState.admission)
		if !removed.Subtract(denied).Subtract(withoutBGP.Union(afterOp.static)).IsEmpty() {
			return nil, fmt.Errorf("fixed-input BGP-loss resilience not demonstrated")
		}
	}
	added, removed := afterState.final.Diff(beforeState.final)
	lost := beforeState.protected.Subtract(afterState.final)
	if !added.IsEmpty() || !lost.IsEmpty() {
		return nil, fmt.Errorf("unsupported DIRECT expansion or loss of protected fixture coverage (added v4/v6=%s/%s; lost v4/v6=%s/%s)", added.V4.Count(), added.V6.Count(), lost.V4.Count(), lost.V6.Count())
	}

	unvalidated := []map[string]any{}
	for _, name := range names {
		if !changed[name] {
			continue
		}
		items, err := planningRegistryUnvalidated(name, before[name], after[name], now)
		if err != nil {
			return nil, err
		}
		unvalidated = append(unvalidated, items...)
	}
	if changed[planningRetentionFile] && fs.holdActive == nil {
		unvalidated = append(unvalidated, map[string]any{"target": planningRetentionFile, "reason": "hold_policy_activity_not_modeled"})
	}
	if fs.antifilter == nil && (!beforeState.corporate.Equal(afterState.corporate) || !beforeState.cloud.Equal(afterState.cloud)) {
		unvalidated = append(unvalidated, map[string]any{"target": "*", "reason": "class_dependent_hard_exclusions_not_recomputed"})
	}
	if growth := afterState.independent.Subtract(beforeState.independent); !growth.IsEmpty() {
		if fs.globalProviders == nil {
			unvalidated = append(unvalidated, map[string]any{"target": "*", "reason": "global_guard_not_recomputed"})
		}
		if fs.ipv6Positive == nil && !growth.V6.IsEmpty() {
			unvalidated = append(unvalidated, map[string]any{"target": "*", "reason": "unobserved_ipv6_guard_not_recomputed"})
		}
	}
	for _, name := range unsupported {
		unvalidated = append(unvalidated, map[string]any{"target": name, "reason": "registry_not_modeled"})
	}
	checks := []map[string]any{}
	for _, action := range actions {
		target := researchText(action["target_file"])
		status := "PASS"
		for _, item := range unvalidated {
			if item["target"] == target || item["target"] == "*" {
				status = "UNVALIDATED"
			}
		}
		claimed, _ := action["mandatory_check_results"].(map[string]any)
		checks = append(checks, map[string]any{"action_id": action["action_id"], "action_type": action["action_type"], "target_file": target, "status": status, "recomputed": true, "claimed_checks": claimed})
	}
	result := map[string]any{
		"status": "FIXTURE_INTERVAL_CHECK", "production_parity": false, "class_aware": true,
		"added_v4_ips": added.V4.Count(), "added_v6_ips": added.V6.Count(),
		"removed_v4_ips": removed.V4.Count(), "removed_v6_ips": removed.V6.Count(),
		"protected_lost_v4_ips": lost.V4.Count(), "protected_lost_v6_ips": lost.V6.Count(),
		"hard_exclusion_delta": planningSpaceDelta(afterState.hard, beforeState.hard), "admission_exclusion_delta": planningSpaceDelta(afterState.admission, beforeState.admission),
		"recomputed":    map[string]any{"admission_exclusions": true, "hard_exclusions": fs.antifilter != nil, "global_guard": fs.globalProviders != nil, "unobserved_ipv6_guard": fs.ipv6Positive != nil, "hold_activity": fs.holdActive != nil},
		"action_checks": checks, "unvalidated": unvalidated, "registries_absent": beforeOp.absent,
		"validation_scope": "structural registry rules and fixture address space; production global-route and evidence-content checks stay in the policy readers and CI",
	}
	if len(unvalidated) != 0 {
		result["status"] = "UNVALIDATED"
		if len(unsupported) != 0 {
			result["reason"], result["targets"] = "registry_not_modeled", unsupported
		}
	}
	return result, nil
}

// compareAdmissionCoverage recomputes the class-aware state after the in-memory
// admission append. Admission may add only the admitted ASNs' own origin space.
func compareAdmissionCoverage(before, after map[string]string, entries []map[string]any, guards map[uint32]bool, maskRows map[string][]string, fixed *planningFixedCoverage, now time.Time) (map[string]any, error) {
	if fixed == nil {
		return map[string]any{"status": "UNVALIDATED", "reason": "fixed_coverage_not_supplied"}, nil
	}
	masks, err := planningFixtureMasks(maskRows)
	if err != nil {
		return nil, err
	}
	fs, err := parsePlanningFixed(fixed)
	if err != nil {
		return nil, err
	}
	origins := map[string][]string{}
	for id, values := range fixed.Origins {
		origins[id] = values
	}
	var admitted ipset.Space
	for _, entry := range entries {
		asn, _ := planningASN(entry["asn"])
		v4, err4 := planningDecode[[]string](entry["active_ipv4_prefixes"])
		v6, err6 := planningDecode[[]string](entry["active_ipv6_prefixes"])
		if err4 != nil || err6 != nil {
			return nil, fmt.Errorf("invalid admitted origin prefixes")
		}
		values := append(append([]string{}, v4...), v6...)
		space, err := planningPrefixSpace(values)
		if err != nil {
			return nil, err
		}
		origins[fmt.Sprintf("AS%d", asn)] = values
		admitted = admitted.Union(space)
	}
	beforeOp, err := planningModelOperands(before, fs, fixed.Origins, masks, guards, now, nil, true)
	if err != nil {
		return nil, err
	}
	beforeState, err := evaluatePlanningModel(beforeOp, fs, masks)
	if err != nil {
		return nil, err
	}
	if !beforeState.final.Equal(*masks.ru) {
		return nil, fmt.Errorf("fixed-input baseline does not reproduce fixture RU coverage")
	}
	afterOp, err := planningModelOperands(after, fs, origins, masks, guards, now, nil, false)
	if err != nil {
		return nil, err
	}
	afterState, err := evaluatePlanningModel(afterOp, fs, masks)
	if err != nil {
		return nil, err
	}
	added, removed := afterState.final.Diff(beforeState.final)
	if !added.Subtract(admitted).IsEmpty() || !removed.IsEmpty() || !beforeState.protected.Subtract(afterState.final).IsEmpty() {
		return nil, fmt.Errorf("admission changes DIRECT coverage outside the admitted origins or loses protected coverage")
	}
	return map[string]any{
		"status": "FIXTURE_INTERVAL_CHECK", "production_parity": false, "class_aware": true,
		"added_v4_ips": added.V4.Count(), "added_v6_ips": added.V6.Count(), "removed_v4_ips": removed.V4.Count(), "removed_v6_ips": removed.V6.Count(),
		"hard_exclusion_delta": planningSpaceDelta(afterState.hard, beforeState.hard), "admission_exclusion_delta": planningSpaceDelta(afterState.admission, beforeState.admission),
		"recomputed": map[string]any{"admission_exclusions": true, "hard_exclusions": fs.antifilter != nil, "global_guard": fs.globalProviders != nil, "unobserved_ipv6_guard": fs.ipv6Positive != nil},
	}, nil
}
