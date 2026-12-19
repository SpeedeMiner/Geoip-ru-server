package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// CoreGuardEvidence records the decision-plane stages without reading advisory files.
type CoreGuardEvidence struct {
	Stages        map[string]ipset.Space
	EligibleBYOIP ipset.Space
	P11Status     string
}

func coreGuardEvidence(inputs policyInputs, stages map[string]ipset.Space) CoreGuardEvidence {
	status := "APPLIED"
	if inputs["ipv6-ris"].empty() {
		status = "SKIPPED"
	}
	return CoreGuardEvidence{
		Stages:        stages,
		EligibleBYOIP: inputs["corporate-byoip"].toIPSetSpace().Subtract(stages["P01"]).Subtract(stages["P08"]).Subtract(stages["P09"]),
		P11Status:     status,
	}
}

// GuardEvidence describes the already computed historical policy.
func (res *BuildResult) GuardEvidence() CoreGuardEvidence {
	return coreGuardEvidence(res.inputs, res.Stages)
}

// ProtectedEligible returns the exact eligible coverage of each protected class
// after the same PRIVATE, effective hard and admission masks as the build.
func (res *BuildResult) ProtectedEligible() map[string]ipset.Space {
	out := make(map[string]ipset.Space)
	for _, name := range []string{"regional-origins", "regional-resources", "core-company", "corporate-byoip", "local-cloud", "reviewed-operator", "service-overlay"} {
		out[name] = res.inputs[name].toIPSetSpace().Subtract(res.Stages["P01"]).Subtract(res.Stages["P08"]).Subtract(res.Stages["P09"])
		if name == "regional-resources" {
			out[name] = out[name].Subtract(res.Stages["P10"]).Subtract(res.Stages["P11"])
		}
	}
	return out
}

// RecomputeCoreShadowPolicy runs the native policy again using the input binding
// of a strict historical build. The caller must first verify that build's replay,
// then supply its isolated, verified Core PRIVATE input. This diagnostic does not
// invoke the historical replay verifier or the compatibility advisory reports.
func (res *BuildResult) RecomputeCoreShadowPolicy(privatePath string, normalizedPrivate ipset.Space) (*BuildResult, error) {
	snapshot := res.Snapshot
	snapshot.Files = maps.Clone(snapshot.Files)
	privateInput, ok := snapshot.Files["loyalsoldier-private"]
	if !ok || privatePath == "" {
		return nil, fmt.Errorf("missing bound Core PRIVATE input")
	}
	privateInput.Path = privatePath
	snapshot.Files["loyalsoldier-private"] = privateInput
	inputs, _, err := preparePolicySnapshot(snapshot)
	if err != nil {
		return nil, fmt.Errorf("prepare Core shadow policy: %w", err)
	}
	added, removed := inputs["private"].toIPSetSpace().Diff(normalizedPrivate)
	if !added.IsEmpty() || !removed.IsEmpty() {
		return nil, fmt.Errorf("Core normalized PRIVATE differs from bound policy PRIVATE")
	}
	var disabled map[string]bool
	if inputs["ipv6-ris"].empty() {
		disabled = map[string]bool{"unobserved-ipv6-guard": true}
	}
	result, err := computeAuthoritativePolicy(inputs, disabled)
	if err != nil {
		return nil, err
	}
	checks, stages, summaries, err := verifyBuildSelfChecks(inputs, result.stages)
	if err != nil {
		return nil, err
	}
	// Materialize a candidate from the recomputed stages, not from the
	// historical output. HOLD remains the report of the same bound inputs.
	normSnap := Snapshot{AsOf: snapshot.AsOf, Files: make(map[string]InputFile, len(snapshot.Files))}
	for k, v := range snapshot.Files {
		normSnap.Files[k] = InputFile{Path: filepath.ToSlash(v.Path), SHA256: v.SHA256}
	}
	rawSnap, err := json.Marshal(normSnap)
	if err != nil {
		return nil, err
	}
	return &BuildResult{
		Profile:            res.Profile,
		AsOf:               res.AsOf,
		Snapshot:           snapshot,
		SnapshotSHA256:     sha256HexBytes(append(rawSnap, '\n')),
		RU:                 stages["P12"],
		PRIVATE:            stages["P01"],
		EffectiveBlocked:   stages["P08"],
		AdmissionMask:      stages["P09"],
		GlobalGuardMask:    stages["P10"],
		UnobservedIPv6Mask: stages["P11"],
		PreGuardRU:         stages["P05"].Union(stages["P07"]).Subtract(stages["P01"]).Subtract(stages["P08"]).Subtract(stages["P09"]),
		Stages:             stages,
		StageSummaries:     summaries,
		SelfChecks:         checks,
		HoldReport:         res.HoldReport,
		inputs:             inputs,
		rawStages:          result.stages,
	}, nil
}

// CoreGuardMasks is reconstructed from authoritative evidence and the pre-guard
// set, independently of the candidate's declared P10/P11 masks.
type CoreGuardMasks struct {
	P10       ipset.Space
	P11       ipset.Space
	P11Status string
}

// CoreGuardMaskSHA256 returns the canonical manifest mask digest.
func CoreGuardMaskSHA256(space ipset.Space) string {
	return maskCIDRsSHA256(space)
}

// ReconstructCoreGuardMasks re-reads the bound snapshot and applies the guard
// algebra to the pre-guard RU. The verified HOLD set is not an exemption.
func ReconstructCoreGuardMasks(snapshot Snapshot, preGuard ipset.Space) (CoreGuardMasks, error) {
	return ReconstructCoreGuardMasksProfile(snapshot, preGuard, false)
}

// ReconstructCoreGuardMasksProfile uses the verified replay's blocked-source profile.
func ReconstructCoreGuardMasksProfile(snapshot Snapshot, preGuard ipset.Space, coreBlocks bool) (CoreGuardMasks, error) {
	if _, ok := snapshot.Files["ris4"]; !ok {
		return CoreGuardMasks{}, fmt.Errorf("Core P10 RIS IPv4 status UNKNOWN")
	}
	if _, ok := snapshot.Files["ris6"]; !ok {
		return CoreGuardMasks{}, fmt.Errorf("Core P10/P11 RIS IPv6 status UNKNOWN")
	}
	inputs, _, err := preparePolicySnapshotProfile(snapshot, coreBlocks)
	if err != nil {
		return CoreGuardMasks{}, err
	}
	return reconstructCoreGuardMasks(inputs, preGuard), nil
}

func reconstructCoreGuardMasks(inputs policyInputs, preGuard ipset.Space) CoreGuardMasks {
	independent := inputs["regional-origins"].union(
		inputs["core-company"], inputs["corporate-byoip"], inputs["local-cloud"],
		inputs["reviewed-operator"], inputs["service-overlay"], inputs["reviewed-cdn"],
		inputs["static-override"])
	p10 := preGuard.Intersect(inputs["global-providers"].toIPSetSpace()).
		Subtract(independent.toIPSetSpace()).Subtract(inputs["global-origin-exceptions"].toIPSetSpace())
	result := CoreGuardMasks{P10: p10, P11Status: "SKIPPED"}
	if !inputs["ipv6-ris"].empty() {
		positive := inputs["ipv6-rir"].union(inputs["ipv6-ipverse"], inputs["ipv6-ris"],
			inputs["ipv6-golden"], independent, inputs["regional-resources"])
		postP10 := preGuard.Subtract(p10)
		var p11 policySpace
		p11[1] = unobservedPolicyIPv6(fromSet128(postP10.V6), positive[1])
		result.P11 = p11.toIPSetSpace()
		result.P11Status = "APPLIED"
	}
	return result
}

// CheckCoreBlockHOLDRecovery is the audit-only bridge from a pinned durable
// state and approval to the real HOLD reader and Authoritative Core evaluator.
// The partial masks below are counterfactual controls, never registry inputs.
func CheckCoreBlockHOLDRecovery(snapshot Snapshot, scope, denial string) error {
	hold, report, err := evaluatePolicyHOLD(snapshot)
	if err != nil {
		return err
	}
	if report == nil {
		return fmt.Errorf("missing HOLD decision for %s", scope)
	}
	if denial != "" {
		if !hold.empty() || len(report.Authorized) != 0 || report.Denied[scope] != denial {
			return fmt.Errorf("expected HOLD denial %q: %+v", denial, report)
		}
		return nil
	}
	prefix, err := netip.ParsePrefix(scope)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 24 || prefix != prefix.Masked() {
		return fmt.Errorf("invalid HOLD audit scope %q", scope)
	}
	target := addPolicyPrefix(policySpace{}, prefix)
	if len(report.Authorized) != 1 || report.Authorized[0] != scope || len(report.Denied) != 0 ||
		!target.subtract(hold).empty() || !hold.subtract(target).empty() {
		return fmt.Errorf("expected exact HOLD authorization for %s: %+v", scope, report)
	}
	mandatory := addPolicyPrefix(policySpace{}, netip.PrefixFrom(prefix.Addr(), 26))
	second := prefix.Addr().As4()
	second[3] += 64
	private := addPolicyPrefix(policySpace{}, netip.PrefixFrom(netip.AddrFrom4(second), 26))
	result, err := computeAuthoritativePolicy(policyInputs{
		"verified-hold": hold, "reviewed-rkn": mandatory, "private": private,
	}, nil)
	if err != nil {
		return err
	}
	want := target.subtract(mandatory, private)
	actual := result.stages["P12"]
	if want.empty() || !want.subtract(actual).empty() || !actual.subtract(want).empty() ||
		!actual.intersect(result.stages["mandatory"]).empty() || !actual.intersect(result.stages["P01"]).empty() {
		return fmt.Errorf("HOLD did not preserve exact partial mandatory/PRIVATE carve for %s", scope)
	}
	return nil
}
