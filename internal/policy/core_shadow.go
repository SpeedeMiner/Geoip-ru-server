package policy

import (
	"fmt"
	"maps"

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

// RecomputeCoreShadowPolicy runs the native policy again using the input binding
// of a strict historical build. The caller must first verify that build's replay,
// then supply its isolated, verified Core PRIVATE input. This diagnostic does not
// invoke the historical replay verifier or the compatibility advisory reports.
func (res *BuildResult) RecomputeCoreShadowPolicy(privatePath string, normalizedPrivate ipset.Space) (CoreGuardEvidence, error) {
	snapshot := res.Snapshot
	snapshot.Files = maps.Clone(snapshot.Files)
	privateInput, ok := snapshot.Files["loyalsoldier-private"]
	if !ok || privatePath == "" {
		return CoreGuardEvidence{}, fmt.Errorf("missing bound Core PRIVATE input")
	}
	privateInput.Path = privatePath
	snapshot.Files["loyalsoldier-private"] = privateInput
	inputs, _, err := preparePolicySnapshot(snapshot)
	if err != nil {
		return CoreGuardEvidence{}, fmt.Errorf("prepare Core shadow policy: %w", err)
	}
	added, removed := inputs["private"].toIPSetSpace().Diff(normalizedPrivate)
	if !added.IsEmpty() || !removed.IsEmpty() {
		return CoreGuardEvidence{}, fmt.Errorf("Core normalized PRIVATE differs from bound policy PRIVATE")
	}
	var disabled map[string]bool
	if inputs["ipv6-ris"].empty() {
		disabled = map[string]bool{"unobserved-ipv6-guard": true}
	}
	result, err := computeAuthoritativePolicy(inputs, disabled)
	if err != nil {
		return CoreGuardEvidence{}, err
	}
	_, stages, _, err := verifyBuildSelfChecks(inputs, result.stages)
	if err != nil {
		return CoreGuardEvidence{}, err
	}
	return coreGuardEvidence(inputs, stages), nil
}
