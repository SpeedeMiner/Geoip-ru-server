package policy

import (
	"encoding/json"
	"fmt"
	"maps"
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
