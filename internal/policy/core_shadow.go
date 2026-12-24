package policy

import (
	"fmt"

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
