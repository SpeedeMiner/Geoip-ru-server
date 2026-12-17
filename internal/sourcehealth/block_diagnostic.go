package sourcehealth

import (
	"encoding/json"
	"regexp"
	"strings"
)

const blockDiagnosticField = "block_diagnostic_state"

var diagnosticRefPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var diagnosticTagPattern = regexp.MustCompile(`^(geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(0|[1-9][0-9]{0,5}))$`)

// blockDiagnosticState is a reference to historical evidence, not a current
// health verdict. Core does not read or compare the referenced advisory files.
type blockDiagnosticState struct {
	Release     string `json:"historical_release_sha"`
	Tag         string `json:"historical_snapshot"`
	PolicySHA   string `json:"historical_policy_sha256"`
	ObservedSHA string `json:"last_observed_sha256,omitempty"`
	HealthySHA  string `json:"last_healthy_sha256,omitempty"`
	HealthyTag  string `json:"last_healthy_snapshot,omitempty"`
}

func (s blockDiagnosticState) validAnchor() bool {
	return diagnosticRefPattern.MatchString(s.Release) && diagnosticTagPattern.MatchString(s.Tag) &&
		sha256Pattern.MatchString(s.PolicySHA)
}

func (s blockDiagnosticState) validBaseline() bool {
	return sha256Pattern.MatchString(s.ObservedSHA) && sha256Pattern.MatchString(s.HealthySHA) &&
		diagnosticTagPattern.MatchString(s.HealthyTag)
}

// The predecessor policy is already authenticated against its release manifest
// by Run. Missing/malformed diagnostic metadata is unavailable, never a Core
// routing failure or evidence of recovery. Repeated Core runs retain the
// historical identity, without assigning it a new observation or healthy tag.
func carryBlockDiagnosticState(previousCore bool, doc map[string]json.RawMessage, ref, tag, policySHA string) blockDiagnosticState {
	var state blockDiagnosticState
	if previousCore {
		if json.Unmarshal(doc[blockDiagnosticField], &state) != nil || !state.validAnchor() {
			return blockDiagnosticState{}
		}
	} else {
		state = blockDiagnosticState{Release: ref, Tag: tag, PolicySHA: policySHA}
		if !state.validAnchor() {
			return blockDiagnosticState{}
		}
		var prior struct {
			Contract  string `json:"contract"`
			Advisory  string `json:"advisory_status"`
			Baselines map[string]struct {
				ObservedSHA string `json:"last_observed_sha256"`
				HealthySHA  string `json:"last_healthy_sha256"`
				HealthyTag  string `json:"last_healthy_snapshot"`
			} `json:"advisory_baselines"`
		}
		if json.Unmarshal(doc["source_health"], &prior) == nil && prior.Contract == "F-043-v2" {
			baseline := prior.Baselines[hostSource]
			switch prior.Advisory {
			case "PASS":
				if baseline.ObservedSHA == baseline.HealthySHA && baseline.HealthyTag == tag {
					state.ObservedSHA, state.HealthySHA, state.HealthyTag = baseline.ObservedSHA, baseline.HealthySHA, baseline.HealthyTag
				}
			case "DEGRADED":
				state.ObservedSHA, state.HealthySHA, state.HealthyTag = baseline.ObservedSHA, baseline.HealthySHA, baseline.HealthyTag
			}
		}
	}
	if !state.validBaseline() {
		state.ObservedSHA, state.HealthySHA, state.HealthyTag = "", "", ""
	}
	return state
}

// The diagnostic reference is separate from source_health and its verdict.
// Check mode must not accept a substituted reference in a finalized policy.
func bindBlockDiagnosticState(mode string, doc map[string]json.RawMessage, state blockDiagnosticState) error {
	raw, exists := doc[blockDiagnosticField]
	if mode == "check" {
		if !state.validAnchor() && !exists {
			return nil
		}
		var actual blockDiagnosticState
		if !state.validAnchor() || !exists || json.Unmarshal(raw, &actual) != nil || actual != state {
			return failure("SOURCE_HEALTH_MISMATCH", blockDiagnosticField)
		}
		// Also reject unknown or differently spelled fields.
		expected, _ := json.Marshal(state)
		var actualFields, expectedFields map[string]json.RawMessage
		if json.Unmarshal(raw, &actualFields) != nil || json.Unmarshal(expected, &expectedFields) != nil ||
			len(actualFields) != len(expectedFields) {
			return failure("SOURCE_HEALTH_MISMATCH", blockDiagnosticField)
		}
		for name, value := range expectedFields {
			if strings.TrimSpace(string(actualFields[name])) != string(value) {
				return failure("SOURCE_HEALTH_MISMATCH", blockDiagnosticField)
			}
		}
		return nil
	}
	if exists {
		return failure("SOURCE_HEALTH_MISMATCH", blockDiagnosticField)
	}
	if state.validAnchor() {
		doc[blockDiagnosticField], _ = json.Marshal(state)
	}
	return nil
}
