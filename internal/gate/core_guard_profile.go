package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const corePipelineContract = "v42-core-v1"

var coreDiscoveryKeys = []string{"hydra_geoip", "w1zardz_direct", "w1zardz_gaming_exclusions"}

// coreGuardProfile dispatches on the explicit overlay contract, never on the
// presence or absence of an advisory file. A new Core overlay must bind the
// normalized Core manifest; the historical contracts retain their input checks.
func coreGuardProfile(man map[string]json.RawMessage, normalizedDir string) (bool, error) {
	var profile, contract string
	for key, dst := range map[string]*string{"source_profile": &profile, "pipeline_contract": &contract} {
		if raw, ok := man[key]; ok {
			if err := json.Unmarshal(raw, dst); err != nil || *dst == "" {
				return false, fmt.Errorf("invalid manifest %s", key)
			}
		}
	}
	if contract != corePipelineContract && contract != "v42-core-v2" {
		if (profile == "" && contract == "") || (profile == "v42-authoritative-core" && contract == "v42-normalized-v1") {
			return false, nil
		}
		return false, errors.New("unsupported or mixed overlay profile")
	}
	if profile != "v42-authoritative-core" || normalizedDir == "" {
		return false, errors.New("Core overlay requires its bound normalized manifest")
	}
	var schema int
	var digest string
	var inputs map[string]string
	if json.Unmarshal(man["schema"], &schema) != nil || schema != 2 ||
		json.Unmarshal(man["normalized_manifest_sha256"], &digest) != nil ||
		json.Unmarshal(man["input_sha256"], &inputs) != nil || inputs == nil {
		return false, errors.New("invalid Core overlay manifest")
	}
	for _, key := range coreDiscoveryKeys {
		if _, exists := inputs[key]; exists {
			return false, fmt.Errorf("Discovery input in Core overlay: %s", key)
		}
	}
	if _, exists := man["hydra_routing_intent"]; exists {
		return false, errors.New("Hydra attribution in Core overlay")
	}
	if _, exists := man["cdn_direct_admission"]; exists {
		return false, errors.New("legacy CDN admission in Core overlay")
	}
	var guard map[string]json.RawMessage
	if raw, exists := man["global_infrastructure_guard"]; exists {
		if err := json.Unmarshal(raw, &guard); err != nil {
			return false, err
		}
		var mode string
		if json.Unmarshal(guard["mode"], &mode) != nil || mode != "DENY_GEOIP_ONLY" {
			return false, errors.New("mixed Core global guard mode")
		}
		if _, exists := guard["hydra_direct_audit"]; exists {
			return false, errors.New("Hydra attribution in Core global guard")
		}
	}
	var services map[string]json.RawMessage
	if raw, exists := man["service_sources"]; exists {
		if err := json.Unmarshal(raw, &services); err != nil {
			return false, err
		}
		if _, exists := services["w1zardz-service-direct"]; exists {
			return false, errors.New("W1ZARDZ attribution in Core overlay")
		}
	}
	path := filepath.Join(normalizedDir, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var normalized struct {
		Schema  string `json:"schema_version"`
		Profile string `json:"source_profile"`
	}
	if json.Unmarshal(raw, &normalized) != nil || normalized.Schema != contract || normalized.Profile != "core-v42" {
		return false, errors.New("mixed Core normalized profile")
	}
	got, err := shaFileHex(path)
	if err != nil || got != digest {
		return false, errors.New("Core normalized manifest SHA-256 mismatch")
	}
	return true, nil
}
