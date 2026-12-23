package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const corePipelineContract = "v42-core-v2"

var coreOverlayKeys = map[string]bool{
	"base_v37_address_space": true, "block_diagnostic_state": true, "blocked": true, "core_blocks": true,
	"corporate_company_asn_prefixes": true, "corporate_core_prefixes": true,
	"corporate_priority_conflicts": true, "diagnostic_sources": true,
	"final_v41_address_space": true, "generated_at": true,
	"global_infrastructure_guard": true, "input_provenance_sha256": true,
	"input_sha256": true, "normalized_manifest_sha256": true,
	"output_bytes": true, "output_sha256": true, "pipeline_contract": true,
	"pre_overlay_sha256": true, "predecessor_release_sha": true, "regional_admission_exclusions": true,
	"regional_origin_prefixes": true, "review_as_of": true,
	"reviewed_ipv6_admission_exclusions": true, "reviewed_reachable_cdn": true,
	"reviewed_unreachable": true, "safety": true, "schema": true,
	"service_sources": true, "shared_infra_admission": true,
	"shared_infrastructure_prefixes": true, "source_health": true, "source_profile": true,
	"telegram_official": true, "temporary_hold": true, "temporary_release_retention": true,
	"unobserved_non_regional_ipv6_guard": true, "verified_service_overlay": true,
}

var coreOverlayInputs = map[string]bool{
	"blocked_exact_and_legacy": true, "blocked_resolver_only": true,
	"corporate_asn_policy": true, "corporate_company_asn_origin_prefixes": true,
	"corporate_core_prefixes": true, "regional_admission_exclusions": true,
	"regional_origin_prefixes": true, "regional_rir_inventory": true,
	"reviewed_corporate_byoip": true, "reviewed_ipv6_admission_exclusions": true,
	"reviewed_operator_prefixes": true, "reviewed_reachable_cdn": true,
	"reviewed_unreachable": true, "routing_fixtures": true,
	"shared_infrastructure_prefixes": true, "v37_blocked_base": true,
	"verified_service_overlay": true,
}

// coreGuardProfile dispatches on the explicit overlay contract, never on the
// presence or absence of an advisory file. A new Core overlay must bind the
// normalized Core manifest.
func coreGuardProfile(man map[string]json.RawMessage, normalizedDir string) (bool, error) {
	return coreGuardProfileWithReader(man, normalizedDir, os.ReadFile)
}

func coreGuardProfileWithReader(man map[string]json.RawMessage, normalizedDir string, readFile func(string) ([]byte, error)) (bool, error) {
	var profile, contract string
	for key, dst := range map[string]*string{"source_profile": &profile, "pipeline_contract": &contract} {
		if raw, ok := man[key]; ok {
			if err := json.Unmarshal(raw, dst); err != nil || *dst == "" {
				return false, fmt.Errorf("invalid manifest %s", key)
			}
		}
	}
	if contract != corePipelineContract {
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
	for key := range man {
		if !coreOverlayKeys[key] {
			return false, fmt.Errorf("unknown Core overlay field: %s", key)
		}
	}
	for key := range inputs {
		if !coreOverlayInputs[key] {
			return false, fmt.Errorf("unknown Core overlay input: %s", key)
		}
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
		for key := range guard {
			switch key {
			case "schema", "mode", "registry_sha256", "ipverse_sha256", "ris_inputs_sha256", "mask_sha256", "ris_sources", "removed_addresses", "removed_cidrs":
			default:
				return false, fmt.Errorf("unknown Core global guard field: %s", key)
			}
		}
	}
	var services map[string]json.RawMessage
	if raw, exists := man["service_sources"]; exists {
		if err := json.Unmarshal(raw, &services); err != nil {
			return false, err
		}
		for key := range services {
			if key != "verified-service-overlay" {
				return false, fmt.Errorf("unknown Core service source: %s", key)
			}
		}
	}
	path := filepath.Join(normalizedDir, "manifest.json")
	raw, err := readFile(path)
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
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return false, errors.New("Core normalized manifest SHA-256 mismatch")
	}
	return true, nil
}
