package pr

import (
	"path/filepath"
	"strings"
	"time"
)

// AutoMergeTier classifies how a maintenance or admission action type may be handled.
type AutoMergeTier string

const (
	TierAutoMerge       AutoMergeTier = "AUTO_MERGE"
	TierAutoInvestigate AutoMergeTier = "AUTO_INVESTIGATE"
	TierEvidencePrep    AutoMergeTier = "EVIDENCE_PREP"
	TierOwnerApproval   AutoMergeTier = "OWNER_APPROVAL_REQUIRED"
)

// AutoMergeDecision captures the policy verdict for a single action record.
type AutoMergeDecision struct {
	ActionType string        `json:"action_type"`
	Tier       AutoMergeTier `json:"tier"`
	AutoMerge  bool          `json:"auto_merge"`
	Reason     string        `json:"reason"`
}

var mandatoryHardExclusionKeywords = []string{
	"weaken_global_guard",
	"disable_global_guard",
	"allow_as714",
	"remove_as714",
	"weaken_telegram",
	"weaken_private",
	"disable_hard_policy_gate",
	"disable_unobserved_ipv6_guard",
	"mandatory_hard_exclusion",
}

func actionTargetBase(action map[string]any) string {
	raw := strings.TrimSpace(researchText(action["target_file"]))
	if raw == "" {
		return ""
	}
	return filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
}

// IsMandatoryHardExclusionAction reports whether an action touches immutable
// mandatory hard exclusion registries or attempts to weaken hard guards.
func IsMandatoryHardExclusionAction(action map[string]any) bool {
	if action == nil {
		return false
	}
	base := actionTargetBase(action)
	kind := strings.TrimSpace(researchText(action["action_type"]))
	if base != "" && planningImmutableFiles[base] {
		return true
	}
	if base == telegramPlanFile && kind != "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
		return true
	}
	if action["mandatory_hard_exclusion"] == true || action["touches_mandatory_exclusions"] == true {
		return true
	}
	reason := strings.ToLower(researchText(action["reason"]))
	for _, kw := range mandatoryHardExclusionKeywords {
		if strings.Contains(reason, kw) {
			return true
		}
	}
	return false
}

func actionCheckString(action map[string]any, key string) string {
	checks, ok := action["mandatory_check_results"].(map[string]any)
	if !ok || checks == nil {
		return ""
	}
	return strings.TrimSpace(researchText(checks[key]))
}

func isZeroLostCoverage(action map[string]any) bool {
	checks, ok := action["mandatory_check_results"].(map[string]any)
	if !ok || checks == nil {
		return true
	}
	val, exists := checks["protected_coverage_lost"]
	if !exists || val == nil {
		return true
	}
	switch v := val.(type) {
	case bool:
		return !v
	case string:
		s := strings.TrimSpace(v)
		return s == "" || s == "0" || strings.EqualFold(s, "false")
	case int:
		return v == 0
	case int64:
		return v == 0
	case float64:
		return v == 0
	default:
		return false
	}
}

func isCorrectiveGlobalGuardRemoval(action map[string]any) bool {
	if researchText(action["action_type"]) != "REMOVE_STALE_RULE" {
		return false
	}
	reason := researchText(action["reason"])
	if researchText(action["source"]) != "findings" || !strings.Contains(reason, "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP") {
		return false
	}
	target := actionTargetBase(action)
	return target == companyPlanFile || target == policyPlanFile || target == overlayPlanFile
}

func isZeroDeltaOverrideRemoval(action map[string]any) bool {
	target := actionTargetBase(action)
	if target != planningStaticFile && target != planningRetentionFile {
		return false
	}
	if action["requires_fixed_input_comparison"] != true {
		return false
	}
	if actionCheckString(action, "fixed_input_comparison") != "PASS" {
		return false
	}
	if actionCheckString(action, "coverage_delta") != "ZERO" {
		return false
	}
	if target == planningStaticFile && actionCheckString(action, "bgp_loss_resilient") != "PASS" {
		return false
	}
	return true
}

func isAllowedVerifiedPrefixTarget(target string) bool {
	if target == "" || planningImmutableFiles[target] {
		return false
	}
	switch target {
	case companyPlanFile, companyTXTPlanFile, policyPlanFile, overlayPlanFile, planningStaticFile:
		return false
	default:
		return planningCoverageFiles[target]
	}
}

// EvaluateActionAutoMergePolicy evaluates the centralized auto-merge matrix
// for all 11 maintenance/admission action types while strictly forbidding
// automatic merging for mandatory hard exclusions.
func EvaluateActionAutoMergePolicy(action map[string]any, pipeline string, now time.Time) AutoMergeDecision {
	kind := strings.TrimSpace(researchText(action["action_type"]))
	dec := AutoMergeDecision{
		ActionType: kind,
		Tier:       TierOwnerApproval,
		AutoMerge:  false,
	}

	if IsMandatoryHardExclusionAction(action) {
		dec.Tier = TierOwnerApproval
		dec.AutoMerge = false
		dec.Reason = "mandatory_hard_exclusions_require_owner_approval"
		return dec
	}

	if !planningActionTypes[kind] {
		dec.Tier = TierOwnerApproval
		dec.AutoMerge = false
		dec.Reason = "unsupported_action_type"
		return dec
	}

	target := actionTargetBase(action)
	switch kind {
	case "RENEW_REVIEW_DATE":
		dec.Tier = TierAutoMerge
		if pipeline != "maintenance" {
			dec.Reason = "renewal_requires_maintenance_pipeline"
			return dec
		}
		if target == companyPlanFile || target == companyTXTPlanFile || target == policyPlanFile {
			dec.Reason = "renewal_disallowed_for_company_or_policy_registry"
			return dec
		}
		dec.AutoMerge = true
		dec.Reason = "verified_review_date_renewal"
		return dec

	case "SYNC_TELEGRAM_OFFICIAL_CIDRS":
		dec.Tier = TierAutoMerge
		if err := validateTelegramSyncAction(action, now); err != nil {
			dec.Reason = "telegram_sync_validation_failed:" + err.Error()
			return dec
		}
		dec.AutoMerge = true
		dec.Reason = "validated_official_telegram_cidr_sync"
		return dec

	case "ADD_ASN":
		if pipeline != "admission" {
			dec.Tier = TierOwnerApproval
			dec.Reason = "add_asn_forbidden_in_maintenance_pr"
			return dec
		}
		class := strings.TrimSpace(researchText(action["recommended_class"]))
		switch class {
		case "LOCAL_CLOUD":
			dec.Tier = TierEvidencePrep
			dec.Reason = "local_cloud_requires_evidence_prep_and_review"
		case "CORE_CORPORATE":
			dec.Tier = TierAutoMerge
			if strings.TrimSpace(researchText(action["false_direct_risk"])) == "LOW" {
				dec.AutoMerge = true
				dec.Reason = "low_risk_core_corporate_admission"
			} else {
				dec.Reason = "core_corporate_risk_not_low"
			}
		case "SHARED_INFRA":
			dec.Tier = TierAutoMerge
			dec.AutoMerge = true
			dec.Reason = "shared_infra_classification_admission"
		default:
			dec.Tier = TierOwnerApproval
			dec.Reason = "unsupported_admission_class"
		}
		return dec

	case "REMOVE_STALE_RULE":
		if isCorrectiveGlobalGuardRemoval(action) {
			dec.Tier = TierAutoMerge
			dec.AutoMerge = true
			dec.Reason = "corrective_global_guard_overlap_removal"
			return dec
		}
		if isZeroDeltaOverrideRemoval(action) {
			dec.Tier = TierAutoMerge
			dec.AutoMerge = true
			dec.Reason = "zero_delta_redundant_override_removal"
			return dec
		}
		dec.Tier = TierAutoInvestigate
		dec.Reason = "removal_requires_zero_delta_or_corrective_proof"
		return dec

	case "ADJUST_STATIC_OVERRIDE":
		if isZeroDeltaOverrideRemoval(action) && target == planningStaticFile {
			dec.Tier = TierAutoMerge
			dec.AutoMerge = true
			dec.Reason = "zero_delta_static_override_adjustment"
			return dec
		}
		dec.Tier = TierAutoInvestigate
		dec.Reason = "static_override_adjustment_requires_zero_delta_proof"
		return dec

	case "UPDATE_VERIFIED_PREFIXES":
		if isAllowedVerifiedPrefixTarget(target) &&
			actionCheckString(action, "coverage_delta_verified") == "PASS" &&
			actionCheckString(action, "fixed_input_comparison") == "PASS" &&
			isZeroLostCoverage(action) {
			dec.Tier = TierAutoMerge
			dec.AutoMerge = true
			dec.Reason = "verified_prefix_update_with_coverage_delta_check"
			return dec
		}
		dec.Tier = TierAutoInvestigate
		dec.Reason = "verified_prefix_update_requires_coverage_delta_check"
		return dec

	case "UPDATE_CORPORATE_GROUP":
		dec.Tier = TierAutoInvestigate
		dec.Reason = "asn_owner_change_requires_investigation_no_automerge"
		return dec

	case "RECLASSIFY_POLICY_CLASS":
		dec.Tier = TierAutoInvestigate
		dec.Reason = "policy_class_risk_change_no_automerge"
		return dec

	case "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD":
		dec.Tier = TierEvidencePrep
		dec.Reason = "local_cloud_evidence_prep_only"
		return dec

	case "UPDATE_OVERLAY_EXCLUSIONS":
		dec.Tier = TierEvidencePrep
		dec.Reason = "service_overlay_evidence_prep_only"
		return dec

	default:
		dec.Tier = TierOwnerApproval
		dec.Reason = "unsupported_action_type"
		return dec
	}
}
