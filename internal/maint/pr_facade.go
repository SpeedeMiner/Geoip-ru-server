package maint

import (
	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
	"time"
)

const (
	ManagedAdmissionBranch    = maintpr.ManagedAdmissionBranch
	ManagedMaintenanceBranch  = maintpr.ManagedMaintenanceBranch
	DefaultMaxPRRetries       = maintpr.DefaultMaxPRRetries
	HardMaxPRRetries          = maintpr.HardMaxPRRetries
	DefaultMaxEvidenceAgeDays = maintpr.DefaultMaxEvidenceAgeDays
	DefaultClosedPRCooldown   = maintpr.DefaultClosedPRCooldown
)

var RequiredPRChecks = maintpr.RequiredPRChecks
var AllowedManagedPRAuthors = maintpr.AllowedManagedPRAuthors

type PRAPIErrorClass = maintpr.PRAPIErrorClass
type PRAPIError = maintpr.PRAPIError
type PRCheckRun = maintpr.PRCheckRun
type ManagedPR = maintpr.ManagedPR
type PRCheckEvaluation = maintpr.PRCheckEvaluation
type TokenPreflightResult = maintpr.TokenPreflightResult
type CreatePRRequest = maintpr.CreatePRRequest
type UpdatePRRequest = maintpr.UpdatePRRequest
type PRTransport = maintpr.PRTransport
type SyncManagedPROptions = maintpr.SyncManagedPROptions
type SyncManagedPRResult = maintpr.SyncManagedPRResult
type InMemoryPRTransport = maintpr.InMemoryPRTransport
type GitHubPRTransport = maintpr.GitHubPRTransport
type ManagedPRPublishOptions = maintpr.ManagedPRPublishOptions
type ManagedPRReconcileOptions = maintpr.ManagedPRReconcileOptions
type AdmissionReconcileInput = maintpr.AdmissionReconcileInput
type AdmissionReconcileResult = maintpr.AdmissionReconcileResult
type MaintenanceReconcileInput = maintpr.MaintenanceReconcileInput
type MaintenanceReconcileResult = maintpr.MaintenanceReconcileResult

var ClassifyPRAPIError = maintpr.ClassifyPRAPIError
var ClosedPRCooldownActive = maintpr.ClosedPRCooldownActive
var SyncManagedPR = maintpr.SyncManagedPR
var NewInMemoryPRTransport = maintpr.NewInMemoryPRTransport
var NewGitHubPRTransport = maintpr.NewGitHubPRTransport
var RunManagedPRPublish = maintpr.RunManagedPRPublish
var RunAdmissionPRReconcileWithOptions = maintpr.RunAdmissionPRReconcileWithOptions
var RunPRLifecycleFixture = maintpr.RunPRLifecycleFixture
var IsValidSHA40 = maintpr.IsValidSHA40
var CheckManagedBranchSafety = maintpr.CheckManagedBranchSafety
var EvaluatePRChecks = maintpr.EvaluatePRChecks
var IsMergePublished = maintpr.IsMergePublished
var RecordAdmissionValidationOutcome = maintpr.RecordAdmissionValidationOutcome
var RecordAdmissionAuthBlocked = maintpr.RecordAdmissionAuthBlocked
var RollbackUncreatedAdmissionPR = maintpr.RollbackUncreatedAdmissionPR
var RecordAdmissionPRCreated = maintpr.RecordAdmissionPRCreated
var RecordMaintenanceValidationOutcome = maintpr.RecordMaintenanceValidationOutcome
var RecordMaintenanceAuthBlocked = maintpr.RecordMaintenanceAuthBlocked
var RollbackUncreatedMaintenancePR = maintpr.RollbackUncreatedMaintenancePR
var RecordMaintenancePRCreated = maintpr.RecordMaintenancePRCreated
var ReconcileAdmissionState = maintpr.ReconcileAdmissionState
var ReconcileMaintenanceState = maintpr.ReconcileMaintenanceState

func toIntSlice(value any) []int {
	switch raw := value.(type) {
	case []int:
		return append([]int{}, raw...)
	case []any:
		out := make([]int, 0, len(raw))
		for _, v := range raw {
			if n := stateInt(v); n > 0 {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}
func admissionReconcileNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now
}
func maintenanceTelegramActions(plan map[string]any) []map[string]any {
	return maintpr.MaintenanceTelegramActions(plan)
}
func maintenanceAutoMergeEligibleAt(plan map[string]any, now time.Time) bool {
	return maintpr.MaintenanceAutoMergeEligibleAt(plan, now)
}
