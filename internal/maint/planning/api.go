package planning

import (
	"net/netip"
	"time"

	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
)

func RulesVersion() string                 { return planningRules }
func CompanyASNTextFile() string           { return companyTXTPlanFile }
func PlanningASN(value any) (uint32, bool) { return planningASN(value) }
func PlanningRowKeys() map[string]string {
	out := make(map[string]string, len(planningRowKeys))
	for k, v := range planningRowKeys {
		out[k] = v
	}
	return out
}
func PlanningRows(dataDir, target string) (map[string]map[string]any, error) {
	return planningRows(dataDir, target)
}
func FindingsPlanningActions(state map[string]any, registries map[string]map[string]map[string]any) []map[string]any {
	return findingsPlanningActions(state, registries)
}
func PlanMaintenanceReview(actions []map[string]any, registries map[string]map[string]map[string]any, guards map[uint32]bool, blockers []string, now time.Time) map[string]any {
	return planMaintenanceReview(actions, registries, guards, blockers, now)
}
func MaintenanceBatchFingerprint(actions []map[string]any) string {
	return maintenanceBatchFingerprint(actions)
}
func TelegramLocalCIDRs(content string) ([]string, error) { return telegramLocalCIDRs(content) }
func TelegramSyncAction(report TelegramCIDRReport, local []string, now time.Time) (map[string]any, error) {
	return telegramSyncAction(report, local, now)
}
func TelegramSyncContents(original string, actions []map[string]any, now time.Time) (string, error) {
	return telegramSyncContents(original, actions, now)
}
func PlanningDecode[T any](value any) (T, error) { return planningDecode[T](value) }
func ValidateTelegramSyncAction(action map[string]any, now time.Time) error {
	return validateTelegramSyncAction(action, now)
}
func CompanyRegistryFile() string               { return companyPlanFile }
func PolicyRegistryFile() string                { return policyPlanFile }
func OverlayRegistryFile() string               { return overlayPlanFile }
func Freshness(stamp any, now time.Time) string { return planningFresh(stamp, now) }
func LoadAdmissionResearchState(path string) (map[string]any, error) {
	return loadAdmissionResearchState(path)
}
func ApplyPlanningActions(target, original string, actions []map[string]any) (string, error) {
	return applyPlanningActions(target, original, actions)
}
func AdmissionPolicyClassForTSV(value string) string { return admissionPolicyClassForTSV(value) }
func SharedInfraBatchDeferred(selected []map[string]any, candidates map[string]any, batchV4 uint64, now time.Time, dryRun bool) bool {
	return sharedInfraBatchDeferred(selected, candidates, batchV4, now, dryRun)
}
func PlanningISODate(value string) (time.Time, bool) { return planningISODate(value) }
func PlanningImmutableFiles() map[string]bool {
	out := make(map[string]bool, len(planningImmutableFiles))
	for k, v := range planningImmutableFiles {
		out[k] = v
	}
	return out
}
func PlanningCoverageFiles() map[string]bool {
	out := make(map[string]bool, len(planningCoverageFiles))
	for k, v := range planningCoverageFiles {
		out[k] = v
	}
	return out
}
func AdmissionEvidenceFingerprint(entries []map[string]any) string {
	return admissionEvidenceFingerprint(entries)
}
func ValidateAdmissionCandidate(entry map[string]any, asn uint32, known, guards map[uint32]bool, masks *maintasn.ResearchCoverageMasks, now time.Time) (map[string]any, []netip.Prefix, uint64, uint64, string) {
	var local *researchCoverageMasks
	if masks != nil {
		converted := localMasks(*masks)
		local = &converted
	}
	return validateAdmissionCandidate(entry, asn, known, guards, local, now)
}
func PlanningFixtureMasks(rows map[string][]string) (maintasn.ResearchCoverageMasks, error) {
	masks, err := planningFixtureMasks(rows)
	return asnMasks(masks), err
}
func BYOIPFile() string     { return planningBYOIPFile }
func RetentionFile() string { return planningRetentionFile }
func RegionalFile() string  { return planningRegionalFile }
func ReviewSpecs() []ReviewSpec {
	out := make([]ReviewSpec, len(reviewSpecs))
	for i, s := range reviewSpecs {
		out[i] = ReviewSpec{File: s.file, DateCol: s.dateCol, Identifiers: s.identifiers, Required: s.required, Advisory: s.advisory, NonEmpty: s.nonEmpty}
	}
	return out
}
