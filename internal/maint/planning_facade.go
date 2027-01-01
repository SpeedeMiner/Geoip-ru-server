package maint

import (
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"io"
	"net/netip"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
)

const (
	telegramOfficialURL = "https://core.telegram.org/resources/cidr.txt"
	telegramPlanFile    = "v41-telegram-official-cidrs.txt"
	telegramCIDRLimit   = 64 << 10
)

type TelegramCIDRAuditOptions = planning.TelegramCIDRAuditOptions
type telegramCIDRReport = planning.TelegramCIDRReport
type reviewItem = planning.ReviewItem

func RunTelegramCIDRAudit(opts TelegramCIDRAuditOptions) error {
	return planning.RunTelegramCIDRAudit(opts)
}
func parseTelegramCIDRs(r io.Reader) (map[string]netip.Prefix, error) {
	return planning.ParseTelegramCIDRs(r)
}
func validateTelegramCIDRs(cidrs []string) error { return planning.ValidateTelegramCIDRs(cidrs) }
func buildReviewSchedule(dataDir, statePath string, now time.Time) (map[string]any, error) {
	return planning.BuildReviewSchedule(dataDir, statePath, now)
}
func reviewDateStatus(date, today time.Time, checked bool) string {
	return planning.ReviewDateStatus(date, today, checked)
}
func readReviewRegistry(path string, spec reviewSpec, today time.Time, entries map[string]any) ([]reviewItem, int, error) {
	return planning.ReadReviewRegistry(path, planning.ReviewSpec{File: spec.file, DateCol: spec.dateCol, Identifiers: spec.identifiers, Required: spec.required, Advisory: spec.advisory, NonEmpty: spec.nonEmpty}, today, entries)
}

// ASNAdmissionPlanOptions configures an advisory ASN admission plan.
type ASNAdmissionPlanOptions = planning.ASNAdmissionPlanOptions

func RunASNAdmissionPlanWithOptions(opts ASNAdmissionPlanOptions) error {
	return planning.RunASNAdmissionPlanWithOptions(opts)
}

const (
	planningRules      = "v42-auto-research-v3-lineage-go-advisory"
	companyTXTPlanFile = "geoip_RU_company_asns.txt"
)

func planningASN(value any) (uint32, bool)       { return planning.PlanningASN(value) }
func planningDecode[T any](value any) (T, error) { return planning.PlanningDecode[T](value) }
func planningRows(dataDir, target string) (map[string]map[string]any, error) {
	return planning.PlanningRows(dataDir, target)
}
func findingsPlanningActions(state map[string]any, registries map[string]map[string]map[string]any) []map[string]any {
	return planning.FindingsPlanningActions(state, registries)
}
func routingResearchActions(state map[string]any, known, guards map[uint32]bool, currentRU *ipset.Space, currentDAT string, now time.Time) []map[string]any {
	return planning.RoutingResearchActions(state, known, guards, currentRU, currentDAT, now)
}
func planMaintenanceReview(actions []map[string]any, registries map[string]map[string]map[string]any, guards map[uint32]bool, blockers []string, now time.Time) map[string]any {
	return planning.PlanMaintenanceReview(actions, registries, guards, blockers, now)
}
func maintenanceBatchFingerprint(actions []map[string]any) string {
	return planning.MaintenanceBatchFingerprint(actions)
}
func telegramLocalCIDRs(content string) ([]string, error) {
	return planning.TelegramLocalCIDRs(content)
}
func telegramSyncAction(report telegramCIDRReport, local []string, now time.Time) (map[string]any, error) {
	return planning.TelegramSyncAction(report, local, now)
}
func telegramSyncContents(original string, actions []map[string]any, now time.Time) (string, error) {
	return planning.TelegramSyncContents(original, actions, now)
}
func validateTelegramSyncAction(action map[string]any, now time.Time) error {
	return planning.ValidateTelegramSyncAction(action, now)
}

var planningRowKeys = planning.PlanningRowKeys()

const (
	companyPlanFile = "geoip_RU_company_asns.tsv"
	policyPlanFile  = "geoip_RU_company_asn_policy.tsv"
	overlayPlanFile = "v42-verified-service-overlay.tsv"
)

func planningFresh(stamp any, now time.Time) string { return planning.Freshness(stamp, now) }
func loadAdmissionResearchState(path string) (map[string]any, error) {
	return planning.LoadAdmissionResearchState(path)
}
func applyPlanningActions(target, original string, actions []map[string]any) (string, error) {
	return planning.ApplyPlanningActions(target, original, actions)
}

const DefaultMaxAdmissionBatchASNs = planning.DefaultMaxAdmissionBatchASNs

func admissionPolicyClassForTSV(value string) string {
	return planning.AdmissionPolicyClassForTSV(value)
}
func sharedInfraBatchDeferred(selected []map[string]any, candidates map[string]any, batchV4 uint64, now time.Time, dryRun bool) bool {
	return planning.SharedInfraBatchDeferred(selected, candidates, batchV4, now, dryRun)
}
func planningISODate(value string) (time.Time, bool) { return planning.PlanningISODate(value) }

var planningImmutableFiles = planning.PlanningImmutableFiles()
var planningCoverageFiles = planning.PlanningCoverageFiles()

func admissionEvidenceFingerprint(entries []map[string]any) string {
	return planning.AdmissionEvidenceFingerprint(entries)
}
func planningFixtureMasks(rows map[string][]string) (researchCoverageMasks, error) {
	m, err := planning.PlanningFixtureMasks(rows)
	if err != nil {
		return researchCoverageMasks{}, err
	}
	return researchCoverageMasks{ru: m.RU, private: m.Private, effective: m.Effective, mandatory: m.Mandatory, admission: m.Admission, datSHA: m.DatSHA, maskSHA: m.MaskSHA, errors: m.Errors}, nil
}
func validateAdmissionCandidate(entry map[string]any, asn uint32, known, guards map[uint32]bool, masks *researchCoverageMasks, now time.Time) (map[string]any, []netip.Prefix, uint64, uint64, string) {
	var converted *maintasn.ResearchCoverageMasks
	if masks != nil {
		m := toASNResearchCoverage(*masks)
		converted = &m
	}
	return planning.ValidateAdmissionCandidate(entry, asn, known, guards, converted, now)
}

const (
	planningBYOIPFile     = "v41-reviewed-corporate-byoip.tsv"
	planningRetentionFile = "v41-temporary-release-retention.tsv"
	planningRegionalFile  = "v41-regional-admission-exclusions.tsv"
)
