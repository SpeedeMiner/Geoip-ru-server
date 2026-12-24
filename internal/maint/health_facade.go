package maint

import (
	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"net/http"
	"time"
)

type HealthWorkflowStep = mainthealth.HealthWorkflowStep
type HealthWorkflowJob = mainthealth.HealthWorkflowJob
type HealthWorkflowRun = mainthealth.HealthWorkflowRun
type HealthFailureClassification = mainthealth.HealthFailureClassification
type HealthSourceObservation = mainthealth.HealthSourceObservation
type ProductionHealthInput = mainthealth.ProductionHealthInput
type ProductionHealthReport = mainthealth.ProductionHealthReport
type HealthOpenIssue = mainthealth.HealthOpenIssue
type HealthIncidentRecord = mainthealth.HealthIncidentRecord
type ProductionHealthState = mainthealth.ProductionHealthState
type HealthIssuePlan = mainthealth.HealthIssuePlan
type HealthAPI = mainthealth.HealthAPI
type healthAPI = mainthealth.HealthAPI
type HealthCheckOptions = mainthealth.HealthCheckOptions
type HealthRecoverOptions = mainthealth.HealthRecoverOptions
type HealthRecoverResult = mainthealth.HealthRecoverResult
type HealthAlertOptions = mainthealth.HealthAlertOptions
type HealthAlertResult = mainthealth.HealthAlertResult
type QualityAlertOptions = mainthealth.QualityAlertOptions
type QualityAlertFinding = mainthealth.QualityAlertFinding
type QualityAlertReport = mainthealth.QualityAlertReport
type QualityAlertResult = mainthealth.QualityAlertResult

const defaultHealthIssueLabel = mainthealth.DefaultHealthIssueLabel

func sliceContains(xs []string, target string) bool { return mainthealth.SliceContains(xs, target) }
func ClassifyProductionFailure(run *HealthWorkflowRun, jobs []HealthWorkflowJob, excerpt string) HealthFailureClassification {
	return mainthealth.ClassifyProductionFailure(run, jobs, excerpt)
}
func EvaluateProductionHealth(input ProductionHealthInput, now time.Time) ProductionHealthReport {
	return mainthealth.EvaluateProductionHealth(input, now)
}
func ReconcileHealthIncident(prev ProductionHealthState, report ProductionHealthReport, issues []HealthOpenIssue, now time.Time) (ProductionHealthState, HealthIssuePlan) {
	return mainthealth.ReconcileHealthIncident(prev, report, issues, now)
}

var ComputeIncidentFingerprint = mainthealth.ComputeIncidentFingerprint
var DefaultProductionHealthState = mainthealth.DefaultProductionHealthState
var UpdateHealthState = mainthealth.UpdateHealthState
var PlanProductionIssueAction = mainthealth.PlanProductionIssueAction
var FormatProductionHealthMarkdown = mainthealth.FormatProductionHealthMarkdown
var RunHealthCheckWithOptions = mainthealth.RunHealthCheckWithOptions
var RunHealthRecover = mainthealth.RunHealthRecover
var RunHealthAlert = mainthealth.RunHealthAlert
var EvaluateQualityAlerts = mainthealth.EvaluateQualityAlerts
var RunQualityAlert = mainthealth.RunQualityAlert

func loadFixedInputRecovery(path, pin, datPath string) map[string]map[string]any {
	return mainthealth.LoadFixedInputRecovery(path, pin, datPath)
}

func appendSummaryText(path, content string) error {
	return mainthealth.AppendSummaryText(path, content)
}

var healthClientFiles = mainthealth.HealthClientFiles()

const rollingHealthTag = mainthealth.RollingHealthTag

func makeHealthFetcher(client *http.Client, rawBase, releasesBase, cdnBase string) pubgen.FetchFunc {
	return mainthealth.MakeHealthFetcher(client, rawBase, releasesBase, cdnBase)
}
func inspectProductionHealth(repo string, now time.Time, fetch pubgen.FetchFunc, api healthAPI) map[string]any {
	return mainthealth.InspectProductionHealth(repo, now, fetch, api)
}
func healthDigest(raw []byte) string                   { return mainthealth.HealthDigest(raw) }
func healthString(m map[string]any, key string) string { return mainthealth.HealthString(m, key) }
func healthInt64(value any) int64                      { return mainthealth.HealthInt64(value) }

const healthStateSchemaV1 = "v42-production-health-state-v1"
