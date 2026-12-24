package maint

import (
	"time"

	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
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
