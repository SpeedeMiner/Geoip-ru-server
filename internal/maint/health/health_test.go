package health

import (
	"testing"
	"time"
)

func TestCDNPropagationGrace(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name                                                              string
		age                                                               time.Duration
		repairs                                                           int
		originBad, policyBad, sourceUnavailable, buildFailed, missingTime bool
		status, action                                                    string
		notify                                                            bool
	}{
		{name: "fresh", age: 5 * time.Minute, status: "CDN_PROPAGATING", action: "NONE"},
		{name: "boundary", age: 15 * time.Minute, status: "CDN_PROPAGATING", action: "NONE"},
		{name: "expired", age: 20 * time.Minute, status: "CDN_STALE", action: "REPAIR_CDN"},
		{name: "future", age: -time.Second, status: "CDN_STALE", action: "REPAIR_CDN"},
		{name: "missing timestamp", missingTime: true, status: "CDN_STALE", action: "REPAIR_CDN"},
		{name: "budget exhausted", age: 5 * time.Minute, repairs: 1, status: "CDN_STALE", action: "NONE", notify: true},
		{name: "origin mismatch", age: 5 * time.Minute, originBad: true, status: "DELIVERY_MISMATCH", action: "NONE", notify: true},
		{name: "policy violation", age: 5 * time.Minute, policyBad: true, status: "POLICY_VIOLATION", action: "NONE", notify: true},
		{name: "source unavailable", age: 5 * time.Minute, sourceUnavailable: true, status: "SOURCE_UNAVAILABLE", action: "NONE", notify: true},
		{name: "build failed", age: 5 * time.Minute, buildFailed: true, status: "BUILD_FAILED", action: "NONE", notify: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := casHealthyInput("SEEDED", 0)
			in.ReleasePublishedAt = now.Add(-tc.age).Format(time.RFC3339)
			if tc.missingTime {
				in.ReleasePublishedAt = ""
			}
			in.CDNRepairCountForGen = tc.repairs
			in.Sources = append(in.Sources, HealthSourceObservation{Name: "jsdelivr", IsCDN: true, Required: true, Status: "AVAILABLE", Hashes: map[string]string{"asset": "old"}})
			if tc.originBad {
				in.Sources[0].Hashes["asset"] = "old"
			}
			if tc.policyBad {
				in.IPv6GuardStatus = "NOT_APPLIED"
			}
			if tc.sourceUnavailable {
				in.Sources = append(in.Sources, HealthSourceObservation{Name: "other", Required: true, Status: "UNAVAILABLE"})
			}
			if tc.buildFailed {
				in.LatestRun = &HealthWorkflowRun{Status: "completed", Conclusion: "failure", FailureReason: "checksum mismatch"}
			}
			r := EvaluateProductionHealth(in, now)
			if r.Status != tc.status || r.RecoveryAction != tc.action || r.NotifyOwner != tc.notify {
				t.Fatalf("unexpected report: %+v", r)
			}
			if tc.status == "CDN_PROPAGATING" {
				if r.HealthState != "DEGRADED" {
					t.Fatalf("unexpected state: %+v", r)
				}
				state := UpdateHealthState(nil, map[string]any{"status": r.Status, "recovery_action": r.RecoveryAction, "generation": "generation-token"}, now, 0)
				if healthInt64(state["cdn_repair_generation_count"]) != 0 {
					t.Fatalf("consumed repair budget: %#v", state)
				}
				_, _, _, err := validateHealthReportForRecovery(in.Repo, map[string]any{"schema": healthReportSchemaV1, "repo": in.Repo, "status": r.Status, "recovery_action": r.RecoveryAction})
				if err != nil {
					t.Fatalf("propagation report rejected by recovery: %v", err)
				}
				prev := ProductionHealthState{ActiveIncident: &HealthIncidentRecord{Fingerprint: "existing", CDNRepairCount: 1}}
				next, plan := ReconcileHealthIncident(prev, r, []HealthOpenIssue{{Number: 1}}, now)
				if next.ActiveIncident == nil || next.ActiveIncident.Fingerprint != "existing" || next.ActiveIncident.CDNRepairCount != 1 || plan.Action != "noop" {
					t.Fatalf("propagation must preserve existing incident: state=%+v plan=%+v", next, plan)
				}
			}
		})
	}
}
