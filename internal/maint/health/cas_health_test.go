package health

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func casHealthyInput(status string, reseeds int) ProductionHealthInput {
	return ProductionHealthInput{
		Repo:                 "SpeedeMiner/Geoip-ru-server",
		ExpectedHashes:       map[string]string{"asset": "abc"},
		Sources:              []HealthSourceObservation{{Name: "origin", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"asset": "abc"}}},
		IPv6GuardStatus:      "APPLIED",
		SnapshotTag:          "geoip-v41-snapshot-123.1",
		GenerationToken:      "generation-token",
		CASObservationStatus: status,
		CASReseedCountForGen: reseeds,
	}
}

func TestProductionHealthCASUnseededAndBoundedReseed(t *testing.T) {
	first := EvaluateProductionHealth(casHealthyInput("MISSING", 0), time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if first.Status != "CAS_UNSEEDED" || first.HealthState != "DEGRADED" || first.RecoveryAction != "RESEED_CAS" || first.NotifyOwner {
		t.Fatalf("first CAS miss = %+v", first)
	}

	state := UpdateHealthState(nil, map[string]any{
		"status": "CAS_UNSEEDED", "recovery_action": "RESEED_CAS", "generation": "generation-token",
		"incident_fingerprint": "cas-incident", "state_hash": "state-1", "failure_classification": map[string]any{},
	}, time.Now(), 0)
	if got := healthInt64(state["cas_reseed_generation_count"]); got != 1 || healthString(state, "cas_reseed_generation") != "generation-token" {
		t.Fatalf("CAS reseed budget was not consumed once: %#v", state)
	}

	afterReseed := EvaluateProductionHealth(casHealthyInput("MISSING", 1), time.Now())
	if afterReseed.Status != "CAS_UNSEEDED" || afterReseed.HealthState != "DEGRADED" || afterReseed.RecoveryAction != "NONE" || !afterReseed.NotifyOwner {
		t.Fatalf("CAS miss after bounded reseed = %+v", afterReseed)
	}
	state = UpdateHealthState(state, map[string]any{
		"status": "CAS_UNSEEDED", "recovery_action": "NONE", "generation": "generation-token",
		"incident_fingerprint": "cas-incident", "state_hash": "state-2", "failure_classification": map[string]any{},
	}, time.Now(), 0)
	if got := healthInt64(state["cas_reseed_generation_count"]); got != 1 {
		t.Fatalf("CAS reseed budget exceeded one: %#v", state)
	}
}

func TestProductionHealthCASUnavailableIsUnknownWithoutAlert(t *testing.T) {
	report := EvaluateProductionHealth(casHealthyInput("UNAVAILABLE", 0), time.Now())
	if report.CASObservationStatus != "UNAVAILABLE" || report.Status != "SOURCE_UNAVAILABLE" ||
		report.HealthState != "UNKNOWN_UNAVAILABLE" || report.RecoveryAction != "NONE" || report.NotifyOwner {
		t.Fatalf("unavailable CAS observation became a false alert: %+v", report)
	}
}

func TestProductionHealthCASInProgressIsNonFailing(t *testing.T) {
	report := EvaluateProductionHealth(casHealthyInput("IN_PROGRESS", 0), time.Now())
	if report.CASObservationStatus != "IN_PROGRESS" || report.Status != "HEALTHY" ||
		report.HealthState != "HEALTHY" || report.RecoveryAction != "NONE" || report.NotifyOwner {
		t.Fatalf("in-progress CAS observation became a failure or recovery: %+v", report)
	}
}

func TestObserveLockedInputsCASReadOnlyAPI(t *testing.T) {
	t.Run("unavailable release API", func(t *testing.T) {
		api := func(string) (map[string]any, int, error) { return nil, 503, errors.New("timeout") }
		if got := observeLockedInputsCAS(api, "0123456789012345678901234567890123456789", []byte("manifest")); got != "UNAVAILABLE" {
			t.Fatalf("CAS API status = %s, want UNAVAILABLE", got)
		}
	})

	t.Run("paged release inventory confirms current snapshot", func(t *testing.T) {
		manifest := []byte("verified manifest")
		want := fmt.Sprintf("snapshot-%s-%s.json", "0123456789012345678901234567890123456789", healthDigest(manifest))
		api := func(path string) (map[string]any, int, error) {
			if path == "/releases/tags/locked-inputs-cas" {
				return map[string]any{"id": float64(42), "tag_name": "locked-inputs-cas", "draft": false, "prerelease": true}, 200, nil
			}
			if path == "/releases/42/assets?per_page=100&page=1" {
				assets := make([]map[string]any, 100)
				for i := range assets {
					assets[i] = map[string]any{"name": fmt.Sprintf("asset-%d", i)}
				}
				return map[string]any{"assets": assets}, 200, nil
			}
			if path == "/releases/42/assets?per_page=100&page=2" {
				return map[string]any{"assets": []map[string]any{{"name": want}}}, 200, nil
			}
			return nil, 404, errors.New("not found")
		}
		if got := observeLockedInputsCAS(api, "0123456789012345678901234567890123456789", manifest); got != "SEEDED" {
			t.Fatalf("CAS observation = %s, want SEEDED", got)
		}
	})

	for _, status := range []string{"queued", "in_progress"} {
		t.Run(status+" workflow prevents duplicate reseed", func(t *testing.T) {
			api := func(path string) (map[string]any, int, error) {
				if path == "/releases/tags/locked-inputs-cas" {
					return nil, 404, errors.New("not found")
				}
				if path == "/actions/workflows/locked-inputs-cas.yml/runs?branch=main&per_page=10" {
					return map[string]any{"workflow_runs": []any{map[string]any{"status": status}}}, 200, nil
				}
				t.Fatalf("unexpected API path: %s", path)
				return nil, 0, errors.New("unexpected path")
			}
			if got := observeLockedInputsCAS(api, "0123456789012345678901234567890123456789", []byte("manifest")); got != "IN_PROGRESS" {
				t.Fatalf("CAS observation = %s, want IN_PROGRESS", got)
			}
			report := EvaluateProductionHealth(casHealthyInput("IN_PROGRESS", 0), time.Now())
			if report.RecoveryAction == "RESEED_CAS" || report.NotifyOwner || report.Status == "CAS_UNSEEDED" {
				t.Fatalf("running CAS workflow triggered reseed or owner notification: %+v", report)
			}
		})
	}

	t.Run("workflow runs API unavailable", func(t *testing.T) {
		api := func(path string) (map[string]any, int, error) {
			if path == "/releases/tags/locked-inputs-cas" {
				return nil, 404, errors.New("not found")
			}
			return nil, 503, errors.New("timeout")
		}
		if got := observeLockedInputsCAS(api, "0123456789012345678901234567890123456789", []byte("manifest")); got != "UNAVAILABLE" {
			t.Fatalf("CAS observation = %s, want UNAVAILABLE", got)
		}
	})
}

func TestCASReseedDispatchPayload(t *testing.T) {
	got, err := casReseedDispatchPayload("52112261033", 2)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"ref": "main",
		"inputs": map[string]any{
			"production_run_id":      "52112261033",
			"production_run_attempt": "2",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CAS dispatch payload = %#v, want %#v", got, want)
	}
	if _, err := casReseedDispatchPayload("not-a-run", 1); err == nil {
		t.Fatal("invalid production run ID was accepted")
	}
}

func TestParseCASProductionRunID(t *testing.T) {
	const repo = "SpeedeMiner/Geoip-ru-server"
	tests := []struct {
		name string
		url  string
		want int64
		bad  bool
	}{
		{name: "valid repository workflow URL", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/52112261033", want: 52112261033},
		{name: "foreign repository", url: "https://github.com/other/repo/actions/runs/52112261033", bad: true},
		{name: "wrong host", url: "https://github.example/SpeedeMiner/Geoip-ru-server/actions/runs/52112261033", bad: true},
		{name: "missing ID", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/", bad: true},
		{name: "zero ID", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/0", bad: true},
		{name: "signed ID", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/+52112261033", bad: true},
		{name: "leading zero", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/052112261033", bad: true},
		{name: "suffix", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/52112261033/attempts/2", bad: true},
		{name: "overflow", url: "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/999999999999999999999999", bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCASProductionRunID(repo, tt.url)
			if tt.bad {
				if err == nil {
					t.Fatalf("malformed/foreign URL accepted with ID %d", got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("parseCASProductionRunID() = %d, %v; want %d", got, err, tt.want)
			}
		})
	}
}
