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
