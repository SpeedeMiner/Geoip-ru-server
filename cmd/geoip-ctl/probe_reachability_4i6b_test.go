package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildValidReachabilityFixtureJSON(mode string) string {
	ruResult2 := "NO_TCP_REPLY_OBSERVED"
	obsStart := "2026-12-15T17:30:00Z"
	obsEnd := "2026-12-15T17:31:00Z"
	switch mode {
	case "conflict":
		ruResult2 = "TCP_REPLY_OBSERVED"
	case "stale":
		obsStart = "2026-12-10T10:00:00Z"
		obsEnd = "2026-12-10T10:01:00Z"
	}
	return `{
  "schema": "v42-reachability-review-fixture-v1",
  "as_of": "2026-12-15T18:00:00Z",
  "snapshot": {
    "release_sha": "` + strings.Repeat("a", 40) + `",
    "manifest_sha256": "` + strings.Repeat("b", 64) + `",
    "dat_sha256": "` + strings.Repeat("c", 64) + `"
  },
  "target_id": "svc-ru",
  "observations": [
    {
      "source": "GLOBALPING",
      "upstream_source": "GLOBALPING",
      "measurement_id": "gp-fix-1",
      "observed_at": "` + obsStart + `",
      "observation_end": "` + obsEnd + `",
      "target_id": "svc-ru",
      "target_scope": "EXACT_IP",
      "target_ip": "77.88.55.80",
      "target_domain": "example.ru",
      "target_port": 443,
      "measurement_type": "TCP_PING",
      "country": "RU",
      "reported_asn": 12389,
      "access_asn": null,
      "network_identity": "Rostelecom",
      "result": "NO_TCP_REPLY_OBSERVED",
      "artifact_digest": "digest-gp-1",
      "auxiliary": false,
      "adapter_validated": true,
      "attested": false
    },
    {
      "source": "GLOBALPING",
      "upstream_source": "GLOBALPING",
      "measurement_id": "gp-fix-1",
      "observed_at": "` + obsStart + `",
      "observation_end": "` + obsEnd + `",
      "target_id": "svc-ru",
      "target_scope": "EXACT_IP",
      "target_ip": "77.88.55.80",
      "target_domain": "example.ru",
      "target_port": 443,
      "measurement_type": "TCP_PING",
      "country": "RU",
      "reported_asn": 8359,
      "access_asn": null,
      "network_identity": "MTS",
      "result": "` + ruResult2 + `",
      "artifact_digest": "digest-gp-1",
      "auxiliary": false,
      "adapter_validated": true,
      "attested": false
    },
    {
      "source": "GLOBALPING",
      "upstream_source": "GLOBALPING",
      "measurement_id": "gp-fix-1",
      "observed_at": "` + obsStart + `",
      "observation_end": "` + obsEnd + `",
      "target_id": "svc-ru",
      "target_scope": "EXACT_IP",
      "target_ip": "77.88.55.80",
      "target_domain": "example.ru",
      "target_port": 443,
      "measurement_type": "TCP_PING",
      "country": "DE",
      "reported_asn": 24940,
      "access_asn": null,
      "network_identity": "Hetzner",
      "result": "TCP_REPLY_OBSERVED",
      "artifact_digest": "digest-gp-1",
      "auxiliary": false,
      "adapter_validated": true,
      "attested": false
    }
  ],
  "history": [
    {
      "run_id": "run-100",
      "as_of": "2026-12-15T08:00:00Z",
      "snapshot": {
        "release_sha": "` + strings.Repeat("a", 40) + `",
        "manifest_sha256": "` + strings.Repeat("b", 64) + `",
        "dat_sha256": "` + strings.Repeat("c", 64) + `"
      },
      "target_id": "svc-ru",
      "group_status": "CORROBORATED_PUBLIC_EVIDENCE",
      "ru_result": "NO_TCP_REPLY_OBSERVED",
      "level": "L2"
    },
    {
      "run_id": "run-101",
      "as_of": "2026-12-15T16:00:00Z",
      "snapshot": {
        "release_sha": "` + strings.Repeat("a", 40) + `",
        "manifest_sha256": "` + strings.Repeat("b", 64) + `",
        "dat_sha256": "` + strings.Repeat("c", 64) + `"
      },
      "target_id": "svc-ru",
      "group_status": "CORROBORATED_PUBLIC_EVIDENCE",
      "ru_result": "NO_TCP_REPLY_OBSERVED",
      "level": "L2"
    }
  ]
}`
}

func TestCLIReachabilityReviewDryRunFixtureCorroboratedAndNoMutations(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "reachability_fixture.json")
	rawIn := buildValidReachabilityFixtureJSON("ok")
	if err := os.WriteFile(fixturePath, []byte(rawIn), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runProbe([]string{"reachability-review", "--dry-run-fixture", fixturePath}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exitOK, got %d; stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "\r\n") {
		t.Fatalf("stdout must use LF line endings only")
	}

	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	if doc["routing_verdict"] != "UNKNOWN" || doc["automatic_admission"] != false ||
		doc["production_mutation"] != false || doc["attested"] != false ||
		doc["eligible_for_signed_quorum"] != false {
		t.Fatalf("advisory safety invariants violated: %v", doc)
	}
	advisory := doc["advisory"].(map[string]any)
	if advisory["advisory_status"] != "CORROBORATED_PUBLIC_EVIDENCE" {
		t.Fatalf("expected CORROBORATED_PUBLIC_EVIDENCE, got %v", advisory["advisory_status"])
	}
	trend := doc["history_trend"].(map[string]any)
	if trend["status"] != "STABLE_TREND" || trend["automatic_admission"] != false {
		t.Fatalf("expected STABLE_TREND advisory, got %v", trend)
	}

	// Verify zero mutations to fixture file and zero extra files written in dir.
	after, err := os.ReadFile(fixturePath)
	if err != nil || string(after) != rawIn {
		t.Fatalf("fixture file was modified")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected filesystem writes in fixture dir: %d entries", len(entries))
	}
}

func TestCLIReachabilityReviewDryRunFixtureConflictAndStale(t *testing.T) {
	dir := t.TempDir()

	for _, tc := range []struct {
		mode       string
		wantStatus string
	}{
		{"conflict", "CONFLICTING_EVIDENCE"},
		{"stale", "STALE_EVIDENCE"},
	} {
		path := filepath.Join(dir, tc.mode+".json")
		if err := os.WriteFile(path, []byte(buildValidReachabilityFixtureJSON(tc.mode)), 0o600); err != nil {
			t.Fatalf("write %s fixture: %v", tc.mode, err)
		}
		var stdout, stderr bytes.Buffer
		code := runProbe([]string{"reachability-review", "--dry-run-fixture", path}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("%s: expected exitOK, got %d; stderr=%s", tc.mode, code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%s: invalid JSON: %v", tc.mode, err)
		}
		advisory := doc["advisory"].(map[string]any)
		if advisory["advisory_status"] != tc.wantStatus || doc["routing_verdict"] != "UNKNOWN" {
			t.Fatalf("%s: want %s / UNKNOWN, got %v / %v", tc.mode, tc.wantStatus, advisory["advisory_status"], doc["routing_verdict"])
		}
	}
}

func TestCLIReachabilityReviewDryRunFixtureRejectsLiveFlagsAndStrictJSON(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(buildValidReachabilityFixtureJSON("ok")), 0o600); err != nil {
		t.Fatalf("write valid fixture: %v", err)
	}

	// Reject combining --dry-run-fixture with --output-dir or --target-id
	for _, args := range [][]string{
		{"reachability-review", "--dry-run-fixture", validPath, "--output-dir", filepath.Join(dir, "out")},
		{"reachability-review", "--dry-run-fixture", validPath, "--target-id", "svc-ru"},
		{"reachability-review", "--dry-run-fixture", validPath, "extra-arg"},
	} {
		var stdout, stderr bytes.Buffer
		code := runProbe(args, &stdout, &stderr)
		if code == exitOK {
			t.Fatalf("expected non-zero exit for %v", args)
		}
	}

	// Reject duplicate JSON key
	dupPath := filepath.Join(dir, "dup.json")
	dupJSON := `{"schema":"v42-reachability-review-fixture-v1","schema":"v42-reachability-review-fixture-v1","as_of":"2026-12-15T18:00:00Z","observations":[]}`
	if err := os.WriteFile(dupPath, []byte(dupJSON), 0o600); err != nil {
		t.Fatalf("write dup fixture: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := runProbe([]string{"reachability-review", "--dry-run-fixture", dupPath}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected duplicate JSON key to fail closed")
	}

	// Reject unknown JSON field
	unkPath := filepath.Join(dir, "unk.json")
	unkJSON := `{"schema":"v42-reachability-review-fixture-v1","as_of":"2026-12-15T18:00:00Z","unknown_field":true,"observations":[]}`
	if err := os.WriteFile(unkPath, []byte(unkJSON), 0o600); err != nil {
		t.Fatalf("write unk fixture: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runProbe([]string{"reachability-review", "--dry-run-fixture", unkPath}, &stdout, &stderr); code == exitOK {
		t.Fatalf("expected unknown JSON field to fail closed")
	}
}
