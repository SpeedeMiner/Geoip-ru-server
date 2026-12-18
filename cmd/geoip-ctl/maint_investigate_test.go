package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaintReviewScheduleDryRunFixtureCLI(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "review-findings-fixture.json")
	fixtureJSON := `{
  "schema": "v42-review-findings-fixture-v1",
  "as_of": "2026-12-15T12:00:00Z",
  "budget": 10,
  "review_items": [
    {
      "file": "v41-static-overrides.tsv",
      "entry": "198.51.100.0/24 | AS64501",
      "date_field": "review_after",
      "date": "2026-12-01",
      "advisory_only": false,
      "expected_asn": 64501,
      "probe": {
        "source_status": "UNAVAILABLE"
      }
    }
  ],
  "bgp_origin_investigations": [
    {
      "asn": 64502,
      "primary_source_status": "AVAILABLE",
      "prev_holder": "CORP-RU",
      "cur_holder": "CORP-RU",
      "prev_ipv4": ["203.0.113.0/24"],
      "routing_status": {"source_status": "AVAILABLE", "active": false},
      "prefix_origins": {
        "203.0.113.0/24": {"source_status": "AVAILABLE", "origins": [64599]}
      }
    }
  ],
  "mixed_hosting_cases": [
    {
      "asn": 64503,
      "group_name": "HostCorp",
      "policy_class": "LOCAL_CLOUD",
      "source_status": "AVAILABLE",
      "independent_families": ["RIR_REGISTRATION", "BGP_ROUTING"],
      "org_name": "HostCorp VPS Hosting",
      "holder": "HOSTCORP-HOSTING-AS",
      "protected_coverage_present": true
    }
  ]
}
`
	if err := os.WriteFile(fixturePath, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	if code := runMaint([]string{"review-schedule", "--dry-run-fixture", fixturePath}, &out1, &err1); code != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code, err1.String())
	}
	var out2, err2 bytes.Buffer
	if code := runMaint([]string{"review-schedule", "--dry-run-fixture", fixturePath}, &out2, &err2); code != exitOK {
		t.Fatalf("expected exitOK on repeat, got %d stderr=%s", code, err2.String())
	}
	if !bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatalf("expected deterministic stdout across repeated dry-run-fixture runs")
	}
	if strings.Contains(out1.String(), "\r\n") {
		t.Fatalf("expected LF-only stdout")
	}

	var decoded map[string]any
	if err := json.Unmarshal(out1.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded["schema"] != "v42-review-findings-dry-run-result-v1" || decoded["automatic_admission"] != false || decoded["decision"] != "MANUAL_REVIEW" {
		t.Fatalf("unexpected header fields: %+v", decoded)
	}

	// Verify input file was not mutated.
	afterBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("fixture file was mutated")
	}

	// Reject mutating/output flags when --dry-run-fixture is used.
	for _, badArgs := range [][]string{
		{"review-schedule", "--dry-run-fixture", fixturePath, "--state", filepath.Join(dir, "s.json")},
		{"review-schedule", "--dry-run-fixture", fixturePath, "--output", filepath.Join(dir, "o.json")},
		{"review-schedule", "--dry-run-fixture", fixturePath, "--summary", filepath.Join(dir, "m.md")},
	} {
		var o, e bytes.Buffer
		if code := runMaint(badArgs, &o, &e); code == exitOK {
			t.Fatalf("expected rejection for args %v", badArgs)
		}
	}

	// Reject duplicate keys and unknown fields.
	dupPath := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dupPath, []byte(`{"schema":"v42-review-findings-fixture-v1","schema":"v42-review-findings-fixture-v1","as_of":"2026-12-15T12:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var oDup, eDup bytes.Buffer
	if code := runMaint([]string{"review-schedule", "--dry-run-fixture", dupPath}, &oDup, &eDup); code == exitOK {
		t.Fatalf("expected rejection for duplicate JSON keys")
	}

	unkPath := filepath.Join(dir, "unk.json")
	if err := os.WriteFile(unkPath, []byte(`{"schema":"v42-review-findings-fixture-v1","as_of":"2026-12-15T12:00:00Z","unexpected_field":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var oUnk, eUnk bytes.Buffer
	if code := runMaint([]string{"review-schedule", "--dry-run-fixture", unkPath}, &oUnk, &eUnk); code == exitOK {
		t.Fatalf("expected rejection for unknown JSON field")
	}
}

func TestMaintHealthCheckDryRunFixtureCLI(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "health-fixture.json")
	fixtureJSON := `{
  "schema": "v42-production-health-fixture-v1",
  "as_of": "2026-12-15T12:00:00Z",
  "input": {
    "repo": "SpeedeMiner/Geoip-ru-server",
    "snapshot_tag": "geoip-v41-snapshot-20261215",
    "expected_hashes": {"geoip_RU.dat": "aaaa"},
    "ipv6_guard_status": "APPLIED",
    "sources": [
      {"name": "release_branch", "required": true, "status": "AVAILABLE", "hashes": {"geoip_RU.dat": "aaaa"}},
      {"name": "jsdelivr", "is_cdn": true, "required": true, "status": "TIMEOUT"}
    ]
  },
  "prev_state": {
    "schema": "v42-production-health-state-v1",
    "active_incident": {
      "fingerprint": "abcdef0123456789",
      "health_state": "UNHEALTHY",
      "status": "DELIVERY_MISMATCH",
      "failure_class": "ARTIFACT_PARITY_MISMATCH",
      "last_state_hash": "oldhash12345",
      "opened_at": "2026-12-15T10:00:00Z",
      "updated_at": "2026-12-15T10:00:00Z"
    }
  },
  "open_issues": [
    {"number": 77, "body": "<!-- v42-health-fingerprint:abcdef0123456789 -->"}
  ]
}
`
	if err := os.WriteFile(fixturePath, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	if code := runMaint([]string{"health", "check", "--dry-run-fixture", fixturePath}, &out1, &err1); code != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code, err1.String())
	}
	var out2, err2 bytes.Buffer
	if code := runMaint([]string{"health", "check", "--dry-run-fixture", fixturePath}, &out2, &err2); code != exitOK {
		t.Fatalf("expected exitOK on repeat, got %d stderr=%s", code, err2.String())
	}
	if !bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatalf("expected deterministic stdout across repeated health dry-run-fixture runs")
	}
	if strings.Contains(out1.String(), "\r\n") {
		t.Fatalf("expected LF-only stdout")
	}

	var decoded map[string]any
	if err := json.Unmarshal(out1.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded["state_idempotent"] != true {
		t.Fatalf("expected state_idempotent=true, got %+v", decoded["state_idempotent"])
	}
	plan := decoded["issue_plan"].(map[string]any)
	if plan["action"] == "close" || plan["premature_close_guard"] != true {
		t.Fatalf("expected premature_close_guard=true and non-close action, got %+v", plan)
	}

	afterBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("fixture file was mutated")
	}

	// Reject disallowed flags or ops with --dry-run-fixture.
	for _, badArgs := range [][]string{
		{"health", "plan-issue", "--dry-run-fixture", fixturePath},
		{"health", "check", "--dry-run-fixture", fixturePath, "--repo", "SpeedeMiner/Geoip-ru-server"},
		{"health", "check", "--dry-run-fixture", fixturePath, "--state", filepath.Join(dir, "s.json")},
		{"health", "check", "--dry-run-fixture", fixturePath, "--output", filepath.Join(dir, "o.json")},
		{"health", "check", "--dry-run-fixture", fixturePath, "--summary", filepath.Join(dir, "m.md")},
	} {
		var o, e bytes.Buffer
		if code := runMaint(badArgs, &o, &e); code == exitOK {
			t.Fatalf("expected rejection for args %v", badArgs)
		}
	}
}
