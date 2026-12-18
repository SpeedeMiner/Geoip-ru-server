package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildValidVPNGateFixtureJSON(hostLeak bool) string {
	exitIP1 := "95.165.10.10"
	if hostLeak {
		exitIP1 = "34.120.10.10"
	}
	return `{
  "schema": "v42-vpn-exact-probe-fixture-v1",
  "snapshot": {
    "release_sha": "` + strings.Repeat("a", 40) + `",
    "manifest_sha256": "` + strings.Repeat("b", 64) + `",
    "dat_sha256": "` + strings.Repeat("c", 64) + `"
  },
  "approved_targets": [
    {"id": "svc-ru", "ip": "77.88.55.80", "prefix": "77.88.55.0/24", "domain": "example.ru", "port": 443}
  ],
  "targets": [
    {"id": "svc-ru", "ip": "77.88.55.80", "prefix": "77.88.55.0/24", "domain": "example.ru", "port": 443}
  ],
  "membership_by_ip": {
    "77.88.55.80": "RU"
  },
  "host_baseline": {
    "ipv4": "34.120.10.10",
    "asn": 15169,
    "country": "US"
  },
  "expected_country": "RU",
  "max_attempts": 3,
  "watchdog": {
    "attempt_timeout_ms": 60000,
    "kill_after_ms": 1000,
    "collection_budget_ms": 300000,
    "probe_timeout_ms": 5000,
    "outer_safety_bound_ms": 70000
  },
  "preflight_env": {
    "isolated_namespace": "v41-vpn-Ab12Cd34",
    "namespace_inode": 4026532999,
    "named_namespace_inode": 4026532999,
    "host_init_namespace_inode": 4026531840,
    "privileged_in_namespace": true,
    "has_timeout_tool": true,
    "has_kill_tool": true,
    "watchdog_self_test": {
      "parent_pid": 101,
      "child_pid": 102,
      "parent_pgid": 101,
      "child_pgid": 101,
      "parent_sid": 101,
      "child_sid": 101,
      "term_signal_sent": true,
      "kill_signal_sent": true,
      "exit_code": 124,
      "elapsed_ms": 3100,
      "outer_bound_ms": 8000
    }
  },
  "attempts": [
    {
      "profile": {"id": "p1", "catalog": "vpnobratno", "relay_ip": "95.165.10.1", "port": 1194, "protocol": "udp"},
      "preflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "` + exitIP1 + `", "asn": "AS12389", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "` + exitIP1 + `", "asn": "12389", "country": "RU"}
      ],
      "preflight_control_http": 200,
      "postflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "` + exitIP1 + `", "asn": "AS12389", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "` + exitIP1 + `", "asn": "12389", "country": "RU"}
      ],
      "postflight_control_http": 200,
      "observations": {
        "svc-ru": {
          "id": "svc-ru", "ip": "77.88.55.80", "prefix": "77.88.55.0/24", "domain": "example.ru", "port": 443,
          "dns": "DNS_ANSWER", "tcp": "TCP_OK", "tls": "TLS_OK", "http": "HTTP_OK",
          "dns_a": ["77.88.55.80"], "dns_aaaa": [], "dns_matches_target": true, "http_status": 200,
          "errors": {}, "ipv6_transport": "NOT_TESTED"
        }
      }
    },
    {
      "profile": {"id": "p2", "catalog": "vpngate", "relay_ip": "95.165.20.1", "port": 1194, "protocol": "udp"},
      "preflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "95.165.20.20", "asn": "AS8359", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "95.165.20.20", "asn": "8359", "country": "RU"}
      ],
      "preflight_control_http": 200,
      "postflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "95.165.20.20", "asn": "AS8359", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "95.165.20.20", "asn": "8359", "country": "RU"}
      ],
      "postflight_control_http": 200,
      "observations": {
        "svc-ru": {
          "id": "svc-ru", "ip": "77.88.55.80", "prefix": "77.88.55.0/24", "domain": "example.ru", "port": 443,
          "dns": "DNS_ANSWER", "tcp": "TCP_OK", "tls": "TLS_OK", "http": "HTTP_OK",
          "dns_a": ["77.88.55.80"], "dns_aaaa": [], "dns_matches_target": true, "http_status": 200,
          "errors": {}, "ipv6_transport": "NOT_TESTED"
        }
      }
    },
    {
      "profile": {"id": "p3", "catalog": "vpnobratno", "relay_ip": "95.165.30.1", "port": 1194, "protocol": "udp"},
      "preflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "95.165.30.30", "asn": "AS31133", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "95.165.30.30", "asn": "31133", "country": "RU"}
      ],
      "preflight_control_http": 200,
      "postflight_samples": [
        {"source": "ipwho.is", "status": "ok", "ip": "95.165.30.30", "asn": "AS31133", "country": "RU"},
        {"source": "ipinfo.io", "status": "ok", "ip": "95.165.30.30", "asn": "31133", "country": "RU"}
      ],
      "postflight_control_http": 200,
      "observations": {
        "svc-ru": {
          "id": "svc-ru", "ip": "77.88.55.80", "prefix": "77.88.55.0/24", "domain": "example.ru", "port": 443,
          "dns": "DNS_ANSWER", "tcp": "TCP_OK", "tls": "TLS_OK", "http": "HTTP_OK",
          "dns_a": ["77.88.55.80"], "dns_aaaa": [], "dns_matches_target": true, "http_status": 200,
          "errors": {}, "ipv6_transport": "NOT_TESTED"
        }
      }
    }
  ]
}
`
}

func TestCLIProbeVPNGateDryRunFixtureHappyAndNoMutations(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "vpn_gate_fixture.json")
	orig := []byte(buildValidVPNGateFixtureJSON(false))
	if err := os.WriteFile(fixturePath, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runProbe([]string{"vpn-gate", "--dry-run-fixture", fixturePath}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code, stderr.String())
	}
	if bytes.Contains(stdout.Bytes(), []byte("\r\n")) {
		t.Fatalf("stdout must be LF-only")
	}
	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	if out["status"] != "COMPLETED" || out["reason"] != "TARGET_REACHED" ||
		out["dry_run"] != true || out["automatic_admission"] != false || out["routing_verdict"] != "UNKNOWN" {
		t.Fatalf("unexpected CLI output: %v", out)
	}

	// Verify fixture file was not mutated and no extra files were created in dir
	after, err := os.ReadFile(fixturePath)
	if err != nil || !bytes.Equal(orig, after) {
		t.Fatalf("fixture file must remain untouched")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected zero side-effect files in dir, got %d entries", len(entries))
	}
}

func TestCLIProbeVPNGateDryRunFixtureRejectsLiveFlagsAndInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(fixturePath, []byte(buildValidVPNGateFixtureJSON(true)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Host leak fixture must fail-closed with ISOLATION_ABORT
	var stdout, stderr bytes.Buffer
	code := runProbe([]string{"vpn-gate", "--dry-run-fixture", fixturePath}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exitOK for structured fail-closed report, got %d stderr=%s", code, stderr.String())
	}
	var leakOut map[string]any
	_ = json.Unmarshal(stdout.Bytes(), &leakOut)
	if leakOut["status"] != "UNKNOWN" || leakOut["reason"] != "ISOLATION_ABORT_TUNNEL_PREFLIGHT_MATCHES_HOST_IP" {
		t.Fatalf("expected host leak abort report, got %v", leakOut)
	}

	// Live/mutating flags forbidden with --dry-run-fixture
	badInvocations := [][]string{
		{"vpn-gate", "--dry-run-fixture", fixturePath, "--work", dir},
		{"vpn-gate", "--dry-run-fixture", fixturePath, "--report", filepath.Join(dir, "r.json")},
		{"vpn-gate", "prepare", "--dry-run-fixture", fixturePath},
		{"vpn-gate", "measure", "--dry-run-fixture", fixturePath},
	}
	for _, argv := range badInvocations {
		stdout.Reset()
		stderr.Reset()
		if rc := runProbe(argv, &stdout, &stderr); rc == exitOK {
			t.Fatalf("expected error for conflicting flags %v", argv)
		}
	}

	// Duplicate key and unknown field must be rejected by strict decoder
	dupPath := filepath.Join(dir, "dup.json")
	_ = os.WriteFile(dupPath, []byte(`{"schema":"v42-vpn-exact-probe-fixture-v1","schema":"v42-vpn-exact-probe-fixture-v1"}`), 0o600)
	stdout.Reset()
	stderr.Reset()
	if rc := runProbe([]string{"vpn-gate", "--dry-run-fixture", dupPath}, &stdout, &stderr); rc == exitOK {
		t.Fatalf("expected strict decoder failure on duplicate JSON keys")
	}

	unkPath := filepath.Join(dir, "unk.json")
	_ = os.WriteFile(unkPath, []byte(`{"schema":"v42-vpn-exact-probe-fixture-v1","unknown_field":123}`), 0o600)
	stdout.Reset()
	stderr.Reset()
	if rc := runProbe([]string{"vpn-gate", "--dry-run-fixture", unkPath}, &stdout, &stderr); rc == exitOK {
		t.Fatalf("expected strict decoder failure on unknown JSON field")
	}
}

func TestCLIProbeVPNWatchdogPreflightDryRunFixture(t *testing.T) {
	dir := t.TempDir()
	passPath := filepath.Join(dir, "wd_pass.json")
	passJSON := `{
  "schema": "v42-vpn-watchdog-preflight-fixture-v1",
  "watchdog": {
    "attempt_timeout_ms": 60000,
    "kill_after_ms": 1000,
    "collection_budget_ms": 300000,
    "probe_timeout_ms": 5000,
    "outer_safety_bound_ms": 70000
  },
  "preflight_env": {
    "isolated_namespace": "v41-vpn-Zz99Yy88",
    "namespace_inode": 4026532999,
    "named_namespace_inode": 4026532999,
    "host_init_namespace_inode": 4026531840,
    "privileged_in_namespace": true,
    "has_timeout_tool": true,
    "has_kill_tool": true,
    "watchdog_self_test": {
      "parent_pid": 201,
      "child_pid": 202,
      "parent_pgid": 201,
      "child_pgid": 201,
      "parent_sid": 201,
      "child_sid": 201,
      "term_signal_sent": true,
      "kill_signal_sent": true,
      "exit_code": 124,
      "elapsed_ms": 2500,
      "outer_bound_ms": 8000
    }
  }
}
`
	if err := os.WriteFile(passPath, []byte(passJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runProbe([]string{"vpn-watchdog-preflight", "--dry-run-fixture", passPath}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code, stderr.String())
	}
	if bytes.Contains(stdout.Bytes(), []byte("\r\n")) {
		t.Fatalf("stdout must be LF-only")
	}
	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	pf, ok := out["preflight"].(map[string]any)
	if !ok || pf["passed"] != true || pf["status"] != "PASS" {
		t.Fatalf("expected PASS preflight, got %v", out)
	}
}
