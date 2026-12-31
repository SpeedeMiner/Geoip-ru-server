package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
)

func TestReplayModeFlagsCompatibility(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dir := t.TempDir()
	code := runReplay([]string{"--inputs-dir", dir, "--out-dir", filepath.Join(dir, "out"), "--core-blocks", "--native-upstream", "--strict-sha256=false", "--extract-normalized=false"}, &stdout, &stderr)
	if code != exitIntegrity || !strings.Contains(stderr.String(), "v42-core-v2 replay requires strict input verification and normalized extraction") {
		t.Fatalf("deprecated mode flags were not accepted as no-ops: code=%d stderr=%s", code, stderr.String())
	}

	stderr.Reset()
	code = runReplay([]string{"--core-upstream"}, &stdout, &stderr)
	if code != exitIOError || !strings.Contains(stderr.String(), "--core-upstream is unsupported; v42 always uses the native Core inventory") {
		t.Fatalf("--core-upstream was not rejected clearly: code=%d stderr=%s", code, stderr.String())
	}
}

func TestCLISubcommandsAndExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Unknown subcommand -> 1
	if code := run([]string{"unknown"}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("expected exit 1 for unknown subcommand, got %d", code)
	}

	// verify-golden happy path -> 0, tampered -> 2
	dir := t.TempDir()
	gdir := filepath.Join(dir, "golden")
	_ = os.MkdirAll(gdir, 0755)
	row := []byte(`{"case":"baseline","status":"measured"}`)
	canon, _ := golden.CanonicalJSONPython(row)
	hRow := sha256.Sum256(canon)
	tsv := []byte("case\trow_sha256\nbaseline\t" + hex.EncodeToString(hRow[:]) + "\n")
	_ = os.WriteFile(filepath.Join(gdir, "expected_loo.tsv"), tsv, 0644)
	hTSV := sha256.Sum256(tsv)
	man, _ := json.Marshal(golden.Manifest{Schema: "v42-loo-golden-v1", SnapshotID: "s.1", ExpectedLOOSHA256: hex.EncodeToString(hTSV[:])})
	_ = os.WriteFile(filepath.Join(gdir, "manifest.v1.json"), man, 0644)
	rep := filepath.Join(dir, "report.json")
	_ = os.WriteFile(rep, []byte(`{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":{"case":"baseline","status":"measured"},"scenarios":[]}`), 0644)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--golden-dir", gdir, "--report", rep, "--json-summary"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}

	for _, flag := range []string{"--artifacts-sha256", "--build-manifest"} {
		for _, jsonMode := range []bool{false, true} {
			stdout.Reset()
			stderr.Reset()
			args := []string{"verify-golden", "--golden-dir", gdir, "--report", rep, flag, filepath.Join(dir, "missing")}
			if jsonMode {
				args = append(args, "--json-summary")
			}
			code := run(args, &stdout, &stderr)
			if code != exitIntegrity || strings.Contains(stdout.String(), "PASS") {
				t.Errorf("%s json=%v: code=%d stdout=%s stderr=%s", flag, jsonMode, code, stdout.String(), stderr.String())
			}
			if jsonMode {
				var result golden.VerifyResult
				if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Status != "FAIL" || result.Reason == "" {
					t.Errorf("expected JSON FAIL with reason: %+v err=%v", result, err)
				}
			}
		}
	}

	// Tampered TSV -> exit 2
	_ = os.WriteFile(filepath.Join(gdir, "expected_loo.tsv"), []byte("bad"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--golden-dir", gdir, "--report", rep}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 on tampered TSV, got %d", code)
	}
}

func TestCLIReplayStrictSHA256ExitCode2(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Missing provenance file
	emptyInputs := filepath.Join(t.TempDir(), "empty-in")
	_ = os.MkdirAll(emptyInputs, 0755)
	outDir := filepath.Join(t.TempDir(), "out")
	if code := run([]string{"replay", "--inputs-dir", emptyInputs, "--out-dir", outDir, "--as-of", "2026-12-10", "--strict-sha256=true", "--core-blocks"}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for missing provenance, got %d stderr=%s", code, stderr.String())
	}

	// Malformed provenance row
	badRowInputs := filepath.Join(t.TempDir(), "badrow-in")
	_ = os.MkdirAll(badRowInputs, 0755)
	_ = os.WriteFile(filepath.Join(badRowInputs, "geoip_RU_input_provenance.tsv"), []byte("LOCAL_FILE\tSHA256\nonly_one_col\n"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"replay", "--inputs-dir", badRowInputs, "--out-dir", outDir, "--as-of", "2026-12-10", "--strict-sha256=true", "--core-blocks"}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for malformed provenance row, got %d stderr=%s", code, stderr.String())
	}

	// 1-byte SHA-256 mismatch
	mismatchInputs := filepath.Join(t.TempDir(), "mismatch-in")
	_ = os.MkdirAll(mismatchInputs, 0755)
	orig := []byte("abc\n")
	sum := sha256.Sum256(orig)
	_ = os.WriteFile(filepath.Join(mismatchInputs, "f.txt"), []byte("abC\n"), 0644)
	_ = os.WriteFile(filepath.Join(mismatchInputs, "geoip_RU_input_provenance.tsv"), []byte("LOCAL_FILE\tSHA256\nf.txt\t"+hex.EncodeToString(sum[:])+"\n"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"replay", "--inputs-dir", mismatchInputs, "--out-dir", outDir, "--as-of", "2026-12-10", "--strict-sha256=true", "--core-blocks"}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for SHA-256 mismatch, got %d stderr=%s", code, stderr.String())
	}
}

func TestCLICompareIntervalsExitCode2(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Two empty dirs -> exit 2
	expEmpty := filepath.Join(t.TempDir(), "exp-empty")
	actEmpty := filepath.Join(t.TempDir(), "act-empty")
	_ = os.MkdirAll(expEmpty, 0755)
	_ = os.MkdirAll(actEmpty, 0755)
	if code := run([]string{"verify-golden", "--compare-intervals", expEmpty, "--out-dir", actEmpty, "--json-summary"}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for two empty dirs, got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Populate required files
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	_ = os.MkdirAll(exp, 0755)
	_ = os.MkdirAll(act, 0755)
	for _, name := range golden.RequiredIntervalFiles {
		content := "192.0.2.0/24\n2001:db8::/32\n"
		if name == "geoip_RU_BY_KZ_rir_registered_prefixes.tsv" {
			content = "country\tprefix\tregistry\tstatus\nRU\t192.0.2.0/24\tripencc\tallocated\nKZ\t2001:db8::/32\tripencc\tallocated\n"
		}
		_ = os.WriteFile(filepath.Join(exp, name), []byte(content), 0644)
		_ = os.WriteFile(filepath.Join(act, name), []byte(content), 0644)
	}
	for _, flag := range []string{"--golden-dir", "--report"} {
		if code := run([]string{"verify-golden", flag, "missing", "--compare-intervals", exp, "--out-dir", act}, &stdout, &stderr); code != exitIOError {
			t.Fatalf("incomplete golden flags must not fall back to interval-only mode: %d", code)
		}
	}

	for _, flag := range []string{"--release-manifest", "--artifacts-sha256", "--build-manifest"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"verify-golden", "--compare-intervals", exp, "--out-dir", act, flag, "missing"}, &stdout, &stderr); code != exitIOError || strings.Contains(stdout.String(), "PASS") {
			t.Errorf("interval-only mode silently ignored %s: code=%d stdout=%s", flag, code, stdout.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--compare-intervals", exp, "--out-dir", act}, &stdout, &stderr); code != exitOK {
		t.Fatalf("valid interval-only verification failed: %d %s", code, stderr.String())
	}

	// Missing required file in both dirs -> exit 2
	_ = os.Remove(filepath.Join(exp, golden.RequiredIntervalFiles[0]))
	_ = os.Remove(filepath.Join(act, golden.RequiredIntervalFiles[0]))
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--compare-intervals", exp, "--out-dir", act}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for required file missing in both dirs, got %d stderr=%s", code, stderr.String())
	}
	_ = os.WriteFile(filepath.Join(exp, golden.RequiredIntervalFiles[0]), []byte("192.0.2.0/24\n2001:db8::/32\n"), 0644)
	_ = os.WriteFile(filepath.Join(act, golden.RequiredIntervalFiles[0]), []byte("192.0.2.0/24\n2001:db8::/32\n"), 0644)

	// Extra file only in one dir -> exit 2
	extra := filepath.Join(act, "geoip_RU_extra_prefixes.txt")
	_ = os.WriteFile(extra, []byte("203.0.113.0/24\n"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--compare-intervals", exp, "--out-dir", act}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for extra file in one dir, got %d stderr=%s", code, stderr.String())
	}
	_ = os.Remove(extra)

	// Same-size 1-prefix swap -> exit 2 with diverging CIDRs printed
	swapName := "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	_ = os.WriteFile(filepath.Join(act, swapName), []byte("198.51.100.0/24\n2001:db8::/32\n"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--compare-intervals", exp, "--out-dir", act}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 for prefix swap, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "198.51.100.0/24") || !strings.Contains(stderr.String(), "192.0.2.0/24") {
		t.Fatalf("expected diverging CIDRs in stderr, got: %s", stderr.String())
	}
}

func TestSourceHealthReviewedDigestCLI(t *testing.T) {
	valid := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, event, mode, digest, reason string
	}{
		{"PR bind", "pull_request", "--bind-health", valid, "REVIEWED_SEMANTIC_DRIFT_MISMATCH"},
		{"PR check", "pull_request", "--check-health", valid, "REVIEWED_SEMANTIC_DRIFT_MISMATCH"},
		{"malformed", "workflow_dispatch", "--bind-health", "invalid", "REVIEWED_SEMANTIC_DRIFT_MISMATCH"},
		{"uppercase", "workflow_dispatch", "--check-health", strings.ToUpper(valid), "REVIEWED_SEMANTIC_DRIFT_MISMATCH"},
		{"valid format proceeds to input checks", "workflow_dispatch", "--check-health", valid, "MANDATORY_SOURCE_INVALID"},
		{"no digest proceeds to input checks", "pull_request", "--bind-health", "", "MANDATORY_SOURCE_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_EVENT_NAME", tc.event)
			var stdout, stderr bytes.Buffer
			code := runSourceHealth([]string{tc.mode, "--reviewed-semantic-drift-sha256", tc.digest}, &stdout, &stderr)
			if code != exitGuard || !strings.Contains(stdout.String(), tc.reason) {
				t.Fatalf("expected guard failure %s, got %d: %s %s", tc.reason, code, stdout.String(), stderr.String())
			}
		})
	}
	var stdout, stderr bytes.Buffer
	if code := runSourceHealth([]string{"--print-healthy-tag", "--reviewed-semantic-drift-sha256", valid}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("unexpected digest for tag lookup: exit %d", code)
	}
}

func TestValidateTelegramRejectsTrailingArguments(t *testing.T) {
	feed := filepath.Join(t.TempDir(), "telegram.txt")
	if err := os.WriteFile(feed, []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", "telegram", "--official-feed", feed}, &stdout, &stderr); code != exitOK {
		t.Fatalf("feed-only check failed: %d %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "telegram", "--official-feed", feed, "unexpected", "--geoip", "missing.dat"}, &stdout, &stderr); code != exitIOError || strings.Contains(stdout.String(), "PASS") {
		t.Fatalf("DAT check silently skipped: %d %s", code, stdout.String())
	}
}
