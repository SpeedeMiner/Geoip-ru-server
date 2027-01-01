package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func writeTestDAT(t *testing.T, dir, name string, privCIDRs, ruCIDRs []string) string {
	t.Helper()
	build := func(cidrs []string) ipset.Space {
		var pfxs []netip.Prefix
		for _, c := range cidrs {
			pfxs = append(pfxs, netip.MustParsePrefix(c))
		}
		sp, err := ipset.FromPrefixes(pfxs)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	raw, err := emit.EncodeDAT(build(privCIDRs), build(ruCIDRs))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuditLocalizeRegressionAndVerifyFixCLI(t *testing.T) {
	dir := t.TempDir()
	panelPath := filepath.Join(dir, "panel.tsv")
	panelContent := strings.Join([]string{
		"entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\tentity_name\tprovenance_source\tverified_at\trationale\tpriority",
		"ru_pre_fn\t198.51.100.2/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tPreFN\tmanual\t2026-12-01T00:00:00Z\tpre\t0",
		"ru_core\t198.51.100.1/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tCore\tmanual\t2026-12-01T00:00:00Z\tcore\t0",
		"px_cdn\t203.0.113.1/32\tipv4\tFOREIGN_AND_GLOBAL_SERVICES\tPROXY\tHOST\tCDN\tmanual\t2026-12-01T00:00:00Z\tcdn\t0",
		"priv_10\t10.0.0.0/8\tipv4\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tPriv\tiana\t2026-12-01T00:00:00Z\tpriv\t0",
	}, "\n") + "\n"
	if err := os.WriteFile(panelPath, []byte(panelContent), 0o644); err != nil {
		t.Fatal(err)
	}

	priv := []string{"10.0.0.0/8"}
	// Baseline has pre-existing FN on ru_pre_fn; ru_core passes.
	baseDAT := writeTestDAT(t, dir, "base.dat", priv, []string{"198.51.100.1/32"})
	// Candidate drops ru_core (regression) while keeping an unrelated RU prefix so DAT is non-empty.
	candDAT := writeTestDAT(t, dir, "cand.dat", priv, []string{"198.51.100.250/32"})
	// Counterfactual restores ru_core.
	cfDAT := writeTestDAT(t, dir, "cf.dat", priv, []string{"198.51.100.1/32"})
	locOut := filepath.Join(dir, "loc.json")

	var stdout, stderr bytes.Buffer
	rc := runAudit([]string{
		"localize-regression",
		"--panel", panelPath,
		"--baseline-dat", baseDAT,
		"--candidate-dat", candDAT,
		"--counterfactual", "without:exclusions=" + cfDAT,
		"--output", locOut,
	}, &stdout, &stderr)
	if rc != exitOK {
		t.Fatalf("localize-regression failed rc=%d stderr=%s", rc, stderr.String())
	}

	rawLoc, err := os.ReadFile(locOut)
	if err != nil {
		t.Fatal(err)
	}
	var loc audit.RegressionLocalizationReport
	if err := json.Unmarshal(rawLoc, &loc); err != nil {
		t.Fatal(err)
	}
	if loc.Status != "REGRESSION_LOCALIZED" || len(loc.Regressions) != 1 || loc.Regressions[0].EntryID != "ru_core" {
		t.Fatalf("unexpected localization report: %+v", loc)
	}
	var sawCF bool
	for _, s := range loc.Regressions[0].SuspectedSources {
		if s.Scenario == "without:exclusions" && s.Basis == "COUNTERFACTUAL_EXACT" && s.RestoresExpectedRoute {
			sawCF = true
		}
	}
	if !sawCF {
		t.Fatalf("expected COUNTERFACTUAL_EXACT attribution, got %+v", loc.Regressions[0].SuspectedSources)
	}

	// Verify unavailable flag marks ru_core UNKNOWN and skips it from regressions.
	stdout.Reset()
	stderr.Reset()
	rc = runAudit([]string{
		"localize-regression",
		"--panel", panelPath,
		"--baseline-dat", baseDAT,
		"--candidate-dat", candDAT,
		"--candidate-unavailable", "ru_core",
	}, &stdout, &stderr)
	if rc != exitOK {
		t.Fatalf("localize-regression with unavailable failed rc=%d stderr=%s", rc, stderr.String())
	}
	var maskedLoc audit.RegressionLocalizationReport
	if err := json.Unmarshal(stdout.Bytes(), &maskedLoc); err != nil {
		t.Fatal(err)
	}
	if maskedLoc.Status != "NO_REGRESSION" || !maskedLoc.MetricsDelta.SourceFailureMasked || maskedLoc.CandidateMetrics.Unknown != 1 {
		t.Fatalf("expected UNKNOWN masking flags, got %+v", maskedLoc)
	}

	// Verify fix succeeds cleanly when baseline DAT is passed (ignoring pre-existing FN on ru_pre_fn).
	stdout.Reset()
	stderr.Reset()
	rc = runAudit([]string{
		"verify-fix",
		"--localization", locOut,
		"--panel", panelPath,
		"--baseline-dat", baseDAT,
		"--fixed-dat", baseDAT,
		"--fail-on-unverified",
	}, &stdout, &stderr)
	if rc != exitOK {
		t.Fatalf("verify-fix clean failed rc=%d stderr=%s stdout=%s", rc, stderr.String(), stdout.String())
	}
	var fixOK audit.FixVerificationReport
	if err := json.Unmarshal(stdout.Bytes(), &fixOK); err != nil {
		t.Fatal(err)
	}
	if !fixOK.Verified || fixOK.Status != "VERIFIED_FIXED" || len(fixOK.NewRegressionIDs) != 0 {
		t.Fatalf("unexpected clean verify-fix report: %+v", fixOK)
	}

	// Verify fix fails with exitIntegrity on unfixed DAT when --fail-on-unverified is set.
	stdout.Reset()
	stderr.Reset()
	rc = runAudit([]string{
		"verify-fix",
		"--localization", locOut,
		"--panel", panelPath,
		"--baseline-dat", baseDAT,
		"--fixed-dat", candDAT,
		"--fail-on-unverified",
	}, &stdout, &stderr)
	if rc != exitIntegrity {
		t.Fatalf("expected exitIntegrity on unfixed DAT, got rc=%d stderr=%s", rc, stderr.String())
	}
}
