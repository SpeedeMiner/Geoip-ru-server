package audit

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func makeSpace(t *testing.T, cidrs ...string) ipset.Space {
	t.Helper()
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

func TestGroundTruthUnknownNeverImprovesMetrics(t *testing.T) {
	dir := t.TempDir()
	panelPath := writeGTPanel(t, dir, []string{
		"ru_a\t198.51.100.1/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tA\tmanual\t2026-12-01T00:00:00Z\ta\t0",
		"ru_b\t198.51.100.2/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tB\tmanual\t2026-12-01T00:00:00Z\tb\t0",
		"px_c\t203.0.113.1/32\tipv4\tFOREIGN_AND_GLOBAL_SERVICES\tPROXY\tHOST\tC\tmanual\t2026-12-01T00:00:00Z\tc\t0",
		"priv_d\t10.0.0.0/8\tipv4\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tPriv\tiana\t2026-12-01T00:00:00Z\tp\t0",
	})
	panel, err := ReadGroundTruthPanel(panelPath)
	if err != nil {
		t.Fatal(err)
	}

	cand := map[string]ipset.Space{
		"RU":      makeSpace(t, "198.51.100.1/32"),
		"PRIVATE": makeSpace(t, "10.0.0.0/8"),
	}
	before := EvaluateGroundTruthWithAvailability(panel, cand, nil)
	if before.Overall.SampleSize != 3 || before.Overall.Unknown != 0 || !before.Overall.MetricsComplete {
		t.Fatalf("unexpected before metrics: %+v", before.Overall)
	}

	// Mark ru_b (which was FN) as UNKNOWN. Recall jumps 0.5 -> 1.0, but must be flagged as masked.
	after := EvaluateGroundTruthWithAvailability(panel, cand, map[string]bool{"ru_b": true})
	if after.Overall.SampleSize != 2 || after.Overall.Unknown != 1 || after.Overall.MetricsComplete {
		t.Fatalf("unexpected after metrics: %+v", after.Overall)
	}
	if after.Overall.RecallLowerBound.Value == nil || *after.Overall.RecallLowerBound.Value != 0.5 {
		t.Fatalf("expected recall_lower_bound=0.5, got %+v", after.Overall.RecallLowerBound)
	}
	delta := CompareQualityMetrics(before.Overall, after.Overall)
	if !delta.SourceFailureMasked || delta.Improved {
		t.Fatalf("source failure must mask apparent improvement: %+v", delta)
	}

	md := RenderGroundTruthMarkdown(&GroundTruthReport{PanelSHA256: "abc", Candidate: after})
	for _, want := range []string{"Sample", "UNKNOWN", "unavailable observations never improve metrics"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestLocalizeRegressionAndVerifyFix(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Write rule table matching regressed RU prefix.
	exclContent := "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n198.51.100.0/24\tRU\tDE\t64512\t2027-01-01\n"
	if err := os.WriteFile(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"), []byte(exclContent), 0o644); err != nil {
		t.Fatal(err)
	}
	// Write build manifests with stage divergence at P08.
	baseBM := filepath.Join(dir, "base-bm.json")
	candBM := filepath.Join(dir, "cand-bm.json")
	_ = os.WriteFile(baseBM, []byte(`{"stages":{"P01":{"interval_sha256":"aaa"},"P08":{"interval_sha256":"bbb"}}}`), 0o644)
	_ = os.WriteFile(candBM, []byte(`{"stages":{"P01":{"interval_sha256":"aaa"},"P08":{"interval_sha256":"ccc"}}}`), 0o644)

	// Write CAS indexes showing input drift.
	baseCAS := filepath.Join(dir, "base-cas.json")
	candCAS := filepath.Join(dir, "cand-cas.json")
	bIdx, _ := json.Marshal(cas.Index{Objects: map[string]replay.ReleaseAsset{"feed.txt": {SHA256: strings.Repeat("1", 64)}}})
	cIdx, _ := json.Marshal(cas.Index{Objects: map[string]replay.ReleaseAsset{"feed.txt": {SHA256: strings.Repeat("2", 64)}}})
	_ = os.WriteFile(baseCAS, bIdx, 0o644)
	_ = os.WriteFile(candCAS, cIdx, 0o644)

	panelPath := writeGTPanel(t, dir, []string{
		"ru_core\t198.51.100.1/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tCore\tmanual\t2026-12-01T00:00:00Z\tcore\t0",
		"px_cdn\t203.0.113.1/32\tipv4\tFOREIGN_AND_GLOBAL_SERVICES\tPROXY\tHOST\tCDN\tmanual\t2026-12-01T00:00:00Z\tcdn\t0",
		"priv_10\t10.0.0.0/8\tipv4\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tPriv\tiana\t2026-12-01T00:00:00Z\tpriv\t0",
	})
	panel, err := ReadGroundTruthPanel(panelPath)
	if err != nil {
		t.Fatal(err)
	}

	baseline := map[string]ipset.Space{
		"RU":      makeSpace(t, "198.51.100.0/24"),
		"PRIVATE": makeSpace(t, "10.0.0.0/8"),
	}
	// Regression: ru_core dropped (FN -> Recall drop) and px_cdn leaked (FP -> Precision drop).
	candidate := map[string]ipset.Space{
		"RU":      makeSpace(t, "203.0.113.0/24"),
		"PRIVATE": makeSpace(t, "10.0.0.0/8"),
	}
	looRep := &policy.Report{
		Scenarios: []policy.Row{
			{
				Case:   "regional-exclusions",
				Status: "measured",
				Deltas: map[string]policy.Delta{
					"P12": {Gain: policy.SpaceSummary{IPv4: "256"}},
				},
			},
		},
	}

	loc, err := LocalizeRegression(RegressionLocalizationOptions{
		Panel:                  panel,
		BaselineSpaces:         baseline,
		CandidateSpaces:        candidate,
		LOOReport:              looRep,
		CounterfactualSpaces:   map[string]map[string]ipset.Space{"without:regional-exclusions": baseline},
		BaselineBuildManifest:  baseBM,
		CandidateBuildManifest: candBM,
		DataDir:                dataDir,
		BaselineCASIndex:       baseCAS,
		CandidateCASIndex:      candCAS,
	})
	if err != nil {
		t.Fatalf("LocalizeRegression failed: %v", err)
	}
	if loc.Status != "REGRESSION_LOCALIZED" || len(loc.Regressions) != 2 {
		t.Fatalf("unexpected localization report: %+v", loc)
	}
	if loc.CommitAttribution.Classification != "LOCKED_INPUT_DRIFT" || len(loc.CommitAttribution.ChangedCASObjects) != 1 {
		t.Fatalf("unexpected commit attribution: %+v", loc.CommitAttribution)
	}
	if len(loc.DivergedStages) != 1 || loc.DivergedStages[0] != "P08" {
		t.Fatalf("unexpected diverged stages: %v", loc.DivergedStages)
	}
	var sawRule, sawCF bool
	for _, r := range loc.Regressions {
		if r.EntryID == "ru_core" {
			for _, m := range r.MatchingRules {
				if m.File == "v41-regional-admission-exclusions.tsv" && m.Line == 2 {
					sawRule = true
				}
			}
			for _, s := range r.SuspectedSources {
				if s.Basis == "COUNTERFACTUAL_EXACT" && s.RestoresExpectedRoute {
					sawCF = true
				}
			}
		}
	}
	if !sawRule || !sawCF {
		t.Fatalf("expected rule match and exact counterfactual match: %+v", loc.Regressions)
	}

	// Verify incomplete fix fails.
	inc, err := VerifyRegressionFix(loc, FixVerificationOptions{Panel: panel, FixedSpaces: candidate})
	if err != nil || inc.Verified || inc.Status != "FIX_INCOMPLETE" {
		t.Fatalf("expected FIX_INCOMPLETE, got %+v err=%v", inc, err)
	}

	// Verify masked fix fails.
	masked, err := VerifyRegressionFix(loc, FixVerificationOptions{
		Panel:            panel,
		FixedSpaces:      baseline,
		FixedUnavailable: map[string]bool{"ru_core": true},
	})
	if err != nil || masked.Verified || masked.Status != "SOURCE_UNAVAILABLE_MASKED" {
		t.Fatalf("expected SOURCE_UNAVAILABLE_MASKED, got %+v err=%v", masked, err)
	}

	// Verify clean fix succeeds.
	okRep, err := VerifyRegressionFix(loc, FixVerificationOptions{Panel: panel, FixedSpaces: baseline})
	if err != nil || !okRep.Verified || okRep.Status != "VERIFIED_FIXED" {
		t.Fatalf("expected VERIFIED_FIXED, got %+v err=%v", okRep, err)
	}
}

func TestBisectCommitRegression(t *testing.T) {
	commits := []string{"c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7"}
	firstBad, steps, err := BisectCommitRegression(commits, func(commit string) (bool, error) {
		return commit >= "c5", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if firstBad != "c5" || steps > 4 {
		t.Fatalf("expected c5 in <=4 steps, got %s in %d steps", firstBad, steps)
	}
}

var _ = bytes.Buffer{}
