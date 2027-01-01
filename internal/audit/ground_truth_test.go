package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func writeGTPanel(t *testing.T, dir string, rows []string) string {
	t.Helper()
	hdr := strings.Join(gtHeader, "\t") + "\tpriority\n"
	p := filepath.Join(dir, "panel.tsv")
	if err := os.WriteFile(p, []byte(hdr+strings.Join(rows, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGroundTruthPanelValidationAndEvaluation(t *testing.T) {
	dir := t.TempDir()
	panelPath := writeGTPanel(t, dir, []string{
		"ru_v4\t198.51.100.0/24\tipv4\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tRU Core\tmanual\t2026-12-01T00:00:00Z\ttest ru\t0",
		"ru_sub_proxy\t198.51.100.128/25\tipv4\tGLOBAL_CDN_HARD_EXCLUDED\tPROXY\tPREFIX\tCDN Sub\tmanual\t2026-12-01T00:00:00Z\toverlap child\t10",
		"priv_v4\t10.0.0.0/8\tipv4\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tRFC1918\tiana\t2026-12-01T00:00:00Z\tprivate\t0",
		"obs_v6\t2001:db8::/32\tipv6\tDISPUTED_OBSERVE_ONLY\tOBSERVE\tPREFIX\tDoc\trfc\t2026-12-01T00:00:00Z\tobserve\t0",
	})

	ruSpace, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")})
	privSpace, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	datBytes, err := emit.EncodeDAT(privSpace, ruSpace)
	if err != nil {
		t.Fatal(err)
	}
	candDAT := filepath.Join(dir, "cand.dat")
	if err := os.WriteFile(candDAT, datBytes, 0644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	rep, err := RunGroundTruth(GroundTruthOptions{
		Panel:     panelPath,
		Candidate: candDAT,
	}, &out)
	if err != nil {
		t.Fatalf("RunGroundTruth failed: %v", err)
	}
	if rep.PanelEntries != 4 {
		t.Fatalf("expected 4 panel entries, got %d", rep.PanelEntries)
	}
	if rep.Candidate.Overall.TP != 1 || rep.Candidate.Overall.TN != 1 || rep.Candidate.Overall.FP != 0 || rep.Candidate.Overall.FN != 0 {
		t.Fatalf("unexpected confusion matrix: %+v", rep.Candidate.Overall)
	}
	if rep.Candidate.Overall.PrivateLeak != 0 || rep.Candidate.Overall.PrivateMissing != 0 {
		t.Fatalf("unexpected private counts: %+v", rep.Candidate.Overall)
	}

	// Regression test: candidate leaks 198.51.100.128/25 into RU -> new_false_direct -> NO_GO.
	badRU, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	badDATBytes, err := emit.EncodeDAT(privSpace, badRU)
	if err != nil {
		t.Fatal(err)
	}
	badDAT := filepath.Join(dir, "bad.dat")
	if err := os.WriteFile(badDAT, badDATBytes, 0644); err != nil {
		t.Fatal(err)
	}

	jsonOut := filepath.Join(dir, "report.json")
	mdOut := filepath.Join(dir, "report.md")
	rep2, err := RunGroundTruth(GroundTruthOptions{
		Panel:            panelPath,
		Baseline:         candDAT,
		Candidate:        badDAT,
		FailOnRegression: true,
		JSONOut:          jsonOut,
		MDOut:            mdOut,
	}, nil)
	if !errors.Is(err, ErrGroundTruthGateFailed) {
		t.Fatalf("expected ErrGroundTruthGateFailed, got %v", err)
	}
	if rep2.Gate != "NO_GO" || len(rep2.Comparison["new_false_direct"]) != 1 {
		t.Fatalf("expected NO_GO with 1 new_false_direct, got gate=%s comp=%+v", rep2.Gate, rep2.Comparison)
	}
	// Exclusive write check: running again to same jsonOut must fail.
	if _, err := RunGroundTruth(GroundTruthOptions{
		Panel:         panelPath,
		ValidatePanel: true,
		JSONOut:       jsonOut,
	}, nil); err == nil {
		t.Fatal("expected exclusive file creation error on existing jsonOut")
	}
}

func TestGroundTruthRejectsOverlapWithoutHigherPriority(t *testing.T) {
	dir := t.TempDir()
	panelPath := writeGTPanel(t, dir, []string{
		"parent\t198.51.100.0/24\tipv4\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tParent\tmanual\t2026-12-01T00:00:00Z\tp\t5",
		"child\t198.51.100.0/25\tipv4\tGLOBAL_CDN_HARD_EXCLUDED\tPROXY\tPREFIX\tChild\tmanual\t2026-12-01T00:00:00Z\tc\t5",
	})
	if _, err := ReadGroundTruthPanel(panelPath); err == nil {
		t.Fatal("expected overlap error when child priority <= parent priority")
	}
}

func TestGroundTruthValidateRepoPanel(t *testing.T) {
	panelPath := filepath.Join("..", "..", ".github", "eval", "v42-ground-truth-panel.tsv")
	if _, err := os.Stat(panelPath); err != nil {
		t.Skip("repo ground truth panel not present")
	}
	var out bytes.Buffer
	rep, err := RunGroundTruth(GroundTruthOptions{
		Panel:         panelPath,
		ValidatePanel: true,
	}, &out)
	if err != nil {
		t.Fatalf("repo panel failed validation: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if rep.PanelEntries == 0 {
		t.Fatal("expected non-empty repo panel")
	}
	entries, err := ReadGroundTruthPanel(panelPath)
	if err != nil {
		t.Fatalf("ReadGroundTruthPanel failed: %v", err)
	}
	v6Count := 0
	for _, e := range entries {
		if e.EntryID != strings.ToLower(e.EntryID) {
			t.Fatalf("uppercase entry_id in repo panel: %s", e.EntryID)
		}
		if e.TargetCIDR != strings.ToLower(e.TargetCIDR) || e.TargetCIDR != e.Prefix.String() {
			t.Fatalf("non-canonical or uppercase target_cidr in repo panel: %s", e.TargetCIDR)
		}
		if e.AF == "ipv6" {
			v6Count++
		}
	}
	if v6Count < 45 {
		t.Fatalf("expected expanded IPv6 ground-truth panel (>=45 entries), got %d", v6Count)
	}
}

func TestGroundTruthRejectsUppercaseAndDuplicateEntries(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		rows []string
	}{
		{
			"uppercase entry_id",
			[]string{"CoreV6\t2001:db8::/48\tipv6\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tCore\tmanual\t2027-01-01T00:00:00Z\tupper\t0"},
		},
		{
			"uppercase IPv6 CIDR",
			[]string{"core-v6\t2001:DB8::/48\tipv6\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tCore\tmanual\t2027-01-01T00:00:00Z\tupper\t0"},
		},
		{
			"non-canonical IPv6 CIDR",
			[]string{"core-v6\t2001:0db8::/48\tipv6\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tCore\tmanual\t2027-01-01T00:00:00Z\tnoncanon\t0"},
		},
		{
			"duplicate CIDR",
			[]string{
				"core-v6-a\t2001:db8::/48\tipv6\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tCore\tmanual\t2027-01-01T00:00:00Z\tone\t0",
				"core-v6-b\t2001:db8::/48\tipv6\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tCore\tmanual\t2027-01-01T00:00:00Z\ttwo\t0",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			panelPath := writeGTPanel(t, dir, tc.rows)
			if _, err := ReadGroundTruthPanel(panelPath); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
