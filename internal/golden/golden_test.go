package golden

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalJSONPython(t *testing.T) {
	raw := []byte(`{"z":1,"a":{"d":true,"c":"hi<>&"},"b":"é"}`)
	got, err := CanonicalJSONPython(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"c":"hi<>&","d":true},"b":"\u00e9","z":1}`
	if string(got) != want {
		t.Fatalf("CanonicalJSONPython:\n got: %s\nwant: %s", string(got), want)
	}
}

func writeTestGoldenFixture(t *testing.T, dir string) (goldenDir, reportPath string) {
	t.Helper()
	goldenDir = filepath.Join(dir, "golden")
	if err := os.MkdirAll(goldenDir, 0755); err != nil {
		t.Fatal(err)
	}
	baseRow := []byte(`{"case":"baseline","status":"measured","stages":{"P12":{"interval_sha256":"aaa","ipv4_addresses":"1"}}}`)
	scRow := []byte(`{"case":"hydra","status":"measured","deltas":{"P12":{"gain":{"interval_sha256":"bbb"}}}}`)

	cBase, _ := CanonicalJSONPython(baseRow)
	cSc, _ := CanonicalJSONPython(scRow)
	hBase := sha256.Sum256(cBase)
	hSc := sha256.Sum256(cSc)
	tsv := "case\trow_sha256\nbaseline\t" + hex.EncodeToString(hBase[:]) + "\nhydra\t" + hex.EncodeToString(hSc[:]) + "\n"
	tsvBytes := []byte(tsv)
	if err := os.WriteFile(filepath.Join(goldenDir, "expected_loo.tsv"), tsvBytes, 0644); err != nil {
		t.Fatal(err)
	}
	hTSV := sha256.Sum256(tsvBytes)
	man := Manifest{
		Schema:            "v42-loo-golden-v1",
		SnapshotID:        "test.1",
		ExpectedLOOSHA256: hex.EncodeToString(hTSV[:]),
	}
	manBytes, _ := json.Marshal(man)
	if err := os.WriteFile(filepath.Join(goldenDir, "manifest.v1.json"), manBytes, 0644); err != nil {
		t.Fatal(err)
	}
	reportPath = filepath.Join(dir, "report.json")
	report := `{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":` + string(baseRow) + `,"scenarios":[` + string(scRow) + `]}`
	if err := os.WriteFile(reportPath, []byte(report), 0644); err != nil {
		t.Fatal(err)
	}
	return goldenDir, reportPath
}

func TestVerifyGoldenChecks(t *testing.T) {
	dir := t.TempDir()
	goldenDir, reportPath := writeTestGoldenFixture(t, dir)

	// Happy path
	res, err := Verify(VerifyOptions{GoldenDir: goldenDir, ReportPath: reportPath})
	if err != nil || res.Status != "PASS" || res.CheckedRows != 2 {
		t.Fatalf("expected PASS, got res=%+v err=%v", res, err)
	}

	// Failure mode 1: modified stage digest
	badReport := filepath.Join(dir, "bad_report.json")
	_ = os.WriteFile(badReport, []byte(`{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":{"case":"baseline","status":"measured","stages":{"P12":{"interval_sha256":"zzz","ipv4_addresses":"1"}}},"scenarios":[{"case":"hydra","status":"measured","deltas":{"P12":{"gain":{"interval_sha256":"bbb"}}}}]}`), 0644)
	if res, err := Verify(VerifyOptions{GoldenDir: goldenDir, ReportPath: badReport}); err == nil || len(res.MismatchedCases) != 1 || res.MismatchedCases[0] != "baseline" {
		t.Fatalf("expected baseline mismatch, got res=%+v err=%v", res, err)
	}

	// Failure mode 2: missing row
	missReport := filepath.Join(dir, "miss_report.json")
	_ = os.WriteFile(missReport, []byte(`{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":{"case":"baseline","status":"measured","stages":{"P12":{"interval_sha256":"aaa","ipv4_addresses":"1"}}},"scenarios":[]}`), 0644)
	if _, err := Verify(VerifyOptions{GoldenDir: goldenDir, ReportPath: missReport}); err == nil {
		t.Fatal("expected missing row error")
	}

	// Failure mode 3: tampered expected_loo.tsv SHA-256
	_ = os.WriteFile(filepath.Join(goldenDir, "expected_loo.tsv"), []byte("case\trow_sha256\n"), 0644)
	if _, err := Verify(VerifyOptions{GoldenDir: goldenDir, ReportPath: reportPath}); err == nil {
		t.Fatal("expected TSV SHA-256 mismatch error")
	}
}

func TestCompareIntervalDirs(t *testing.T) {
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	_ = os.MkdirAll(exp, 0755)
	_ = os.MkdirAll(act, 0755)

	name := "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	_ = os.WriteFile(filepath.Join(exp, name), []byte("192.0.2.0/24\n2001:db8::/32\n"), 0644)
	_ = os.WriteFile(filepath.Join(act, name), []byte("192.0.2.0/24\n2001:db8::/32\n"), 0644)

	m, err := CompareIntervalDirs(exp, act)
	if err != nil || len(m) != 0 {
		t.Fatalf("expected zero SymDiff, got %+v err=%v", m, err)
	}

	_ = os.WriteFile(filepath.Join(act, name), []byte("192.0.2.0/24\n198.51.100.0/24\n"), 0644)
	m, err = CompareIntervalDirs(exp, act)
	if err != nil || len(m) != 1 || m[0].ExtraV4Cnt == 0 || m[0].MissV6Cnt == 0 {
		t.Fatalf("expected bidirectional mismatch, got %+v err=%v", m, err)
	}
}
