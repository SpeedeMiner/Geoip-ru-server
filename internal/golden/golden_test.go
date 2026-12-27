package golden

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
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
	scRow := []byte(`{"case":"scenario","status":"measured","deltas":{"P12":{"gain":{"interval_sha256":"bbb"}}}}`)

	cBase, _ := CanonicalJSONPython(baseRow)
	cSc, _ := CanonicalJSONPython(scRow)
	hBase := sha256.Sum256(cBase)
	hSc := sha256.Sum256(cSc)
	tsv := "case\trow_sha256\nbaseline\t" + hex.EncodeToString(hBase[:]) + "\nscenario\t" + hex.EncodeToString(hSc[:]) + "\n"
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
	_ = os.WriteFile(badReport, []byte(`{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":{"case":"baseline","status":"measured","stages":{"P12":{"interval_sha256":"zzz","ipv4_addresses":"1"}}},"scenarios":[{"case":"scenario","status":"measured","deltas":{"P12":{"gain":{"interval_sha256":"bbb"}}}}]}`), 0644)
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

func writeAllRequiredIntervalFiles(t *testing.T, dir string, overrides map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range RequiredIntervalFiles {
		content := "192.0.2.0/24\n2001:db8::/32\n"
		if name == "geoip_RU_BY_KZ_rir_registered_prefixes.tsv" {
			content = "country\tprefix\tregistry\tstatus\nRU\t192.0.2.0/24\tripencc\tallocated\nKZ\t2001:db8::/32\tripencc\tallocated\n"
		}
		if v, ok := overrides[name]; ok {
			content = v
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompareIntervalDirs(t *testing.T) {
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	writeAllRequiredIntervalFiles(t, exp, nil)
	writeAllRequiredIntervalFiles(t, act, nil)

	comp, err := CompareIntervalDirs(exp, act)
	if err != nil {
		t.Fatalf("expected PASS with zero SymDiff, got err=%v comp=%+v", err, comp)
	}
	if comp.ComparedFiles != len(RequiredIntervalFiles) || comp.IPv4RangesCompared == 0 || comp.IPv6RangesCompared == 0 {
		t.Fatalf("expected positive counters, got %+v", comp)
	}
	if comp.SymDiffIPv4 != 0 || comp.SymDiffIPv6 != 0 {
		t.Fatalf("expected zero symdiff, got %+v", comp)
	}

	name := "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	_ = os.WriteFile(filepath.Join(act, name), []byte("192.0.2.0/24\n198.51.100.0/24\n"), 0644)
	comp, err = CompareIntervalDirs(exp, act)
	if err == nil || comp == nil || len(comp.Mismatches) != 1 || comp.Mismatches[0].ExtraV4Cnt == 0 || comp.Mismatches[0].MissV6Cnt == 0 {
		t.Fatalf("expected bidirectional mismatch error, got comp=%+v err=%v", comp, err)
	}
}

func TestCompareIntervalDirs_TwoEmptyDirsFail(t *testing.T) {
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	_ = os.MkdirAll(exp, 0755)
	_ = os.MkdirAll(act, 0755)

	comp, err := CompareIntervalDirs(exp, act)
	if err == nil {
		t.Fatalf("expected FAIL for two empty directories, got PASS comp=%+v", comp)
	}
}

func TestCompareIntervalDirs_MissingRequiredFileInBothDirsFail(t *testing.T) {
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	writeAllRequiredIntervalFiles(t, exp, nil)
	writeAllRequiredIntervalFiles(t, act, nil)

	missing := RequiredIntervalFiles[0]
	_ = os.Remove(filepath.Join(exp, missing))
	_ = os.Remove(filepath.Join(act, missing))

	if _, err := CompareIntervalDirs(exp, act); err == nil {
		t.Fatalf("expected FAIL when required file %s is missing in both dirs", missing)
	}
}

func TestCompareIntervalDirs_FileOnlyInOneDirFail(t *testing.T) {
	t.Run("required_missing_in_actual", func(t *testing.T) {
		exp := filepath.Join(t.TempDir(), "exp")
		act := filepath.Join(t.TempDir(), "act")
		writeAllRequiredIntervalFiles(t, exp, nil)
		writeAllRequiredIntervalFiles(t, act, nil)
		_ = os.Remove(filepath.Join(act, RequiredIntervalFiles[1]))
		if _, err := CompareIntervalDirs(exp, act); err == nil {
			t.Fatal("expected FAIL when required file is missing in actual dir")
		}
	})

	t.Run("extra_interval_file_in_actual_only", func(t *testing.T) {
		exp := filepath.Join(t.TempDir(), "exp")
		act := filepath.Join(t.TempDir(), "act")
		writeAllRequiredIntervalFiles(t, exp, nil)
		writeAllRequiredIntervalFiles(t, act, nil)
		_ = os.WriteFile(filepath.Join(act, "geoip_RU_extra_prefixes.txt"), []byte("203.0.113.0/24\n"), 0644)
		if _, err := CompareIntervalDirs(exp, act); err == nil {
			t.Fatal("expected FAIL when extra interval file exists only in actual dir")
		}
	})

	t.Run("extra_cidr_file_without_keyword_in_expected_only", func(t *testing.T) {
		exp := filepath.Join(t.TempDir(), "exp")
		act := filepath.Join(t.TempDir(), "act")
		writeAllRequiredIntervalFiles(t, exp, nil)
		writeAllRequiredIntervalFiles(t, act, nil)
		_ = os.WriteFile(filepath.Join(exp, "unaccounted.txt"), []byte("203.0.113.0/24\n"), 0644)
		if _, err := CompareIntervalDirs(exp, act); err == nil {
			t.Fatal("expected FAIL when unaccounted CIDR file exists only in expected dir")
		}
	})

	t.Run("non_interval_asn_metadata_ignored", func(t *testing.T) {
		exp := filepath.Join(t.TempDir(), "exp")
		act := filepath.Join(t.TempDir(), "act")
		writeAllRequiredIntervalFiles(t, exp, nil)
		writeAllRequiredIntervalFiles(t, act, nil)
		_ = os.WriteFile(filepath.Join(act, "geoip_RU_company_asns.txt"), []byte("AS13238\tYandex\n"), 0644)
		if _, err := CompareIntervalDirs(exp, act); err != nil {
			t.Fatalf("expected non-interval ASN metadata file to be ignored, got err=%v", err)
		}
	})
}

func TestCompareIntervalDirs_SameSizePrefixSwapFailsWithCIDRs(t *testing.T) {
	exp := filepath.Join(t.TempDir(), "exp")
	act := filepath.Join(t.TempDir(), "act")
	name := "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	writeAllRequiredIntervalFiles(t, exp, map[string]string{
		name: "192.0.2.0/24\n2001:db8::/32\n",
	})
	writeAllRequiredIntervalFiles(t, act, map[string]string{
		name: "198.51.100.0/24\n2001:db8::/32\n",
	})

	comp, err := CompareIntervalDirs(exp, act)
	if err == nil {
		t.Fatal("expected FAIL on same-size prefix swap")
	}
	if comp == nil || comp.SymDiffIPv4 != 2 || len(comp.Mismatches) != 1 {
		t.Fatalf("unexpected comparison result: %+v", comp)
	}
	m := comp.Mismatches[0]
	if len(m.ExtraV4) != 1 || m.ExtraV4[0] != "198.51.100.0/24" ||
		len(m.MissingV4) != 1 || m.MissingV4[0] != "192.0.2.0/24" {
		t.Fatalf("expected exact diverging CIDRs, got %+v", m)
	}
	if !strings.Contains(err.Error(), "198.51.100.0/24") || !strings.Contains(err.Error(), "192.0.2.0/24") {
		t.Fatalf("expected error message to include diverging CIDRs, got: %s", err.Error())
	}
}

func TestCompareIntervalDirsRejectsInvalidRowsAndMissingCoverage(t *testing.T) {
	for _, bad := range []string{"garbage\n", "192.0.2.1/24\n", "2001:db8::/129\n"} {
		exp, act := t.TempDir(), t.TempDir()
		name := RequiredIntervalFiles[0]
		writeAllRequiredIntervalFiles(t, exp, map[string]string{name: bad})
		writeAllRequiredIntervalFiles(t, act, map[string]string{name: bad})
		if _, err := CompareIntervalDirs(exp, act); err == nil {
			t.Fatalf("accepted malformed interval row %q", bad)
		}
	}
	exp, act := t.TempDir(), t.TempDir()
	empty := make(map[string]string)
	for _, name := range RequiredIntervalFiles {
		empty[name] = ""
	}
	empty["geoip_RU_BY_KZ_rir_registered_prefixes.tsv"] = "country\tprefix\tregistry\tstatus\n"
	writeAllRequiredIntervalFiles(t, exp, empty)
	writeAllRequiredIntervalFiles(t, act, empty)
	if _, err := CompareIntervalDirs(exp, act); err == nil {
		t.Fatal("accepted inventories with no addresses")
	}
}

func TestCompareIntervalDirsRegionalRIR(t *testing.T) {
	exp, act := t.TempDir(), t.TempDir()
	name := "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"
	writeAllRequiredIntervalFiles(t, exp, nil)
	writeAllRequiredIntervalFiles(t, act, map[string]string{
		name: "country\tprefix\tregistry\tstatus\nBY\t198.51.100.0/24\tripencc\tallocated\nKZ\t2001:db8::/32\tripencc\tallocated\n",
	})
	comp, err := CompareIntervalDirs(exp, act)
	if err == nil || comp == nil || comp.SymDiffIPv4 != 2 || len(comp.Mismatches) != 1 || comp.Mismatches[0].File != name {
		t.Fatalf("expected regional RIR mismatch: %+v %v", comp, err)
	}
}

func TestVerifyArtifactsSHA256AndBuildManifest(t *testing.T) {
	dir := t.TempDir()
	artifacts := make(map[string]emit.ArtifactDigest)
	var sums strings.Builder
	for _, name := range emit.ClientArtifactFiles {
		data := []byte(name)
		if strings.HasSuffix(name, ".sha256sum") {
			binaryName := strings.TrimSuffix(name, ".sha256sum")
			data = []byte(artifacts[binaryName].SHA256 + "  " + binaryName + "\n")
		}
		digest := sha256Bytes(data)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		artifacts[name] = emit.ArtifactDigest{Name: name, Bytes: len(data), SHA256: digest}
		sums.WriteString(digest + "  " + name + "\n")
	}
	shaPath := filepath.Join(dir, "artifacts.sha256")
	if err := os.WriteFile(shaPath, []byte(sums.String()), 0644); err != nil {
		t.Fatal(err)
	}
	datSHA := artifacts["geoip_RU.dat"].SHA256
	if n, err := VerifyArtifactsSHA256(shaPath, dir, datSHA); err != nil || n != len(emit.ClientArtifactFiles) {
		t.Fatalf("expected PASS n=%d, got n=%d err=%v", len(emit.ClientArtifactFiles), n, err)
	}
	if _, err := VerifyArtifactsSHA256(shaPath, dir, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected wrong DAT digest to fail")
	}
	incomplete := filepath.Join(dir, "incomplete.sha256")
	if err := os.WriteFile(incomplete, []byte(datSHA+"  geoip_RU.dat\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyArtifactsSHA256(incomplete, dir, datSHA); err == nil {
		t.Fatal("accepted incomplete checksum inventory")
	}
	unsorted := filepath.Join(dir, "unsorted.sha256")
	lines := strings.Split(strings.TrimSuffix(sums.String(), "\n"), "\n")
	lines[0], lines[1] = lines[1], lines[0]
	if err := os.WriteFile(unsorted, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyArtifactsSHA256(unsorted, dir, ""); err == nil {
		t.Fatal("accepted unsorted checksum inventory")
	}
	stages := make(map[string]emit.StageManifestEntry)
	for _, name := range policy.StageNames() {
		stages[name] = emit.StageManifestEntry{IntervalSHA256: strings.Repeat("a", 64)}
	}
	bm := emit.BuildManifest{
		Schema:          "v42-build-manifest-v1",
		Artifacts:       artifacts,
		ArtifactsSHA256: sha256Bytes([]byte(sums.String())),
		Stages:          stages,
		SelfChecks: policy.BuildSelfChecks{
			AllPassed: true, MandatoryNonEmpty: true, CoreCorporateNonEmpty: true,
			PrivateNonEmptyBothFam: true, FinalRUNonEmptyBothFam: true, FinalDisjointPrivate: true,
			FinalDisjointHardBlocks: true, FinalDisjointMandatory: true, FinalDisjointAdmission: true,
			StageDigestsMatchSummary: true,
		},
	}
	bmPath := filepath.Join(dir, "build-manifest.json")
	repPath := filepath.Join(dir, "loo-report.json")
	writeJSON := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON(bmPath, bm)
	writeJSON(repPath, map[string]any{"baseline": map[string]any{"stages": stages}})
	if checked, err := VerifyBuildManifest(bmPath, dir, repPath); err != nil || checked != 13 {
		t.Fatalf("expected PASS checked=13, got checked=%d err=%v", checked, err)
	}
	validSHA := bm.ArtifactsSHA256
	bm.ArtifactsSHA256 = strings.Repeat("0", 64)
	writeJSON(bmPath, bm)
	if _, err := VerifyBuildManifest(bmPath, dir, repPath); err == nil {
		t.Fatal("accepted unbound checksum inventory")
	}
	bm.ArtifactsSHA256 = validSHA
	bm.SelfChecks.FinalDisjointPrivate = false
	writeJSON(bmPath, bm)
	if _, err := VerifyBuildManifest(bmPath, dir, repPath); err == nil {
		t.Fatal("accepted failed individual self-check")
	}
	bm.SelfChecks.FinalDisjointPrivate = true
	delete(stages, "P02")
	writeJSON(bmPath, bm)
	if _, err := VerifyBuildManifest(bmPath, dir, repPath); err == nil {
		t.Fatal("accepted incomplete build stage inventory")
	}
	stages["P02"] = emit.StageManifestEntry{IntervalSHA256: strings.Repeat("b", 64)}
	writeJSON(bmPath, bm)
	if _, err := VerifyBuildManifest(bmPath, dir, repPath); err == nil {
		t.Fatal("accepted changed stage digest")
	}
	stages["P02"] = emit.StageManifestEntry{IntervalSHA256: strings.Repeat("a", 64)}
	delete(artifacts, "geoip_RU.mrs")
	writeJSON(bmPath, bm)
	if _, err := VerifyBuildManifest(bmPath, dir, repPath); err == nil {
		t.Fatal("accepted incomplete build artifact inventory")
	}
}
