package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertIntegrityExit2(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected integrity error with exit code 2, got nil")
	}
	var ec *ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 2 {
		t.Fatalf("expected ExitCodeError with Code=2, got %T: %v", err, err)
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestVerifyLockedInputs_ProvenanceHappyPath(t *testing.T) {
	dir := t.TempDir()
	b1 := []byte("alpha\n")
	b2 := []byte("bravo\n")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), b1, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), b2, 0644); err != nil {
		t.Fatal(err)
	}
	tsv := "SOURCE\tLOCAL_FILE\tSHA256\tSTATUS\n" +
		"A\ta.txt\t" + sha256Hex(b1) + "\tdownloaded\n" +
		"B\tb.txt\t" + sha256Hex(b2) + "\tdownloaded\n"
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tsv), 0644); err != nil {
		t.Fatal(err)
	}

	n, err := VerifyLockedInputs(dir, "", true)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if n != 2 {
		t.Fatalf("expected checked=2, got %d", n)
	}
}

func TestVerifyLockedInputs_StrictMissingProvenanceFailsClosed(t *testing.T) {
	dir := t.TempDir()
	_, err := VerifyLockedInputs(dir, "", true)
	assertIntegrityExit2(t, err)
}

func TestVerifyLockedInputs_StrictMissingRequiredColumnFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		tsv  string
	}{
		{
			name: "missing_sha256_col",
			tsv:  "SOURCE\tLOCAL_FILE\tSTATUS\nA\ta.txt\tdownloaded\n",
		},
		{
			name: "missing_file_col",
			tsv:  "SOURCE\tSHA256\tSTATUS\nA\t" + strings.Repeat("a", 64) + "\tdownloaded\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tc.tsv), 0644)
			_, err := VerifyLockedInputs(dir, "", true)
			assertIntegrityExit2(t, err)
		})
	}
}

func TestVerifyLockedInputs_StrictEmptyInventoryFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		tsv  string
	}{
		{
			name: "header_only",
			tsv:  "LOCAL_FILE\tSHA256\n",
		},
		{
			name: "empty_file",
			tsv:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tc.tsv), 0644)
			_, err := VerifyLockedInputs(dir, "", true)
			assertIntegrityExit2(t, err)
		})
	}
}

func TestVerifyLockedInputs_StrictMalformedRowAndInvalidSHA256(t *testing.T) {
	validData := []byte("ok\n")
	validSHA := sha256Hex(validData)
	cases := []struct {
		name string
		tsv  string
	}{
		{
			name: "truncated_row",
			tsv:  "LOCAL_FILE\tSHA256\na.txt\n",
		},
		{
			name: "short_sha256",
			tsv:  "LOCAL_FILE\tSHA256\na.txt\tabcdef\n",
		},
		{
			name: "non_hex_sha256",
			tsv:  "LOCAL_FILE\tSHA256\na.txt\t" + strings.Repeat("g", 64) + "\n",
		},
		{
			name: "unsafe_parent_path",
			tsv:  "LOCAL_FILE\tSHA256\n../escape.txt\t" + validSHA + "\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "a.txt"), validData, 0644)
			_ = os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tc.tsv), 0644)
			_, err := VerifyLockedInputs(dir, "", true)
			assertIntegrityExit2(t, err)
		})
	}
}

func TestVerifyLockedInputs_StrictMissingReferencedFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	tsv := "LOCAL_FILE\tSHA256\nmissing.txt\t" + strings.Repeat("0", 64) + "\n"
	_ = os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tsv), 0644)
	_, err := VerifyLockedInputs(dir, "", true)
	assertIntegrityExit2(t, err)
}

func TestVerifyLockedInputs_StrictOneByteMismatchFailsClosed(t *testing.T) {
	dir := t.TempDir()
	orig := []byte("hello world\n")
	tampered := []byte("hello worlD\n")
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), tampered, 0644)
	tsv := "LOCAL_FILE\tSHA256\na.txt\t" + sha256Hex(orig) + "\n"
	_ = os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tsv), 0644)
	_, err := VerifyLockedInputs(dir, "", true)
	assertIntegrityExit2(t, err)
}

func TestVerifyLockedInputs_NonStrictAllowsMissingInventory(t *testing.T) {
	dir := t.TempDir()
	n, err := VerifyLockedInputs(dir, "", false)
	if err != nil || n != 0 {
		t.Fatalf("expected (0, nil) in non-strict mode, got (%d, %v)", n, err)
	}
}

func TestVerifyLockedInputs_RequiredCoverage(t *testing.T) {
	for _, useLock := range []bool{false, true} {
		dir := t.TempDir()
		data := []byte("verified\n")
		sum := sha256Hex(data)
		for _, name := range []string{"a.txt", "b.txt"} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
				t.Fatal(err)
			}
		}
		lock := ""
		if useLock {
			lock = filepath.Join(t.TempDir(), "inputs.lock.json")
			if err := os.WriteFile(lock, []byte(`{"files":{"a.txt":"`+sum+`"}}`), 0644); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte("LOCAL_FILE\tSHA256\na.txt\t"+sum+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := VerifyLockedInputs(dir, lock, true, "a.txt"); err != nil || n != 1 {
			t.Fatalf("verified input must be read from inputs-dir: n=%d err=%v", n, err)
		}
		_, err := VerifyLockedInputs(dir, lock, true, "a.txt", "b.txt")
		assertIntegrityExit2(t, err)
		if !strings.Contains(err.Error(), "b.txt") {
			t.Fatalf("missing inventory entry not identified: %v", err)
		}
	}
}

func TestVerifyLockedInputs_UnavailableOptionalAdvisoryRows(t *testing.T) {
	dir := t.TempDir()
	data := []byte("ok\n")
	sum := sha256Hex(data)
	if err := os.WriteFile(filepath.Join(dir, "req.txt"), data, 0644); err != nil {
		t.Fatal(err)
	}
	tsv := "SOURCE\tLOCAL_FILE\tSHA256\tSTATUS\n" +
		"REQUIRED\treq.txt\t" + sum + "\tdownloaded\n" +
		"ANTIFILTER COMMUNITY CANDIDATES\tantifilter-community.lst\t-\tunavailable\n" +
		"RE-FILTER CANDIDATES\trefilter-ipsum.lst\t-\tunavailable\n" +
		"ANTIFILTER IPRESOLVE LIST\tantifilter-ipresolve.lst\t-\tunavailable\n"
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(tsv), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := VerifyLockedInputs(dir, "", true, "req.txt")
	if err != nil || n != 1 {
		t.Fatalf("expected optional unavailable rows skipped with n=1 err=nil, got n=%d err=%v", n, err)
	}
	// A required input marked unavailable MUST fail closed.
	badTSV := "SOURCE\tLOCAL_FILE\tSHA256\tSTATUS\n" +
		"REQUIRED\treq.txt\t-\tunavailable\n"
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(badTSV), 0644); err != nil {
		t.Fatal(err)
	}
	_, err = VerifyLockedInputs(dir, "", true, "req.txt")
	assertIntegrityExit2(t, err)
	// An optional feed marked unavailable cannot satisfy a required dependency.
	reqOptTSV := "SOURCE\tLOCAL_FILE\tSHA256\tSTATUS\n" +
		"REQUIRED\treq.txt\t" + sum + "\tdownloaded\n" +
		"ANTIFILTER COMMUNITY CANDIDATES\tantifilter-community.lst\t-\tunavailable\n"
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"), []byte(reqOptTSV), 0644); err != nil {
		t.Fatal(err)
	}
	_, err = VerifyLockedInputs(dir, "", true, "req.txt", "antifilter-community.lst")
	assertIntegrityExit2(t, err)
}
