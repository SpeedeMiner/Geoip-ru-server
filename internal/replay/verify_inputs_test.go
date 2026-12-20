package replay

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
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

func TestVerifyBuildReplayBindings(t *testing.T) {
	inputs, data, replayDir := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(root, name, contents string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var provenance strings.Builder
	provenance.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	inputBodies := map[string]string{
		"antifilter-subnet.lst":       "203.0.113.0/24\n2001:db8:1::/112\n",
		"telegram-official-cidrs.txt": "149.154.160.0/20\n2001:67c:4e8::/48\n",
	}
	bodyFor := func(name string) string {
		if body, ok := inputBodies[name]; ok {
			return body
		}
		return name
	}
	for _, name := range requiredReplayInputs() {
		body := bodyFor(name)
		write(inputs, name, body)
		provenance.WriteString("SRC\t" + name + "\thttps://example.org/" + name + "\t" + sha256Hex([]byte(body)) + "\t" + strconv.Itoa(len(body)) + "\tdownloaded\n")
	}
	write(inputs, "geoip_RU_input_provenance.tsv", provenance.String())
	for _, name := range buildRegistryFiles {
		write(data, name, name)
	}
	ris := `{"schema":1,"min_peers_seeing":5,"sources":{"4":{"status":"unknown"},"6":{"status":"unknown"}}}`
	write(inputs, "ris/riswhois-manifest.json", ris)
	bundle, err := os.Create(filepath.Join(inputs, "v41-riswhois-inputs.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(bundle)
	tw := tar.NewWriter(z)
	if err := tw.WriteHeader(&tar.Header{Name: "riswhois-manifest.json", Mode: 0644, Size: int64(len(ris))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(ris)); err != nil {
		t.Fatal(err)
	}
	for _, closeFn := range []func() error{tw.Close, z.Close, bundle.Close} {
		if err := closeFn(); err != nil {
			t.Fatal(err)
		}
	}
	bindings, err := buildInputBindingsInventory(inputs, data, "", true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range buildReplayRootFiles {
		content := name
		switch name {
		case "geoip_RU_iana_non_global_prefixes.txt":
			content = "192.0.0.0/24\n2001:db8::/32\n"
		case "geoip_RU_iana_global_exceptions.txt":
			content = "192.0.0.9/32\n2001:db8::1/128\n"
		}
		write(replayDir, name, content)
	}
	if err := stageCoreNormalizedRaw(inputs, replayDir); err != nil {
		t.Fatal(err)
	}
	if err := bgpindex.ExtractCoreNormalized(filepath.Join(replayDir, CoreNormalizedRawDir), filepath.Join(replayDir, "normalized")); err != nil {
		t.Fatal(err)
	}
	index := map[string]string{}
	for _, name := range []string{"index-manifest.json", "global_bgp_prefixes.txt", "regional_asn_observations.jsonl",
		"global_asn_ipverse.jsonl", "ipverse_conflicts.tsv", "exact_moas.tsv",
		"global_asns.txt", "target_asns.txt", "ipv6_guard_ipverse_prefixes.txt"} {
		key := "loo-bgp-index/" + name
		write(replayDir, key, name)
		index[key] = sha256Hex([]byte(name))
	}
	files, err := buildReplayFiles(replayDir, bindings)
	if err != nil {
		t.Fatal(err)
	}
	sets := map[string]DigestEntry{}
	for key, name := range buildReplaySets {
		sets[key] = DigestEntry{File: name, FileSHA256: files[name]}
	}
	manifest := DigestsManifest{
		Schema: "v42-replay-digests-v1", AsOf: "2026-12-10", StrictSHA256: true,
		CoreBlocks: true, NativeUpstream: true,
		VerifiedInputs: len(requiredReplayInputs()), Sets: sets, BGPIndexFiles: index,
		BuildInputs: bindings, BuildFiles: files,
	}
	storeManifest := func() {
		t.Helper()
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		write(replayDir, "replay-digests.json", string(raw))
	}
	storeManifest()
	verify := func() error {
		return VerifyBuildReplayInventory(inputs, data, replayDir, "", "2026-12-10", true, false, true)
	}
	verifyCore := func() error { return VerifyCoreGuardReplay(inputs, data, replayDir, "2026-12-10") }
	if err := verify(); err != nil {
		t.Fatalf("valid bound native replay: %v", err)
	}
	if coreBlocks, err := VerifiedCoreGuardReplayProfile(inputs, data, replayDir, "2026-12-10"); err != nil || !coreBlocks {
		t.Fatalf("Core guard failed to verify native replay: profile=%v err=%v", coreBlocks, err)
	}
	assertIntegrityExit2(t, VerifyBuildReplayInventory(inputs, data, replayDir, "", "2026-12-11", true, false, true))
	assertIntegrityExit2(t, VerifyCoreGuardReplay(inputs, data, replayDir, "2026-12-11"))
	for _, tc := range []struct {
		root, name, original string
	}{
		{inputs, "telegram-official-cidrs.txt", bodyFor("telegram-official-cidrs.txt")},
		{data, buildRegistryFiles[0], buildRegistryFiles[0]},
		{data, "v41-global-infrastructure-asns.tsv", "v41-global-infrastructure-asns.tsv"},
		{inputs, "as-ip-blocks.tar.gz", "as-ip-blocks.tar.gz"},
		{replayDir, "loo-bgp-index/global_asn_ipverse.jsonl", "global_asn_ipverse.jsonl"},
		{replayDir, "loo-bgp-index/ipverse_conflicts.tsv", "ipverse_conflicts.tsv"},
		{replayDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"},
		{replayDir, "loo-bgp-index/exact_moas.tsv", "exact_moas.tsv"},
	} {
		write(tc.root, tc.name, "tampered")
		assertIntegrityExit2(t, verify())
		assertIntegrityExit2(t, verifyCore())
		write(tc.root, tc.name, tc.original)
	}
	write(inputs, "ris/riswhoisdump.IPv6.gz", "unexpected")
	assertIntegrityExit2(t, verify())
	assertIntegrityExit2(t, verifyCore())
	if err := os.Remove(filepath.Join(inputs, "ris", "riswhoisdump.IPv6.gz")); err != nil {
		t.Fatal(err)
	}
	// A stale captured inventory digest fails even when all current source bytes are valid.
	capturedInventory := manifest.BuildInputs["inventory"]
	manifest.BuildInputs["inventory"] = sha256Hex([]byte("stale inventory"))
	storeManifest()
	assertIntegrityExit2(t, verify())
	manifest.BuildInputs["inventory"] = capturedInventory
	storeManifest()
	if err := verify(); err != nil {
		t.Fatalf("restored captured inventory must verify: %v", err)
	}
	for _, name := range []string{"antifilter-subnet.lst", "telegram-official-cidrs.txt"} {
		original := bodyFor(name)
		changed := "203.0.114.0/24\n2001:db8:2::/112\n"
		if name == "telegram-official-cidrs.txt" {
			changed = "149.154.176.0/20\n2001:67c:4e9::/48\n"
		}
		if len(changed) != len(original) || changed == original {
			t.Fatalf("invalid equal-length corruption fixture for %s", name)
		}
		for _, body := range []string{original, changed} {
			for _, token := range strings.Fields(body) {
				prefix, err := netip.ParsePrefix(token)
				if err != nil || prefix != prefix.Masked() {
					t.Fatalf("corruption fixture is not a canonical prefix: %q", token)
				}
			}
		}
		write(inputs, name, changed)
		assertIntegrityExit2(t, verify())
		assertIntegrityExit2(t, verifyCore())
		if err := os.Remove(filepath.Join(inputs, name)); err != nil {
			t.Fatal(err)
		}
		assertIntegrityExit2(t, verify())
		assertIntegrityExit2(t, verifyCore())
		write(inputs, name, original)
	}
	delete(manifest.Sets, "rir_ru")
	storeManifest()
	assertIntegrityExit2(t, verify())
	assertIntegrityExit2(t, verifyCore())
}
