package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func TestDiagnosticNormalizedDispatch(t *testing.T) {
	raw := t.TempDir()
	write := func(dir, name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.0.0/24\n2001:db8::/32\n"))
	write(raw, "geoip_RU_iana_global_exceptions.txt", []byte("192.0.0.9/32\n2001:db8::1/128\n"))
	norm := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(raw, norm); err != nil {
		t.Fatal(err)
	}
	files, err := ReadDiagnosticNormalized(norm, raw)
	if err != nil || len(files) != 6 || files["normalized/private.cidr.gz"] == "" {
		t.Fatalf("Core bindings: %d files, %v", len(files), err)
	}
	_, err = ReadDiagnosticNormalized(norm, "")
	assertIntegrityExit2(t, err)
	assertIntegrityExit2(t, bindNormalizedFiles(map[string]string{}, norm, ""))
	manifest, err := os.ReadFile(filepath.Join(norm, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{"v42-normalized-v1", "v42-core-v1", "unknown"} {
		write(norm, "manifest.json", []byte(strings.Replace(string(manifest), "v42-core-v2", schema, 1)))
		_, err := ReadDiagnosticNormalized(norm, raw)
		assertIntegrityExit2(t, err)
	}
	write(norm, "manifest.json", manifest)
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.2.0/24\n"))
	_, err = ReadDiagnosticNormalized(norm, raw)
	assertIntegrityExit2(t, err)
}

func TestCoreReplayRawBinding(t *testing.T) {
	inputs, prepared := t.TempDir(), t.TempDir()
	in := map[string]string{}
	out := map[string]string{}
	for _, name := range coreNormalizedNames {
		if err := os.WriteFile(filepath.Join(prepared, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
		out[name] = sha256Hex([]byte(name))
	}
	if err := stageCoreNormalizedRaw(inputs, prepared); err != nil {
		t.Fatal(err)
	}
	rawDir := filepath.Join(prepared, CoreNormalizedRawDir)
	if err := bindCoreNormalizedRaw(out, in, rawDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, coreNormalizedNames[0]), []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	assertIntegrityExit2(t, bindCoreNormalizedRaw(out, in, rawDir))
}

func TestNativeReplayInventory(t *testing.T) {
	root := t.TempDir()
	var prov strings.Builder
	prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	names := []string{upstreamArchive}
	for archive := range snapshotMembers {
		names = append(names, snapshotMemberNames(archive, BundleScopeCoreBlock, BundleScopeNativeUpstream)...)
	}
	for _, name := range names {
		body := []byte("x")
		if err := os.WriteFile(filepath.Join(root, name), body, 0600); err != nil {
			t.Fatal(err)
		}
		prov.WriteString(name + "\t" + name + "\thttps://example.org/input\t" + sha256Hex(body) + "\t1\tdownloaded\n")
	}
	if err := os.WriteFile(filepath.Join(root, sourceProvenance), []byte(prov.String()), 0600); err != nil {
		t.Fatal(err)
	}
	verify := func() (int, error) { return verifyReplayInventory(root, "", true, true, true, false, true) }
	if n, err := verify(); err != nil || n != len(names) {
		t.Fatalf("native inventory: %d %v", n, err)
	}
	if err := os.WriteFile(filepath.Join(root, "grimbird-geoip.dat"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(); err == nil {
		t.Fatal("accepted retired advisory input")
	}
	if _, err := verifyReplayInventory(root, "", true, true, true, true, true); err == nil {
		t.Fatal("accepted mixed profiles")
	}
}
