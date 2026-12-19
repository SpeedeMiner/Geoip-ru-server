package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"google.golang.org/protobuf/proto"
)

func TestDiagnosticNormalizedDispatch(t *testing.T) {
	raw := t.TempDir()
	write := func(dir, name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	private, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{CountryCode: "PRIVATE", Cidr: []*router.CIDR{
		{Ip: []byte{10, 0, 0, 0}, Prefix: 8},
		{Ip: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Prefix: 8},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	write(raw, "loyalsoldier-private.dat", private)
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.0.0/24\n2001:db8::/32\n"))
	write(raw, "geoip_RU_iana_global_exceptions.txt", []byte("192.0.0.9/32\n2001:db8::1/128\n"))
	norm := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(raw, norm); err != nil {
		t.Fatal(err)
	}
	files, err := ReadDiagnosticNormalized(norm, raw)
	if err != nil || len(files) != 7 || files["normalized/private.cidr.gz"] == "" {
		t.Fatalf("Core bindings: %d files, %v", len(files), err)
	}
	_, err = ReadDiagnosticNormalized(norm, "")
	assertIntegrityExit2(t, err)
	// Production's binding path must still reject the diagnostic schema.
	assertIntegrityExit2(t, bindNormalizedFiles(map[string]string{}, norm, ""))
	manifest, err := os.ReadFile(filepath.Join(norm, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{"v42-normalized-v1", "unknown"} {
		write(norm, "manifest.json", []byte(strings.Replace(string(manifest), "v42-core-v1", schema, 1)))
		_, err := ReadDiagnosticNormalized(norm, raw)
		assertIntegrityExit2(t, err)
	}
	write(norm, "manifest.json", manifest)
	write(raw, "geoip_RU_iana_non_global_prefixes.txt", []byte("192.0.2.0/24\n"))
	_, err = ReadDiagnosticNormalized(norm, raw)
	assertIntegrityExit2(t, err)
}

func TestDiagnosticHistoricalNormalizedBindings(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"private.cidr.gz": "private", "source-counts.tsv": "counts", "category-audit.tsv": "audit",
		"manifest.json": `{"schema_version":"v42-normalized-v1","sets":[{"path":"private.cidr.gz","normalized_sha256":"` + sha256Hex([]byte("private")) + `"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	files, err := ReadDiagnosticNormalized(dir, "")
	if err != nil || len(files) != 4 || files["normalized/private.cidr.gz"] != sha256Hex([]byte("private")) {
		t.Fatalf("historical bindings: %v", err)
	}
}

func TestCoreReplayRawBinding(t *testing.T) {
	inputs, prepared := t.TempDir(), t.TempDir()
	in := map[string]string{}
	out := map[string]string{}
	for _, name := range coreNormalizedNames {
		root := prepared
		key := name
		target := out
		if name == "loyalsoldier-private.dat" {
			root, key, target = inputs, "raw/"+name, in
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
		target[key] = sha256Hex([]byte(name))
	}
	if err := stageCoreNormalizedRaw(inputs, prepared); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(prepared, CoreNormalizedRawDir)
	if err := bindCoreNormalizedRaw(out, in, dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range coreNormalizedNames {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("wrong"), 0644); err != nil {
			t.Fatal(err)
		}
		assertIntegrityExit2(t, bindCoreNormalizedRaw(out, in, dir))
		if err := os.WriteFile(path, []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCoreReplayInventory(t *testing.T) {
	root := t.TempDir()
	var provenance strings.Builder
	provenance.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	names := []string{upstreamArchive}
	for archive := range snapshotMembers {
		names = append(names, snapshotMemberNames(archive, BundleScopeCoreBlock, BundleScopeCoreUpstream)...)
	}
	for _, name := range names {
		body := []byte("x")
		if err := os.WriteFile(filepath.Join(root, name), body, 0644); err != nil {
			t.Fatal(err)
		}
		provenance.WriteString(name + "\t" + name + "\thttps://example.org/input\t" + sha256Hex(body) + "\t1\tdownloaded\n")
	}
	prov := filepath.Join(root, sourceProvenance)
	if err := os.WriteFile(prov, []byte(provenance.String()), 0644); err != nil {
		t.Fatal(err)
	}
	verify := func() (int, error) { return verifyReplayInventory(root, "", true, true, true, true) }
	if n, err := verify(); err != nil || n != len(names) {
		t.Fatalf("Core inventory: n=%d err=%v", n, err)
	}
	for _, name := range []string{"hydra-geoip.dat", "antifilter-ipresolve.lst", "grimbird-geoip.dat"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		_, err := verify()
		assertIntegrityExit2(t, err)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "loyalsoldier-private.dat")
	if err := os.WriteFile(path, []byte("y"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := verify()
	assertIntegrityExit2(t, err)
	if err := os.WriteFile(path, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err = verifyReplayInventory(root, "", true, true, false, true)
	assertIntegrityExit2(t, err)
	_, err = verifyReplayInventory(root, "", true, true, true, false)
	assertIntegrityExit2(t, err)
}

func TestCoreReplayIANAOnlyRawBinding(t *testing.T) {
	inputs, prepared := t.TempDir(), t.TempDir()
	out := map[string]string{}
	for _, name := range coreNormalizedNames {
		if name == "loyalsoldier-private.dat" {
			continue
		}
		if err := os.WriteFile(filepath.Join(prepared, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		out[name] = sha256Hex([]byte(name))
	}
	if err := stageCoreNormalizedRaw(inputs, prepared); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(prepared, CoreNormalizedRawDir)
	if err := bindCoreNormalizedRaw(out, map[string]string{}, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "loyalsoldier-private.dat"), []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	assertIntegrityExit2(t, bindCoreNormalizedRaw(out, map[string]string{}, dir))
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
	if err := os.WriteFile(filepath.Join(root, "loyalsoldier-private.dat"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(); err == nil {
		t.Fatal("accepted stale historical input")
	}
	if _, err := verifyReplayInventory(root, "", true, true, true, true, true); err == nil {
		t.Fatal("accepted mixed profiles")
	}
}
