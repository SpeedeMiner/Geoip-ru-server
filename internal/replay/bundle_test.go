package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBundleFixture(t *testing.T, dir string, members []string, extraRows ...string) (string, string) {
	t.Helper()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	for i, name := range members {
		body := fmt.Sprintf("fixture-content-%d-%s\n", i, name)
		sum := sha256.Sum256([]byte(body))
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sb, "SRC-%d\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n",
			i, name, name, hex.EncodeToString(sum[:]), len(body))
	}
	for _, r := range extraRows {
		sb.WriteString(r)
		sb.WriteByte('\n')
	}
	prov := filepath.Join(dir, "geoip_RU_input_provenance.tsv")
	if err := os.WriteFile(prov, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return prov, src
}

func TestBundleDeterministicRoundTripAndNoOverwrite(t *testing.T) {
	tmp := t.TempDir()
	prov, src := writeBundleFixture(t, tmp, RegistryBundleMembers)
	arch1 := filepath.Join(tmp, "r1.tar.gz")
	arch2 := filepath.Join(tmp, "r2.tar.gz")

	res1, err := CreateBundle(prov, src, arch1, BundleScopeRegistry, "")
	if err != nil {
		t.Fatalf("CreateBundle #1: %v", err)
	}
	res2, err := CreateBundle(prov, src, arch2, BundleScopeRegistry, "")
	if err != nil {
		t.Fatalf("CreateBundle #2: %v", err)
	}
	if res1.BundleSHA256 != res2.BundleSHA256 || res1.BundleBytes != res2.BundleBytes {
		t.Fatalf("non-deterministic bundles: %+v vs %+v", res1, res2)
	}

	// Never overwrite existing archive.
	if _, err := CreateBundle(prov, src, arch1, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected CreateBundle to refuse overwriting existing archive")
	}

	// Verify uncompressed tar is padded to 10240 bytes.
	raw, _ := os.ReadFile(arch1)
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var unpacked bytes.Buffer
	if _, err := unpacked.ReadFrom(gz); err != nil {
		t.Fatal(err)
	}
	_ = gz.Close()
	if unpacked.Len()%10240 != 0 {
		t.Fatalf("unpacked tar length %d not multiple of 10240", unpacked.Len())
	}

	// Restore to new directory.
	out := filepath.Join(tmp, "restored")
	if _, err := RestoreBundle(prov, arch1, out, BundleScopeRegistry, ""); err != nil {
		t.Fatalf("RestoreBundle: %v", err)
	}
	for _, name := range RegistryBundleMembers {
		want, _ := os.ReadFile(filepath.Join(src, name))
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("restored mismatch for %s", name)
		}
	}
	// Refuse restoring into existing directory.
	if _, err := RestoreBundle(prov, arch1, out, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected RestoreBundle to refuse existing output directory")
	}
}

func TestBlockBundleOptionalUnavailableAndAlias(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	for _, name := range BlockBundleMembers {
		if name == "refilter-ipsum.lst" {
			url := "https://example.invalid/refilter-ipsum.lst"
			body := "# Optional source unavailable during this build: " + url + "\n"
			_ = os.WriteFile(filepath.Join(src, name), []byte(body), 0o644)
			fmt.Fprintf(&sb, "RE-FILTER\t%s\t%s\t-\t0\tunavailable\n", name, url)
			continue
		}
		if name == "antifilter-ipsum.lst" {
			url := "https://antifilter.download/list/ipsum.lst"
			body := "# Optional source unavailable during this build: " + url + "\n"
			_ = os.WriteFile(filepath.Join(src, name), []byte(body), 0o644)
			fmt.Fprintf(&sb, "ANTIFILTER IPSUM IPV4 /24 SUMMARY\t%s\t%s\t-\t0\tdiagnostic-unavailable\n", name, url)
			continue
		}
		body := "block-" + name + "\n"
		sum := sha256.Sum256([]byte(body))
		_ = os.WriteFile(filepath.Join(src, name), []byte(body), 0o644)
		fmt.Fprintf(&sb, "SRC\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n",
			name, name, hex.EncodeToString(sum[:]), len(body))
	}
	prov := filepath.Join(tmp, "geoip_RU_input_provenance.tsv")
	_ = os.WriteFile(prov, []byte(sb.String()), 0o644)
	arch := filepath.Join(tmp, "block.tar.gz")
	if _, err := CreateBundle(prov, src, arch, BundleScopeBlock, ""); err != nil {
		t.Fatalf("CreateBundle block: %v", err)
	}
	if _, err := VerifyBundle(prov, arch, BundleScopeBlock, ""); err != nil {
		t.Fatalf("VerifyBundle block: %v", err)
	}
}

func TestBundleNegativeCases(t *testing.T) {
	tmp := t.TempDir()
	prov, src := writeBundleFixture(t, tmp, RegistryBundleMembers)
	arch := filepath.Join(tmp, "ok.tar.gz")
	if _, err := CreateBundle(prov, src, arch, BundleScopeRegistry, ""); err != nil {
		t.Fatal(err)
	}

	// 1. Same-size source drift rejected on create.
	origFile := filepath.Join(src, RegistryBundleMembers[0])
	origBytes, _ := os.ReadFile(origFile)
	drifted := append([]byte(nil), origBytes...)
	drifted[0] ^= 1
	_ = os.WriteFile(origFile, drifted, 0o644)
	if _, err := CreateBundle(prov, src, filepath.Join(tmp, "drift.tar.gz"), BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected same-size source drift rejection")
	}
	_ = os.WriteFile(origFile, origBytes, 0o644)

	// 2. Missing source rejected on create.
	_ = os.Remove(origFile)
	if _, err := CreateBundle(prov, src, filepath.Join(tmp, "missing.tar.gz"), BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected missing source rejection")
	}
	_ = os.WriteFile(origFile, origBytes, 0o644)

	// 3. Truncated gzip & extra trailing gzip bytes rejected.
	okData, _ := os.ReadFile(arch)
	trunc := filepath.Join(tmp, "trunc.tar.gz")
	_ = os.WriteFile(trunc, okData[:len(okData)-8], 0o644)
	if _, err := VerifyBundle(prov, trunc, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected truncated gzip rejection")
	}
	extraGZ := filepath.Join(tmp, "extra-gz.tar.gz")
	var buf bytes.Buffer
	buf.Write(okData)
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte("extra"))
	_ = gw.Close()
	_ = os.WriteFile(extraGZ, buf.Bytes(), 0o644)
	if _, err := VerifyBundle(prov, extraGZ, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected multi-stream gzip rejection")
	}

	// 4. Tagged provenance mismatch rejected.
	badProv := filepath.Join(tmp, "bad-prov.tsv")
	pRaw, _ := os.ReadFile(prov)
	_ = os.WriteFile(badProv, append(pRaw, []byte("# extra\n")...), 0o644)
	if _, err := VerifyBundle(badProv, arch, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected provenance mismatch rejection")
	}

	// 5. Path traversal and symlink member rejected.
	badTar := filepath.Join(tmp, "bad-tar.tar.gz")
	var tb bytes.Buffer
	gzw := gzip.NewWriter(&tb)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{
		Name:     "../evil",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     1,
		ModTime:  time.Unix(0, 0),
		Format:   tar.FormatUSTAR,
	})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gzw.Close()
	_ = os.WriteFile(badTar, tb.Bytes(), 0o644)
	if _, err := VerifyBundle(prov, badTar, BundleScopeRegistry, ""); err == nil {
		t.Fatal("expected path traversal member rejection")
	}
}

func TestCoreBlockBundleRoundTripAndIntegrity(t *testing.T) {
	tmp := t.TempDir()
	const subnet = "antifilter-subnet.lst"
	prov, src := writeBundleFixture(t, tmp, []string{subnet})
	arch := filepath.Join(tmp, "core.tar.gz")
	if _, err := CreateBundle(prov, src, arch, BundleScopeCoreBlock, ""); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "restored")
	if _, err := RestoreBundle(prov, arch, out, BundleScopeCoreBlock, ""); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 || entries[0].Name() != subnet {
		t.Fatalf("unexpected Core members: %v, %v", entries, err)
	}
	want, err := os.ReadFile(filepath.Join(src, subnet))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, subnet))
	if err != nil || !bytes.Equal(want, got) {
		t.Fatalf("subnet mismatch: %v", err)
	}
	if _, err := VerifyBundle(prov, arch, BundleScopeBlock, ""); err == nil {
		t.Fatal("historical verification accepted reduced archive")
	}
	legacyDir := t.TempDir()
	legacyProv, legacySrc := writeBundleFixture(t, legacyDir, BlockBundleMembers)
	legacyArch := filepath.Join(legacyDir, "legacy.tar.gz")
	if _, err := CreateBundle(legacyProv, legacySrc, legacyArch, BundleScopeBlock, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(legacyProv, legacyArch, BundleScopeCoreBlock, ""); err == nil {
		t.Fatal("Core verification accepted historical archive")
	}
	projected := filepath.Join(legacyDir, "projected")
	if _, err := RestoreHistoricalBlockSubnet(legacyProv, legacyArch, projected); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(projected)
	if err != nil || len(entries) != 1 || entries[0].Name() != subnet {
		t.Fatalf("unexpected historical projection: %v, %v", entries, err)
	}
	legacyWant, err := os.ReadFile(filepath.Join(legacySrc, subnet))
	if err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(filepath.Join(projected, subnet))
	if err != nil || !bytes.Equal(legacyWant, got) {
		t.Fatalf("projected subnet mismatch: %v", err)
	}
	if _, err := RestoreHistoricalBlockSubnet(legacyProv, legacyArch, projected); err == nil {
		t.Fatal("historical projection overwrote existing directory")
	}
	if _, err := RestoreHistoricalBlockSubnet(prov, arch, filepath.Join(tmp, "wrong-profile")); err == nil {
		t.Fatal("historical projection accepted Core archive")
	}
	// The transition must not waive the authenticated historical envelope.
	corrupt, err := os.ReadFile(legacyArch)
	if err != nil {
		t.Fatal(err)
	}
	corrupt[len(corrupt)-8] ^= 1
	badArchive := filepath.Join(legacyDir, "corrupt.tar.gz")
	if err := os.WriteFile(badArchive, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	badOut := filepath.Join(legacyDir, "corrupt-projection")
	if _, err := RestoreHistoricalBlockSubnet(legacyProv, badArchive, badOut); err == nil {
		t.Fatal("historical projection accepted corrupt archive")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatalf("corrupt archive created output: %v", err)
	}
	want[0] ^= 1
	if err := os.WriteFile(filepath.Join(src, subnet), want, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBundle(prov, src, filepath.Join(tmp, "changed.tar.gz"), BundleScopeCoreBlock, ""); err == nil {
		t.Fatal("same-size subnet corruption accepted")
	}
	if err := os.Remove(filepath.Join(src, subnet)); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBundle(prov, src, filepath.Join(tmp, "missing.tar.gz"), BundleScopeCoreBlock, ""); err == nil {
		t.Fatal("missing subnet accepted")
	}
}

func TestBlockBundleScopeForPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	for _, tc := range []struct {
		raw  string
		want BundleScope
	}{
		{`{}`, BundleScopeBlock},
		{`{"core_blocks":false}`, BundleScopeBlock},
		{`{"core_blocks":true}`, BundleScopeCoreBlock},
		{`{"core_blocks":null}`, ""},
		{`{"core_blocks":"true"}`, ""},
		{`null`, ""},
	} {
		if err := os.WriteFile(path, []byte(tc.raw), 0o644); err != nil {
			t.Fatal(err)
		}
		spec := ReleaseAsset{Bytes: int64(len(tc.raw)), SHA256: snapshotHash([]byte(tc.raw))}
		got, err := BlockBundleScopeForPolicy(path, spec)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Fatalf("%s: got %q, %v; want %q", tc.raw, got, err, tc.want)
		}
		spec.SHA256 = strings.Repeat("0", 64)
		if _, err := BlockBundleScopeForPolicy(path, spec); err == nil {
			t.Fatal("accepted unbound block profile")
		}
	}
}

// A Core generation has exactly the accepted Core upstream projection. Other
// generation provenance must not silently be accepted by the reduced reader.
func TestCoreUpstreamBundleRoundTrip(t *testing.T) {
	root := t.TempDir()
	catalog := filepath.Join(root, "catalog.json")
	raw := []byte(`[{"repository":"Loyalsoldier/geoip","branch":"release","files":{"loyalsoldier-private.dat":"dat/private.dat","loyalsoldier-ru.dat":"dat/ru.dat"}},{"repository":"hydraponique/roscomvpn-geoip","release":"latest","files":{"hydra-geoip.dat":"geoip.dat"}}]`)
	if err := os.WriteFile(catalog, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	names := []string{upstreamArchive}
	for archive := range snapshotMembers {
		names = append(names, snapshotMemberNames(archive, BundleScopeCoreBlock, BundleScopeCoreUpstream)...)
	}
	prov, src := writeBundleFixture(t, root, names)
	archive := filepath.Join(root, "core.tar.gz")
	if _, err := CreateBundle(prov, src, archive, BundleScopeCoreUpstream, catalog); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "restored")
	result, err := RestoreBundle(prov, archive, out, BundleScopeCoreUpstream, catalog)
	if err != nil || len(result.Files) != 2 {
		t.Fatalf("Core upstream restore: %v", err)
	}
	for _, name := range coreUpstreamMembers() {
		want, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restored member %s: %v", name, err)
		}
	}
	if _, err := VerifyBundle(prov, archive, BundleScopeUpstream, catalog); err == nil {
		t.Fatal("historical reader accepted Core upstream archive")
	}
	mixed, mixedSrc := writeBundleFixture(t, t.TempDir(), append(names, "hydra-geoip.dat"))
	if _, err := CreateBundle(mixed, mixedSrc, filepath.Join(root, "mixed.tar.gz"), BundleScopeCoreUpstream, catalog); err == nil {
		t.Fatal("Core writer accepted mixed provenance")
	}
	if err := os.WriteFile(filepath.Join(src, "loyalsoldier-private.dat"), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBundle(prov, src, filepath.Join(root, "bad.tar.gz"), BundleScopeCoreUpstream, catalog); err == nil {
		t.Fatal("Core writer accepted corrupt PRIVATE")
	}
	if err := os.WriteFile(catalog, bytes.ReplaceAll(raw, []byte("dat/private.dat"), []byte("dat/ru.dat")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(prov, archive, BundleScopeCoreUpstream, catalog); err == nil {
		t.Fatal("Core verifier accepted wrong PRIVATE catalog identity")
	}
	for _, invalid := range []string{
		`[]`,
		`[{"repository":"Loyalsoldier/geoip","branch":"release","files":{"loyalsoldier-private.dat":"dat/private.dat","unknown.dat":"dat/unknown.dat"}}]`,
		`[{"repository":"Loyalsoldier/geoip","branch":"release","files":{"loyalsoldier-private.dat":"dat/private.dat"}},{"repository":"Loyalsoldier/geoip","branch":"release","files":{"loyalsoldier-private.dat":"dat/private.dat"}}]`,
	} {
		if err := os.WriteFile(catalog, []byte(invalid), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBundle(prov, archive, BundleScopeCoreUpstream, catalog); err == nil {
			t.Fatal("Core verifier accepted invalid catalog")
		}
	}
}

func TestUpstreamBundleScopeForPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	pin := strings.Repeat("a", 64)
	core := fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v1","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, pin)
	for _, tc := range []struct {
		raw  string
		want BundleScope
	}{
		{`{}`, BundleScopeUpstream},
		{`{"source_profile":"v42-authoritative-core","pipeline_contract":"v42-normalized-v1","core_blocks":true}`, BundleScopeUpstream},
		{core, BundleScopeCoreUpstream},
		{strings.Replace(core, "v42-core-v1", "v42-core-v2", 1), BundleScopeNativeUpstream},
		{strings.Replace(core, "v42-core-v1", "unknown", 1), ""},
		{strings.Replace(core, "v42-authoritative-core", "legacy", 1), ""},
		{strings.Replace(core, "true", "false", 1), ""},
		{strings.Replace(core, pin, "wrong", 1), ""},
		{strings.Replace(core, `"input_sha256":{}`, `"input_sha256":{"hydra_geoip":"bound"}`, 1), ""},
	} {
		if err := os.WriteFile(path, []byte(tc.raw), 0o644); err != nil {
			t.Fatal(err)
		}
		spec := ReleaseAsset{Bytes: int64(len(tc.raw)), SHA256: snapshotHash([]byte(tc.raw))}
		got, err := UpstreamBundleScopeForPolicy(path, spec)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Fatalf("%s: got %q, %v; want %q", tc.raw, got, err, tc.want)
		}
		spec.SHA256 = strings.Repeat("0", 64)
		if _, err := UpstreamBundleScopeForPolicy(path, spec); err == nil {
			t.Fatal("accepted unbound upstream profile")
		}
	}
}

// Native generations have an explicit policy marker and a Telegram-only
// upstream bundle; historical Core bundles remain a distinct strict profile.
func TestNativeUpstreamBundleRoundTrip(t *testing.T) {
	root := t.TempDir()
	names := []string{upstreamArchive}
	for archive := range snapshotMembers {
		names = append(names, snapshotMemberNames(archive, BundleScopeCoreBlock, BundleScopeNativeUpstream)...)
	}
	prov, src := writeBundleFixture(t, root, names)
	archive := filepath.Join(root, "native.tar.gz")
	if _, err := CreateBundle(prov, src, archive, BundleScopeNativeUpstream, ""); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "restored")
	result, err := RestoreBundle(prov, archive, out, BundleScopeNativeUpstream, "")
	if err != nil || len(result.Files) != 1 {
		t.Fatalf("native restore: %+v, %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(out, "telegram-official-cidrs.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "loyalsoldier-private.dat")); !os.IsNotExist(err) {
		t.Fatal("unexpected PRIVATE member")
	}
	mixed, mixedSrc := writeBundleFixture(t, t.TempDir(), append(names, "loyalsoldier-private.dat"))
	if _, err := CreateBundle(mixed, mixedSrc, filepath.Join(root, "mixed.tar.gz"), BundleScopeNativeUpstream, ""); err == nil {
		t.Fatal("accepted mixed generation")
	}
	body, err := os.ReadFile(prov)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := snapshotProvenance(body, BundleScopeCoreBlock, BundleScopeCoreUpstream); err == nil {
		t.Fatal("historical Core accepted native provenance")
	}
}
