package cas

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// The production verifier requires at least 10,000 records and 5 MB compressed.
func exportIPverseFixture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	rng := rand.New(rand.NewSource(42))
	random := make([]byte, 768)
	for asn := 1; asn <= 10000; asn++ {
		_, _ = rng.Read(random)
		body := []byte(fmt.Sprintf(`{"asn":%d,"metadata":{"fixture":%q},"prefixes":{"ipv4":[],"ipv6":[]}}`, asn, base64.StdEncoding.EncodeToString(random)))
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("as/%d/aggregated.json", asn), Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() < replay.IPverseMinBytes {
		t.Fatalf("IPverse fixture too small: %d", buf.Len())
	}
	return buf.Bytes()
}

type exportFixture struct {
	idx Index
	dir string
	tr  *fakeTransport
}

func makeExportFixture(t *testing.T, core bool, ipverse []byte, nativeOpt ...bool) exportFixture {
	t.Helper()
	root := t.TempDir()
	src := filepath.Join(root, "src")
	stage := filepath.Join(root, "stage")
	for _, dir := range []string{src, stage} {
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	catalog, err := os.ReadFile("../../testdata/historical/upstream-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogPath := filepath.Join(root, "catalog.json")
	write(catalogPath, catalog)
	up, block := replay.BundleScopeUpstream, replay.BundleScopeBlock
	upNames := []string{"hydra-geoip.dat", "loyalsoldier-by.dat", "loyalsoldier-private.dat", "loyalsoldier-ru.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt"}
	blockNames := replay.BlockBundleMembers
	policy := `{"pipeline_contract":"v42-normalized-v1","source_profile":"v42-authoritative-core","core_blocks":false}`
	if core {
		up, block = replay.BundleScopeCoreUpstream, replay.BundleScopeCoreBlock
		upNames, _, err = replay.ResolveBundleMembers(up, catalogPath)
		if err != nil {
			t.Fatal(err)
		}
		blockNames = []string{"antifilter-subnet.lst"}
		policy = fmt.Sprintf(`{"schema":2,"pipeline_contract":"v42-core-v1","source_profile":"v42-authoritative-core","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	}
	native := len(nativeOpt) != 0 && nativeOpt[0]
	if native {
		up, block = replay.BundleScopeNativeUpstream, replay.BundleScopeCoreBlock
		upNames = []string{"telegram-official-cidrs.txt"}
		blockNames = []string{"antifilter-subnet.lst"}
		policy = fmt.Sprintf(`{"schema":2,"pipeline_contract":"v42-core-v2","source_profile":"v42-authoritative-core","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	}
	var prov strings.Builder
	prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	groups := [][]string{replay.RegistryBundleMembers, upNames, blockNames}
	for _, group := range groups {
		for _, name := range group {
			body := []byte("fixture-" + name)
			write(filepath.Join(src, name), body)
			fmt.Fprintf(&prov, "SRC\t%s\thttps://example.invalid/%s\t%s\t%d\tdownloaded\n", name, name, shaSpec(body).SHA256, len(body))
		}
	}
	fmt.Fprintf(&prov, "SRC\t%s\thttps://example.invalid/ipverse\t%s\t%d\tdownloaded\n", replay.IPverseArchiveName, shaSpec(ipverse).SHA256, len(ipverse))
	provPath := filepath.Join(src, "geoip_RU_input_provenance.tsv")
	write(provPath, []byte(prov.String()))
	assets := map[string][]byte{
		"geoip_RU_v41_manifest.json":    []byte(policy),
		"geoip_RU_input_provenance.tsv": []byte(prov.String()),
		replay.IPverseArchiveName:       ipverse,
	}
	for name, scope := range map[string]replay.BundleScope{
		"v41-registry-inputs.tar.gz": replay.BundleScopeRegistry,
		"v41-upstream-inputs.tar.gz": up,
		"v41-block-inputs.tar.gz":    block,
	} {
		path := filepath.Join(root, name)
		if _, err := replay.CreateBundle(provPath, src, path, scope, catalogPath); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		assets[name], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range replay.SnapshotAssets {
		if _, ok := assets[name]; !ok {
			assets[name] = []byte("fixture-" + name)
		}
	}
	if native {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		tw := tar.NewWriter(z)
		v4 := []byte("pinned v4")
		risMeta, err := json.Marshal(map[string]any{"schema": 1, "min_peers_seeing": 5, "sources": map[string]any{
			"4": map[string]any{"status": "available", "sha256": shaSpec(v4).SHA256, "bytes": len(v4), "url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz"},
			"6": map[string]any{"status": "unknown", "url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string][]byte{"riswhois-manifest.json": risMeta, "riswhoisdump.IPv4.gz": v4} {
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		assets[replay.RISInputsName] = buf.Bytes()
	}
	specs := map[string]replay.ReleaseAsset{}
	for name, body := range assets {
		specs[name] = shaSpec(body)
	}
	manifest := replay.ReleaseManifest{Schema: replay.SchemaV2, SourceCommit: strings.Repeat("b", 40), Assets: specs}
	if native {
		manifest.Schema = replay.SchemaRIS
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	idx := Index{ReleaseManifestSHA256: shaSpec(raw).SHA256, Objects: specs}
	idx.Objects[replay.ReleaseManifestName] = shaSpec(raw)
	write(filepath.Join(stage, ObjectName(idx.Objects[replay.ReleaseManifestName])), raw)
	for name, body := range assets {
		write(filepath.Join(stage, ObjectName(idx.Objects[name])), body)
	}
	tr := newFakeTransport()
	tr.files[RawBase+"/"+manifest.SourceCommit+"/"+SourceCatalogPath] = catalog
	return exportFixture{idx, stage, tr}
}

func TestAuthorizeExportProfiles(t *testing.T) {
	ipverse := exportIPverseFixture(t)
	for _, core := range []bool{false, true} {
		t.Run(fmt.Sprintf("core=%t", core), func(t *testing.T) {
			f := makeExportFixture(t, core, ipverse)
			if err := AuthorizeExport(f.idx, f.dir, f.tr); err != nil {
				t.Fatalf("authorize: %v", err)
			}
		})
	}
	t.Run("native without source catalog", func(t *testing.T) {
		f := makeExportFixture(t, true, ipverse, true)
		f.tr.files = map[string][]byte{}
		if err := AuthorizeExport(f.idx, f.dir, f.tr); err != nil {
			t.Fatalf("native authorize: %v", err)
		}
	})
	t.Run("reject historical upstream archive in Core", func(t *testing.T) {
		historical := makeExportFixture(t, false, ipverse)
		core := makeExportFixture(t, true, ipverse)
		name := "v41-upstream-inputs.tar.gz"
		raw, err := os.ReadFile(filepath.Join(historical.dir, ObjectName(historical.idx.Objects[name])))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(core.dir, ObjectName(core.idx.Objects[name])), raw, 0644); err != nil {
			t.Fatal(err)
		}
		if err := AuthorizeExport(core.idx, core.dir, core.tr); err == nil {
			t.Fatal("accepted historical upstream archive for Core")
		}
	})
	t.Run("reject mixed provenance", func(t *testing.T) {
		f := makeExportFixture(t, true, ipverse)
		path := filepath.Join(f.dir, ObjectName(f.idx.Objects["geoip_RU_input_provenance.tsv"]))
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteString("SRC\thydra-geoip.dat\thttps://example.invalid/hydra\t-\t0\tdownloaded\n")
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := AuthorizeExport(f.idx, f.dir, f.tr); err == nil {
			t.Fatal("accepted extra provenance row")
		}
	})
	t.Run("reject disabled Core blocks", func(t *testing.T) {
		f := makeExportFixture(t, true, ipverse)
		path := filepath.Join(f.dir, ObjectName(f.idx.Objects["geoip_RU_v41_manifest.json"]))
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Replace(raw, []byte("true"), []byte("false"), 1), 0644); err != nil {
			t.Fatal(err)
		}
		if err := AuthorizeExport(f.idx, f.dir, f.tr); err == nil {
			t.Fatal("accepted modified Core policy")
		}
	})
}

func TestRestoreNativeSnapshotArchives(t *testing.T) {
	f := makeExportFixture(t, true, exportIPverseFixture(t), true)
	asset := func(name string) string { return filepath.Join(f.dir, ObjectName(f.idx.Objects[name])) }
	const base = "https://example.invalid/snapshot"
	for _, name := range []string{UpstreamArchive, BlockArchive, RegistryArchive, replay.IPverseArchiveName, replay.RISInputsName} {
		body, err := os.ReadFile(asset(name))
		if err != nil {
			t.Fatal(err)
		}
		f.tr.directFiles[base+"/"+name] = body
	}
	out := filepath.Join(t.TempDir(), "out")
	opts := RestoreArchivesOptions{
		Reduced: true, PreviousCoreBlocks: true, CandidateCoreBlocks: true,
		PreviousNativeUpstream: true, CandidateNativeUpstream: true,
		BaseURL: base, ManifestPath: asset(replay.ReleaseManifestName), OutputDir: out,
		PreviousProvenance: asset("geoip_RU_input_provenance.tsv"), CandidateProvenance: asset("geoip_RU_input_provenance.tsv"),
		CandidateUpstream: asset(UpstreamArchive), CandidateBlock: asset(BlockArchive), CandidateRegistry: asset(RegistryArchive), Transport: &transitionTransport{fakeTransport: f.tr},
	}
	if err := RestoreSnapshotArchives(opts); err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"previous", "candidate"} {
		dir := filepath.Join(out, side+"-upstream")
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "telegram-official-cidrs.txt" {
			t.Fatalf("unexpected %s members: %v", side, entries)
		}
	}
	opts.PreviousCoreUpstream = true
	if err := RestoreSnapshotArchives(opts); err == nil {
		t.Fatal("accepted conflicting predecessor profiles")
	}
}
