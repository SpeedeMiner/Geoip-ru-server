package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeTestRISBundle(t *testing.T, path string) (string, json.RawMessage) {
	t.Helper()
	v4 := []byte("ris-v4-fixture")
	v6 := []byte("ris-v6-fixture")
	sum4 := sha256.Sum256(v4)
	sum6 := sha256.Sum256(v6)
	sources := map[string]any{
		"4": map[string]any{"status": "available", "url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz", "bytes": len(v4), "sha256": hex.EncodeToString(sum4[:])},
		"6": map[string]any{"status": "available", "url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz", "bytes": len(v6), "sha256": hex.EncodeToString(sum6[:])},
	}
	meta := map[string]any{
		"schema":           1,
		"min_peers_seeing": 5,
		"sources":          sources,
	}
	metaRaw, _ := json.Marshal(meta)
	srcRaw, _ := json.Marshal(sources)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, item := range []struct {
		name string
		data []byte
	}{
		{risManifest, metaRaw},
		{"riswhoisdump.IPv4.gz", v4},
		{"riswhoisdump.IPv6.gz", v6},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: item.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(item.data)), ModTime: time.Unix(0, 0)})
		_, _ = tw.Write(item.data)
	}
	_ = tw.Close()
	_ = gw.Close()
	_ = os.WriteFile(path, buf.Bytes(), 0o644)
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), srcRaw
}

func makeReleaseDirFixture(t *testing.T, withRIS bool) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range SnapshotAssets {
		if name == "geoip_RU_v41_manifest.json" {
			continue
		}
		if len(name) > 10 && name[len(name)-10:] == ".sha256sum" {
			continue
		}
		_ = os.WriteFile(filepath.Join(dir, name), []byte("payload-"+name+"\n"), 0o644)
	}
	for i := 0; i < len(CoreAssets); i += 2 {
		name := CoreAssets[i]
		data, _ := os.ReadFile(filepath.Join(dir, name))
		sum := sha256.Sum256(data)
		_ = os.WriteFile(filepath.Join(dir, name+".sha256sum"), []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)), 0o644)
	}
	datBytes, _ := os.ReadFile(filepath.Join(dir, "geoip_RU.dat"))
	datSum := sha256.Sum256(datBytes)
	provBytes, _ := os.ReadFile(filepath.Join(dir, "geoip_RU_input_provenance.tsv"))
	provSum := sha256.Sum256(provBytes)
	policy := map[string]any{
		"output_sha256":           hex.EncodeToString(datSum[:]),
		"input_provenance_sha256": hex.EncodeToString(provSum[:]),
	}
	if withRIS {
		risSHA, risSources := makeTestRISBundle(t, filepath.Join(dir, RISInputsName))
		policy["global_infrastructure_guard"] = map[string]any{
			"ris_inputs_sha256": risSHA,
			"ris_sources":       json.RawMessage(risSources),
		}
	}
	pRaw, _ := json.Marshal(policy)
	_ = os.WriteFile(filepath.Join(dir, "geoip_RU_v41_manifest.json"), pRaw, 0o644)
	return dir
}

func TestReleaseManifestCreateAndVerifySchemas(t *testing.T) {
	sourceSHA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, withRIS := range []bool{false, true} {
		dir := makeReleaseDirFixture(t, withRIS)
		raw, err := CreateReleaseManifest(dir, sourceSHA, "SpeedeMiner/Geoip-ru-server", "12345", "1")
		if err != nil {
			t.Fatalf("CreateReleaseManifest(withRIS=%v): %v", withRIS, err)
		}
		manPath := filepath.Join(dir, ReleaseManifestName)
		m, err := VerifyReleaseManifest(dir, manPath, false, false)
		if err != nil {
			t.Fatalf("VerifyReleaseManifest(withRIS=%v): %v", withRIS, err)
		}
		wantSchema := SchemaV2
		if withRIS {
			wantSchema = SchemaRIS
		}
		if m.Schema != wantSchema {
			t.Fatalf("got schema %d want %d", m.Schema, wantSchema)
		}
		// Core-only verify passes.
		if _, err := VerifyReleaseManifest(dir, manPath, true, false); err != nil {
			t.Fatalf("core-only verify failed: %v", err)
		}
		// Forbidden PRIVATE.mrs fails closed.
		priv := filepath.Join(dir, PrivateMRSAssets[0])
		_ = os.WriteFile(priv, []byte("forbidden"), 0o644)
		if _, err := VerifyReleaseManifest(dir, manPath, false, false); err == nil {
			t.Fatal("expected RejectPrivateMRS failure")
		}
		_ = os.Remove(priv)

		// Oversized manifest fails closed.
		big := filepath.Join(dir, "big.json")
		_ = os.WriteFile(big, append(raw, bytes.Repeat([]byte(" "), MaxManifestBytes)...), 0o644)
		if _, err := VerifyReleaseManifest(dir, big, false, false); err == nil {
			t.Fatal("expected oversized manifest failure")
		}
	}

	// Unbound RIS bundle rejected in schema 2 mode.
	dirNoRIS := makeReleaseDirFixture(t, false)
	makeTestRISBundle(t, filepath.Join(dirNoRIS, RISInputsName))
	if _, err := CreateReleaseManifest(dirNoRIS, sourceSHA, "SpeedeMiner/Geoip-ru-server", "12345", "1"); err == nil {
		t.Fatal("expected unbound RIS snapshot rejection")
	}
}

func TestIPverseVerifyAndValidate(t *testing.T) {
	tmp := t.TempDir()
	// Build a minimal valid ipverse tar.gz with 2 aggregate records.
	buildArchive := func(path string, dupASN bool, badTrailing bool) (string, int64) {
		var tb bytes.Buffer
		gw := gzip.NewWriter(&tb)
		tw := tar.NewWriter(gw)
		asns := []int{64512, 64513}
		if dupASN {
			asns = []int{64512, 64512}
		}
		for _, asn := range asns {
			doc := fmt.Sprintf(`{"asn":%d,"metadata":{},"prefixes":{"ipv4":["192.0.2.0/24"],"ipv6":[]}}`, asn)
			name := fmt.Sprintf("as-ip-blocks/as/%d/aggregated.json", asn)
			_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(doc)), ModTime: time.Unix(0, 0)})
			_, _ = tw.Write([]byte(doc))
		}
		_ = tw.Close()
		if badTrailing {
			_, _ = gw.Write([]byte("X"))
		}
		_ = gw.Close()
		_ = os.WriteFile(path, tb.Bytes(), 0o644)
		sum := sha256.Sum256(tb.Bytes())
		return hex.EncodeToString(sum[:]), int64(tb.Len())
	}

	good := filepath.Join(tmp, "good.tar.gz")
	buildArchive(good, false, false)
	if err := ValidateIPverseArchive(good, 1, 2, 1<<20); err != nil {
		t.Fatalf("expected valid ipverse archive: %v", err)
	}
	if err := ValidateIPverseArchive(good, 1, 3, 1<<20); err == nil {
		t.Fatal("expected minRecords failure")
	}

	dup := filepath.Join(tmp, "dup.tar.gz")
	buildArchive(dup, true, false)
	if err := ValidateIPverseArchive(dup, 1, 2, 1<<20); err == nil {
		t.Fatal("expected duplicate ASN failure")
	}

	badTrail := filepath.Join(tmp, "trail.tar.gz")
	buildArchive(badTrail, false, true)
	if err := ValidateIPverseArchive(badTrail, 1, 2, 1<<20); err == nil {
		t.Fatal("expected trailing data failure")
	}
}
