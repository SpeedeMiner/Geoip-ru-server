package bgpindex

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseASNToken(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint32
		ok   bool
	}{
		{"AS12389", 12389, true},
		{"as25106", 25106, true},
		{"13238", 13238, true},
		{"AS0", 0, false},
		{"AS4294967296", 0, false},
		{"bad", 0, false},
	} {
		got, err := ParseASNToken(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("ParseASNToken(%q) = (%d, %v), want (%d, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestBuildMinimalIPverseIndex(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "as-ip-blocks.tar.gz")

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := []byte(`{"asn":12389,"metadata":{"countryCode":"RU","handle":"ROSTELECOM","description":"RT"},"prefixes":{"ipv4":["198.51.100.1/24"],"ipv6":["2001:db8::1/48"]}}`)
	hdr := &tar.Header{Name: "as/12389/aggregated.json", Mode: 0644, Size: int64(len(payload))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	ruASNs := filepath.Join(dir, "ru.txt")
	_ = os.WriteFile(ruASNs, []byte("AS12389\n"), 0644)
	outDir := filepath.Join(dir, "idx")

	m, err := Build(Config{
		IPverseArchive:      archivePath,
		RIRRUASNs:           ruASNs,
		OutDir:              outDir,
		MinPeers:            5,
		MinRISIPv6PrefixLen: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.Schema != SchemaVersion {
		t.Fatalf("schema = %q, want %q", m.Schema, SchemaVersion)
	}
	if m.IPverse.ArchiveJSONFiles != 1 || m.IPverse.NormalizedPrefixes != 2 {
		t.Fatalf("unexpected ipverse stats: %+v", m.IPverse)
	}
}
