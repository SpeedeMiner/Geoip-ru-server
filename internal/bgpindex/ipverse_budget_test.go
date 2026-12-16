package bgpindex

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildIPverseExpandedBudget(t *testing.T) {
	var tarBytes bytes.Buffer
	tw := tar.NewWriter(&tarBytes)
	for _, member := range []struct{ name, data string }{
		{"as/12389/aggregated.json", `{"asn":12389,"metadata":{},"prefixes":{"ipv4":["77.88.8.0/24"],"ipv6":[]}}`},
		{"ignored.txt", strings.Repeat("x", 1025)},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: member.name, Mode: 0644, Size: int64(len(member.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(member.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	tarSize := int64(tarBytes.Len())
	// Tar readers stop at the footer, so trailing zero padding must be counted by the gzip drain.
	tarBytes.Write(make([]byte, 17))
	size := int64(tarBytes.Len())
	for _, tc := range []struct {
		name    string
		budget  int64
		corrupt bool
		wantErr string
	}{
		{"valid", size + 1, false, ""},
		{"exact boundary", size, false, ""},
		{"skipped member overflow", 1536 + 32, false, "expanded size"},
		{"padding overflow", 1536 + 1025 + 1, false, "expanded size"},
		{"footer overflow", tarSize - 1, false, "expanded size"},
		{"drain overflow", size - 1, false, "expanded size"},
		{"checksum at boundary", size, true, "checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var compressed bytes.Buffer
			gz := gzip.NewWriter(&compressed)
			if _, err := gz.Write(tarBytes.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			raw := compressed.Bytes()
			if tc.corrupt {
				raw[len(raw)-8] ^= 1
			}
			dir := t.TempDir()
			archive := filepath.Join(dir, "ipverse.tar.gz")
			if err := os.WriteFile(archive, raw, 0644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "index")
			err := buildBGPIndexBounded(bgpIndexConfig{IPverseArchive: archive, OutDir: out, MinPeers: 5}, tc.budget)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want %q, got %v", tc.wantErr, err)
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatalf("unexpected output: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(out, "index-manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var m Manifest
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			if m.IPverse.ArchiveJSONFiles != 1 || m.IPverse.Bytes != int64(len(raw)) || m.IPverse.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
				t.Fatalf("unexpected IPverse stats: %+v", m.IPverse)
			}
		})
	}
}
