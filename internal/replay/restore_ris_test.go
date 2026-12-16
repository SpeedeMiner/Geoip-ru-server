package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreRISExpandedBudget(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	manifest := []byte(`{"schema":1,"min_peers_seeing":5,"sources":{"4":{"status":"unknown","url":"https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz"},"6":{"status":"unknown","url":"https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz"}}}`)
	if err := tw.WriteHeader(&tar.Header{Name: risManifest, Mode: 0600, Size: int64(len(manifest))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	size := int64(raw.Len())
	for _, tc := range []struct {
		name     string
		limit    int64
		trailing int
		corrupt  bool
		want     string
	}{
		{name: "valid", limit: size + 1},
		{name: "exact", limit: size},
		{name: "header", limit: 511, want: "expanded size exceeds limit"},
		{name: "member", limit: 512 + int64(len(manifest)) - 1, want: "expanded size exceeds limit"},
		{name: "footer", limit: size - 1, want: "expanded size exceeds limit"},
		{name: "trailing exact", limit: size + 32, trailing: 32},
		{name: "trailing over", limit: size + 31, trailing: 32, want: "expanded size exceeds limit"},
		{name: "CRC at boundary", limit: size, corrupt: true, want: "checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var compressed bytes.Buffer
			z := gzip.NewWriter(&compressed)
			if _, err := z.Write(raw.Bytes()); err != nil {
				t.Fatal(err)
			}
			if _, err := z.Write(make([]byte, tc.trailing)); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			payload := compressed.Bytes()
			if tc.corrupt {
				payload[len(payload)-8] ^= 1
			}
			dir := t.TempDir()
			bundle := filepath.Join(dir, "bundle.gz")
			if err := os.WriteFile(bundle, payload, 0600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "restored")
			err := restoreRIS(bundle, snapshotHash(payload), out, nil, tc.limit)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(out, risManifest)); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed restore exposed output: %v", err)
			}
		})
	}
}
