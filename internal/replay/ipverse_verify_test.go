package replay

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateIPverseGlobalPAX(t *testing.T) {
	for _, tc := range []struct {
		name    string
		records map[string]string
		min     int64
		wantErr bool
	}{
		{"git archive comment", map[string]string{"comment": "0123456789abcdef0123456789abcdef01234567"}, 1, false},
		{"metadata does not count", map[string]string{"comment": "fixture"}, 2, true},
		{"global path override", map[string]string{"path": "as/123/aggregated.json"}, 1, true},
		{"global size override", map[string]string{"size": "1"}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "archive.tar.gz")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			if err := tw.WriteHeader(&tar.Header{
				Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader,
				Format: tar.FormatPAX, PAXRecords: tc.records,
			}); err != nil {
				t.Fatal(err)
			}
			raw := []byte(`{"asn":123,"metadata":{},"prefixes":{"ipv4":[],"ipv6":[]}}`)
			if err := tw.WriteHeader(&tar.Header{Name: "as/123/aggregated.json", Mode: 0644, Size: int64(len(raw))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(raw); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := ValidateIPverseArchive(path, 1, tc.min, 1<<20); (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
