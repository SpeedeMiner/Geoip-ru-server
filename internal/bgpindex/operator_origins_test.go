package bgpindex

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestOperatorRISVisibility(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "ipverse.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	data, _ := json.Marshal(map[string]any{"asn": 123, "prefixes": map[string]any{"ipv4": []string{"8.8.8.0/24"}, "ipv6": []string{}}})
	if err := tw.WriteHeader(&tar.Header{Name: "repo/as/123/aggregated.json", Mode: 0600, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	for _, close := range []func() error{tw.Close, gz.Close, f.Close} {
		if err := close(); err != nil {
			t.Fatal(err)
		}
	}
	writeRIS := func(family int, data string) {
		t.Helper()
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family)))
		if err != nil {
			t.Fatal(err)
		}
		z := gzip.NewWriter(f)
		if _, err := z.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	writeRIS(6, "AS123 2001:4860::/32 10\n")
	prefix := netip.MustParsePrefix("8.8.8.0/24")
	for peers := 1; peers <= 5; peers++ {
		writeRIS(4, fmt.Sprintf("AS123 8.8.8.0/24 10\nAS124 8.8.8.0/24 %d\nAS123 8.8.8.0/24 8\nAS123,AS124 8.8.8.0/24 10\n", peers))
		idx, err := ReadOperatorOrigins(archive, dir, map[netip.Prefix]bool{prefix: true})
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if peers == 5 {
			want = 2
		}
		if len(idx.RIS[prefix]) != want || idx.RIS[prefix][0] != 123 {
			t.Fatalf("peers=%d origins=%v", peers, idx.RIS[prefix])
		}
	}
}
