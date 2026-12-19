package policy

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCompatIndexedOverlayMatchesArchive(t *testing.T) {
	root := t.TempDir()
	index := filepath.Join(root, "loo-bgp-index")
	if err := os.MkdirAll(index, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(index, "ris_routes_v4.tsv"), "cidr\tasn\tpeers\n10.0.0.0/7\t64500\t5\n192.0.2.0/24\t64500\t4\n198.51.100.0/24\t64500\t5\n")
	write(filepath.Join(index, "ris_routes_v6.tsv"), "cidr\tasn\tpeers\n2001:db8::/32\t64500\t6\n")
	routes := readCompatRIS(root, map[int]bool{64500: true})
	if len(routes[64500]) != 3 {
		t.Fatalf("strong routes = %v", routes)
	}
	f, err := os.Create(filepath.Join(root, "as-ip-blocks.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, asn := range []string{"64500", "64501"} {
		body := []byte(`{"prefixes":{"ipv4":["203.0.113.0/24","10.0.0.0/7"],"ipv6":["2001:db8:1::/48","2001::/11"]}}`)
		if err := tw.WriteHeader(&tar.Header{Name: asn + "/aggregated.json", Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for _, close := range []func() error{tw.Close, gz.Close, f.Close} {
		if err := close(); err != nil {
			t.Fatal(err)
		}
	}
	records := []map[string]string{{"asn": "AS64500"}, {"asn": "AS64501"}}
	archive, err := computeOverlayPerASN(records, root, root, routes)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(index, "regional_asn_observations.jsonl"), `{"asn":64500,"ipv4":["203.0.113.0/24","10.0.0.0/7"],"ipv6":["2001:db8:1::/48","2001::/11"]}`+"\n")
	indexed, err := computeOverlayPerASN(records, root, root, routes)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(archive, indexed) {
		t.Fatalf("archive = %v, indexed with fallback = %v", archive, indexed)
	}
}
