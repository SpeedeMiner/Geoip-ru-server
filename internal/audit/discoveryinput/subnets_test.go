package discoveryinput

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestSubnetArchive(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	body := "9.9.9.0/24\n11.0.0.0/8\n2001:db8::/112\n2001:db8:1::/48\n"
	if err := w.WriteHeader(&tar.Header{Name: "antifilter-subnet.lst", Mode: 0644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "v41-block-inputs.tar.gz")
	if err := os.WriteFile(archive, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "v41-reviewed-rkn-ip-records.tsv"), []byte("CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n8.8.8.8/32\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.org/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	space, err := ReadDiscoveryBlockFeed(dir, dir, filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	for prefix, want := range map[string]bool{"9.9.9.0/24": true, "11.0.0.0/8": false, "2001:db8::/112": true, "2001:db8:1::/48": false} {
		one, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(prefix)})
		if err != nil || (!space.Intersect(one).IsEmpty()) != want {
			t.Fatalf("%s: wanted inclusion %t, error %v", prefix, want, err)
		}
	}
	if err := os.WriteFile(archive, []byte("broken gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSubnetFeed(dir); err == nil {
		t.Fatal("corrupt archive accepted")
	}
}
