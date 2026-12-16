package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTraceDeltaOverlaps(t *testing.T) {
	dir := t.TempDir()
	delta := filepath.Join(dir, "delta.json")
	src := filepath.Join(dir, "origins.txt")
	if err := os.WriteFile(delta, []byte(`{"candidate_dat_sha256":"abc","direct":{"ipv4":{"added":{"cidrs":["10.0.0.0/24"]},"removed":{"cidrs":["1.2.3.0/24"]}},"ipv6":{"added":{"cidrs":[]},"removed":{"cidrs":[]}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("1.2.3.0/25 AS1234\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := TraceDeltaOverlaps(delta, "removed-v4", []string{"selected-origins=" + src}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 overlapping prefixes") {
		t.Fatalf("unexpected trace output:\n%s", out.String())
	}
}

func TestReadGlobalASNRegistryAndWatchlist(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "asns.tsv")
	if err := os.WriteFile(p, []byte("asn\tname\nAS13335\tCloudflare\n15169\tGoogle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := readGlobalASNRegistry(p)
	if err != nil {
		t.Fatal(err)
	}
	if !m[13335] || !m[15169] || len(m) != 2 {
		t.Fatalf("unexpected registry: %v", m)
	}
	wl, err := readWatchlistASNs(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(wl) != 2 || wl[0] != 13335 || wl[1] != 15169 {
		t.Fatalf("unexpected watchlist: %v", wl)
	}
}
