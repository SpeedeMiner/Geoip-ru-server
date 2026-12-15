package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSourceMetricsAndBlockFeedDelta(t *testing.T) {
	dir := t.TempDir()
	cand := filepath.Join(dir, "cand")
	if err := os.MkdirAll(cand, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cand, "geoip_RU.dat"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cand, "geoip_RU_input_provenance.tsv"), []byte("h\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cand, "antifilter-subnet.lst"), []byte("1.2.3.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "delta.json")
	sum := filepath.Join(dir, "summary.md")
	if err := RunBlockFeedDelta("SpeedeMiner/Geoip-ru-server", cand, strings.Repeat("a", 40), out, sum); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	feeds := doc["feeds"].(map[string]any)
	sub := feeds["antifilter-subnet.lst"].(map[string]any)
	if sub["candidate_ipv4_addresses"] != "256" {
		t.Fatalf("got %v, want 256", sub["candidate_ipv4_addresses"])
	}
}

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
