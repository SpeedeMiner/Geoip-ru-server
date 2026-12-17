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

func TestReadSourceMetricsCoreUpstream(t *testing.T) {
	const header = "source_id\tunique_cidrs\tipv4_addresses\tipv6_addresses\n"
	const required = "rir-RU\t1\t2\t3\nrir-BY\t1\t2\t3\nrir-KZ\t1\t2\t3\ncorporate-company-asn-origins\t1\t2\t3\n"
	const hydra = "hydra-direct\t1\t2\t3\nhydra-whitelist\t1\t2\t3\n"
	for _, tc := range []struct {
		name string
		rows string
		core bool
		want string
	}{
		{"historical", required + hydra, false, ""},
		{"core", required, true, ""},
		{"historical-missing-hydra", required, false, "missing source metrics: hydra-direct"},
		{"historical-missing-whitelist", required + "hydra-direct\t1\t2\t3\n", false, "missing source metrics: hydra-whitelist"},
		{"core-missing-rir", strings.TrimPrefix(required, "rir-RU\t1\t2\t3\n"), true, "missing source metrics: rir-RU"},
		{"core-duplicate", required + "rir-RU\t1\t2\t3\n", true, "duplicate source: rir-RU"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "metrics.tsv")
			if err := os.WriteFile(path, []byte(header+tc.rows), 0o644); err != nil {
				t.Fatal(err)
			}
			rows, err := readSourceMetrics(path, tc.core)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %q, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.core {
				if _, ok := rows["hydra-direct"]; ok {
					t.Fatal("missing advisory must not be represented as zero coverage")
				}
			}
		})
	}
}
