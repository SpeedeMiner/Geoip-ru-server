package audit

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
)

func TestPRDeltaCoreToCore(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dat, err := emit.EncodeDAT(mustSpace(t, "10.0.0.0/8", "fc00::/7"),
		mustSpace(t, "8.8.8.0/24", "2a09:7c47::/32"))
	if err != nil {
		t.Fatal(err)
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(dat))
	manifest := fmt.Sprintf(`{"output_sha256":%q,"pipeline_contract":"v42-core-v1","source_profile":"v42-authoritative-core","core_blocks":true}`, sha)
	metrics := "source_id\tunique_cidrs\tipv4_addresses\tipv6_addresses\n" +
		"rir-RU\t1\t2\t3\nrir-BY\t1\t2\t3\nrir-KZ\t1\t2\t3\ncorporate-company-asn-origins\t1\t2\t3\n"
	opts := PRDeltaOptions{
		Candidate: write("candidate.dat", dat), Reference: write("previous.dat", dat),
		ReferenceChecksum: write("checksum", []byte(sha+"  geoip_RU.dat\n")),
		CandidateManifest: write("candidate.json", []byte(manifest)),
		PreviousManifest:  write("previous.json", []byte(manifest)),
		CurrentMetrics:    write("current.tsv", []byte(metrics)), PreviousMetrics: write("previous.tsv", []byte(metrics)),
		ExactOutput: filepath.Join(dir, "delta.json"), Revision: strings.Repeat("a", 40),
	}
	if err := RunPRDelta(opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	opts.PreviousManifest = write("historical.json", []byte(fmt.Sprintf(`{"output_sha256":%q,"pipeline_contract":"v42-normalized-v1"}`, sha)))
	if err := RunPRDelta(opts, io.Discard); err == nil || !strings.Contains(err.Error(), "missing source metrics: hydra-direct") {
		t.Fatalf("historical baseline must require Hydra, got %v", err)
	}
}

func TestPRDeltaBaselineProfile(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name, manifest string
		core, fail     bool
	}{
		{"core", `{"output_sha256":"` + sha + `","pipeline_contract":"v42-core-v1","source_profile":"v42-authoritative-core","core_blocks":true}`, true, false},
		{"historical", `{"output_sha256":"` + sha + `","pipeline_contract":"v42-normalized-v1"}`, false, false},
		{"legacy", `{"output_sha256":"` + sha + `"}`, false, false},
		{"inconsistent-core", `{"output_sha256":"` + sha + `","pipeline_contract":"v42-core-v1"}`, false, true},
		{"wrong-dat", `{"output_sha256":"wrong"}`, false, true},
		{"invalid-json", `{`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(p, []byte(tc.manifest), 0600); err != nil {
				t.Fatal(err)
			}
			core, err := readPRDeltaBaselineProfile(p, sha)
			if (err != nil) != tc.fail || core != tc.core {
				t.Fatalf("core=%v err=%v", core, err)
			}
		})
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
