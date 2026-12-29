package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestRunPrefixCandidatesWithEmptyList(t *testing.T) {
	dir := t.TempDir()
	dat, err := emit.EncodeDAT(mustSpace(t, "10.0.0.0/8", "fc00::/7"), mustSpace(t, "8.8.8.0/24", "2001:4860::/32"))
	if err != nil {
		t.Fatal(err)
	}
	datPath := filepath.Join(dir, "candidate.dat")
	if err := os.WriteFile(datPath, dat, 0600); err != nil {
		t.Fatal(err)
	}
	candidatesPath := filepath.Join(dir, "candidates.tsv")
	const header = "prefix\torigin_asn\tservice\tobserved_on\treview_after\tbgp_evidence\tregistration_evidence\n"
	if err := os.WriteFile(candidatesPath, []byte(header), 0600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "report.json")
	summaryPath := filepath.Join(dir, "summary.md")
	if err := RunPrefixCandidates(datPath, candidatesPath, filepath.Join(dir, "missing-provider-snapshot.json"), outPath, summaryPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Candidates []any  `json:"candidates"`
		Role       string `json:"role"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Candidates == nil || len(report.Candidates) != 0 || report.Role != "advisory-no-routing-change" {
		t.Fatalf("unexpected empty-candidate report: %+v", report)
	}
}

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
}

func TestPRDeltaBaselineProfile(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name, manifest string
		core, fail     bool
	}{
		{"core", `{"output_sha256":"` + sha + `","pipeline_contract":"v42-core-v1","source_profile":"v42-authoritative-core","core_blocks":true}`, true, false},
		{"native", `{"output_sha256":"` + sha + `","pipeline_contract":"v42-core-v2","source_profile":"v42-authoritative-core","core_blocks":true}`, true, false},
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
	for _, tc := range []struct {
		name string
		rows string
		want string
	}{
		{"core", required, ""},
		{"core-missing-rir", strings.TrimPrefix(required, "rir-RU\t1\t2\t3\n"), "missing source metrics: rir-RU"},
		{"core-duplicate", required + "rir-RU\t1\t2\t3\n", "duplicate source: rir-RU"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "metrics.tsv")
			if err := os.WriteFile(path, []byte(header+tc.rows), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := readSourceMetrics(path)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %q, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func mustSpace(t *testing.T, cidrs ...string) ipset.Space {
	t.Helper()
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	sp, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}
