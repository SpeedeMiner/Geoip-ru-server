package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type syntheticTarMember struct {
	name    string
	content []byte
	isDir   bool
}

func writeSyntheticTarGz(t *testing.T, path string, members []syntheticTarMember) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		hdr := &tar.Header{
			Name: m.name,
			Mode: 0644,
			Size: int64(len(m.content)),
		}
		if m.isDir {
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = 0755
			hdr.Size = 0
		} else {
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if !m.isDir && len(m.content) > 0 {
			if _, err := tw.Write(m.content); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeSyntheticGzipText(t *testing.T, path string, lines []string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(strings.Join(lines, "\n") + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestParsePythonCIDRAndRFC5952Canonicalization(t *testing.T) {
	validCases := []struct {
		raw          string
		want         string
		wantFamily   int
		wantHostBits bool
	}{
		{"198.51.100.0/24", "198.51.100.0/24", 4, false},
		{"198.51.100.9/24", "198.51.100.0/24", 4, true},
		{"198.51.100.1", "198.51.100.1/32", 4, false},
		{"198.0.0.0/08", "198.0.0.0/8", 4, false},
		{"198.51.100.0/08", "198.0.0.0/8", 4, true},
		{"0.0.0.0/0", "0.0.0.0/0", 4, false},
		{"0.0.0.1/0", "0.0.0.0/0", 4, true},
		// RFC 5952 lowercase, leading zero suppression, longest zero run & leftmost tie-break.
		{"2001:0DB8:0000:0000:0001:0000:0000:0001/64", "2001:db8::/64", 6, true},
		{"2001:0DB8:0000:0000:0001:0000:0000:0001/128", "2001:db8::1:0:0:1/128", 6, false},
		{"2001:db8:0:1:1:1:1:1/128", "2001:db8:0:1:1:1:1:1/128", 6, false},
		{"2001:0db8:0200:0000:0000:0000:0000:0000/48", "2001:db8:200::/48", 6, false},
		{"2001:db8::1", "2001:db8::1/128", 6, false},
		// IPv4-mapped IPv6 uses dotted-quad in current Python ipaddress.
		{"::ffff:192.0.2.0/120", "::ffff:192.0.2.0/120", 6, false},
		{"::ffff:192.0.2.5/120", "::ffff:192.0.2.0/120", 6, true},
		{"::ffff:0:0/96", "::ffff:0.0.0.0/96", 6, false},
	}

	for _, tc := range validCases {
		p, fam, hostBits, err := parsePythonCIDR(tc.raw)
		if err != nil {
			t.Fatalf("parsePythonCIDR(%q) unexpected error: %v", tc.raw, err)
		}
		if fam != tc.wantFamily {
			t.Fatalf("parsePythonCIDR(%q) family=%d, want %d", tc.raw, fam, tc.wantFamily)
		}
		if hostBits != tc.wantHostBits {
			t.Fatalf("parsePythonCIDR(%q) hostBits=%v, want %v", tc.raw, hostBits, tc.wantHostBits)
		}
		if got := formatCanonicalPrefix(p); got != tc.want {
			t.Fatalf("formatCanonicalPrefix(%q)=%q, want %q", tc.raw, got, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		" 198.51.100.0/24",
		"198.51.100.0/24 ",
		"198.51.100.0/33",
		"198.51.100.0/-1",
		"198.51.100.0/+24",
		"01.2.3.0/24",
		"2001:db8::/129",
		"fe80::1%eth0/64",
		"fe80::1%eth0",
		"bad",
		"198.51.100.0/24/24",
	}
	for _, raw := range invalidCases {
		if _, _, _, err := parsePythonCIDR(raw); err == nil {
			t.Fatalf("parsePythonCIDR(%q) succeeded, expected error", raw)
		}
	}
}

func TestTrieOverlapsScopeFiltering(t *testing.T) {
	scope := newIPTrie()
	scope.insert(netip.MustParsePrefix("198.51.100.0/24"))
	scope.insert(netip.MustParsePrefix("2001:db8:abcd::/48"))
	scope.compress()

	cases := []struct {
		cidr string
		want bool
	}{
		{"198.51.100.0/24", true},      // exact
		{"198.51.100.128/25", true},    // more-specific subnet
		{"198.51.0.0/16", true},        // covering supernet
		{"198.51.101.0/24", false},     // disjoint v4
		{"2001:db8:abcd:1::/64", true}, // more-specific v6
		{"2001:db8::/32", true},        // covering supernet v6
		{"2001:db8:abce::/48", false},  // disjoint v6
	}
	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		if got := scope.overlaps(p); got != tc.want {
			t.Fatalf("scope.overlaps(%s)=%v, want %v", tc.cidr, got, tc.want)
		}
	}

	emptyScope := newIPTrie()
	emptyScope.compress()
	if emptyScope.overlaps(netip.MustParsePrefix("198.51.100.0/24")) {
		t.Fatal("empty scope trie should not overlap any prefix")
	}
}

func TestBGPIndexDeterminismScopePeersAndEdgeCases(t *testing.T) {
	tmp := t.TempDir()

	scopeFile := filepath.Join(tmp, "scope.txt")
	if err := os.WriteFile(scopeFile, []byte(strings.Join([]string{
		"# Scope prefixes",
		"198.51.100.0/24",
		"2001:db8:100::/48",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	membersA := []syntheticTarMember{
		{name: "as-ip-blocks/as/12389/", isDir: true},
		{
			name: "as-ip-blocks/as/12389/aggregated.json",
			content: []byte(`{
				"asn": 12389,
				"metadata": {"countryCode": "ru", "handle": "ROSTELECOM\tAS", "description": "Line1\nLine2"},
				"prefixes": {
					"ipv4": ["5.3.0.0/16", "5.3.0.0/16"],
					"ipv6": ["2001:0DB8:0200:0000::/48"]
				}
			}`),
		},
		{
			name: "as-ip-blocks/as/13335/aggregated.json",
			content: []byte(`{
				"asn": 13335,
				"metadata": {"countryCode": "US", "handle": "CLOUDFLARENET", "description": "Cloudflare"},
				"prefixes": {
					"ipv4": ["198.51.100.0/24", "0.0.0.0/0"],
					"ipv6": ["2001:0db8:0100::/48", "::ffff:192.0.2.0/120"]
				}
			}`),
		},
		{
			name: "as-ip-blocks/as/64500/aggregated.json",
			content: []byte(`{
				"asn": 64500,
				"metadata": {"countryCode": "DE"},
				"prefixes": {
					"ipv4": ["198.51.100.128/25", "203.0.113.0/24"],
					"ipv6": ["2001:db8:100:1::/64", "2001:db8:999::/48"]
				}
			}`),
		},
		{
			// Empty prefix lists record.
			name: "as-ip-blocks/as/25106/aggregated.json",
			content: []byte(`{
				"asn": 25106,
				"metadata": {"countryCode": "BY", "handle": "MTS-BY"},
				"prefixes": {"ipv4": [], "ipv6": []}
			}`),
		},
		{
			// Unrelated file in archive must be ignored.
			name:    "as-ip-blocks/README.md",
			content: []byte("ignored"),
		},
	}

	// Reversed member order to prove output determinism.
	membersB := []syntheticTarMember{
		membersA[5], membersA[4], membersA[3], membersA[2], membersA[1], membersA[0],
	}

	tarA := filepath.Join(tmp, "a.tar.gz")
	tarB := filepath.Join(tmp, "b.tar.gz")
	writeSyntheticTarGz(t, tarA, membersA)
	writeSyntheticTarGz(t, tarB, membersB)

	risV4LinesA := []string{
		"% RISwhois dump IPv4",
		"",
		"13335\t198.51.100.0/24\t12",
		"AS64501\t198.51.100.0/24\t4",
		"64502\t198.51.100.128/25\t5",
		"64503\t203.0.113.0/24\t20",
		"{64504, 64505}\t198.51.100.0/24\t7",
		"0\t198.51.100.0/24\t9",
		"64502\t0.0.0.0/0\t50",
	}
	risV4LinesB := []string{
		risV4LinesA[8], risV4LinesA[7], risV4LinesA[6], risV4LinesA[5],
		risV4LinesA[4], risV4LinesA[3], risV4LinesA[2], risV4LinesA[0],
	}

	risV6LinesA := []string{
		"# Header comment",
		"13335\t2001:db8:100::/48\t3",
		"13335\t2001:0db8:0100::/48\t8", // duplicate (prefix, asn) promoted to max peers=8 (strong only!)
		"64501\t2001:db8:100:2::/64\t4", // weak (1..4)
		"64502\t2001:db8:100:3::/64\t0", // 0 peers -> neither strong nor weak
		"64503\t2000::/3\t25",           // overbroad (< /12) -> ignored_overbroad_ris_routes
		"64504\t2000::/3\t30",           // multi-origin on same overbroad prefix -> still counted once!
		"64505\t::ffff:192.0.2.0/120\t10",
		"64505\t::/0\t10",
	}
	risV6LinesB := []string{
		risV6LinesA[8], risV6LinesA[7], risV6LinesA[6], risV6LinesA[5],
		risV6LinesA[4], risV6LinesA[3], risV6LinesA[2], risV6LinesA[1],
	}

	ris4A, ris4B := filepath.Join(tmp, "ris4a.gz"), filepath.Join(tmp, "ris4b.gz")
	ris6A, ris6B := filepath.Join(tmp, "ris6a.gz"), filepath.Join(tmp, "ris6b.gz")
	writeSyntheticGzipText(t, ris4A, risV4LinesA)
	writeSyntheticGzipText(t, ris4B, risV4LinesB)
	writeSyntheticGzipText(t, ris6A, risV6LinesA)
	writeSyntheticGzipText(t, ris6B, risV6LinesB)

	outA := filepath.Join(tmp, "outA")
	outB := filepath.Join(tmp, "outB")

	code, err := runBGPIndexCLI([]string{
		"--ipverse-archive", tarA,
		"--ris-ipv4", ris4A,
		"--ris-ipv6", ris6A,
		"--target-asns", "AS12389,25106",
		"--global-asns", "AS13335",
		"--scope-prefixes", scopeFile,
		"--out-dir", outA,
	})
	if err != nil || code != 0 {
		t.Fatalf("runBGPIndexCLI A failed: code=%d err=%v", code, err)
	}

	code, err = runBGPIndexCLI([]string{
		"--ipverse-archive", tarB,
		"--ris-ipv4", ris4B,
		"--ris-ipv6", ris6B,
		"--target-asns", "25106,AS12389",
		"--global-asns", "13335",
		"--scope-prefixes", scopeFile,
		"--out-dir", outB,
	})
	if err != nil || code != 0 {
		t.Fatalf("runBGPIndexCLI B failed: code=%d err=%v", code, err)
	}

	// Every data file (other than compressed archive sha256/bytes in index-manifest.json)
	// must be 100% byte-for-byte identical regardless of input tar/RIS ordering!
	dataFiles := []string{
		"target_asns.txt",
		"global_asns.txt",
		"scope_prefixes.txt",
		"global_bgp_prefixes.txt",
		"regional_asn_observations.jsonl",
		"global_asn_ipverse.jsonl",
		"ipverse_conflicts.tsv",
		"ris_routes_v4.tsv",
		"ris_routes_v6.tsv",
		"ipv6_guard_ipverse_prefixes.txt",
		"ipv6_guard_ris_strong_prefixes.txt",
		"ipv6_guard_ris_weak_prefixes.txt",
	}
	for _, name := range dataFiles {
		aBytes, errA := os.ReadFile(filepath.Join(outA, name))
		bBytes, errB := os.ReadFile(filepath.Join(outB, name))
		if errA != nil || errB != nil {
			t.Fatalf("read %s: errA=%v errB=%v", name, errA, errB)
		}
		if !bytes.Equal(aBytes, bBytes) {
			t.Fatalf("determinism mismatch in %s:\nA:\n%s\nB:\n%s", name, aBytes, bBytes)
		}
	}

	// Verify scope filtering excluded out-of-scope 203.0.113.0/24 and 2001:db8:999::/48 conflicts.
	conflictsRaw, err := os.ReadFile(filepath.Join(outA, "ipverse_conflicts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	conflictsStr := string(conflictsRaw)
	if !strings.Contains(conflictsStr, "4\t198.51.100.128/25\t64500\n") ||
		!strings.Contains(conflictsStr, "6\t2001:db8:100:1::/64\t64500\n") {
		t.Fatalf("expected in-scope conflicts missing:\n%s", conflictsStr)
	}
	if strings.Contains(conflictsStr, "203.0.113.0/24") || strings.Contains(conflictsStr, "2001:db8:999::/48") {
		t.Fatalf("out-of-scope conflict leaked into ipverse_conflicts.tsv:\n%s", conflictsStr)
	}

	// Verify RIS IPv4 scope filtering and AS-SET -> asn=0 mapping.
	ris4Raw, err := os.ReadFile(filepath.Join(outA, "ris_routes_v4.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	ris4Str := string(ris4Raw)
	if strings.Contains(ris4Str, "203.0.113.0/24") {
		t.Fatalf("out-of-scope non-global RIS route leaked:\n%s", ris4Str)
	}
	if !strings.Contains(ris4Str, "198.51.100.0/24\t0\t7\n") {
		t.Fatalf("expected AS-SET mapped to asn=0 in ris_routes_v4.tsv:\n%s", ris4Str)
	}

	// Verify RIS IPv6 peer thresholds & duplicate promotion (2001:db8:100::/48 promoted from 3 to 8 -> strong only, not weak; peers=0 excluded from weak).
	strongRaw, _ := os.ReadFile(filepath.Join(outA, "ipv6_guard_ris_strong_prefixes.txt"))
	weakRaw, _ := os.ReadFile(filepath.Join(outA, "ipv6_guard_ris_weak_prefixes.txt"))
	if !strings.Contains(string(strongRaw), "2001:db8:100::/48\n") {
		t.Fatalf("expected 2001:db8:100::/48 in strong RIS IPv6:\n%s", strongRaw)
	}
	if strings.Contains(string(weakRaw), "2001:db8:100::/48\n") {
		t.Fatalf("promoted route 2001:db8:100::/48 must not appear in weak RIS IPv6:\n%s", weakRaw)
	}
	if !strings.Contains(string(weakRaw), "2001:db8:100:2::/64\n") {
		t.Fatalf("expected peers=4 route in weak RIS IPv6:\n%s", weakRaw)
	}
	if strings.Contains(string(weakRaw), "2001:db8:100:3::/64\n") {
		t.Fatalf("peers=0 route must not appear in weak RIS IPv6:\n%s", weakRaw)
	}

	// Verify manifest counters (ignored_overbroad_ris_routes == 1, invalid_prefixes == 1 for 0.0.0.0/0).
	manifestRaw, err := os.ReadFile(filepath.Join(outA, "index-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest bgpIndexManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.IPverse.ShadowError != "" || manifest.IPverse.IPv6GuardError != "" {
		t.Fatalf("unexpected ipverse errors: shadow=%q guard=%q", manifest.IPverse.ShadowError, manifest.IPverse.IPv6GuardError)
	}
	if manifest.IPverse.InvalidPrefixes != 1 {
		t.Fatalf("expected 1 invalid/default prefix (0.0.0.0/0), got %d", manifest.IPverse.InvalidPrefixes)
	}
	if manifest.RIS["6"].IPv6GuardIgnoredOverbroadCount != 1 {
		t.Fatalf("expected 1 distinct ignored overbroad RIS IPv6 route, got %d", manifest.RIS["6"].IPv6GuardIgnoredOverbroadCount)
	}
}

func TestBGPIndexErrorHandlingAndConsumerIsolation(t *testing.T) {
	tmp := t.TempDir()

	// Usage error returns code 2.
	if code, err := runBGPIndexCLI([]string{"--unknown-flag"}); err == nil || code != 2 {
		t.Fatalf("expected exit code 2 on bad CLI flags, got code=%d err=%v", code, err)
	}

	// Corrupt tar.gz returns code 1.
	corruptTar := filepath.Join(tmp, "corrupt.tar.gz")
	if err := os.WriteFile(corruptTar, []byte("not-a-gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runBGPIndexCLI([]string{"--ipverse-archive", corruptTar, "--out-dir", filepath.Join(tmp, "bad1")}); err == nil || code != 1 {
		t.Fatalf("expected exit code 1 on corrupt archive, got code=%d err=%v", code, err)
	}

	// Archive with invalid IPv4 CIDR string + host-bits IPv6:
	// - extract normalizes host-bits IPv6 and counts invalid IPv4 without failing;
	// - ipv6_guard does NOT parse IPv4 so ipv6_guard_error stays "" (while normalizing IPv6!);
	// - shadow requires strict CIDRs so shadow_error is recorded.
	mixedTar := filepath.Join(tmp, "mixed.tar.gz")
	writeSyntheticTarGz(t, mixedTar, []syntheticTarMember{
		{
			name: "as-ip-blocks/as/12389/aggregated.json",
			content: []byte(`{
				"asn": 12389,
				"metadata": {"countryCode": "RU"},
				"prefixes": {
					"ipv4": ["not-a-cidr"],
					"ipv6": ["2001:db8:100::1/48"]
				}
			}`),
		},
	})
	mixedOut := filepath.Join(tmp, "mixedOut")
	if code, err := runBGPIndexCLI([]string{
		"--ipverse-archive", mixedTar,
		"--target-asns", "12389",
		"--out-dir", mixedOut,
	}); err != nil || code != 0 {
		t.Fatalf("unexpected error on mixed archive: code=%d err=%v", code, err)
	}
	rawManifest, err := os.ReadFile(filepath.Join(mixedOut, "index-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m bgpIndexManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.IPverse.InvalidPrefixes != 1 || m.IPverse.NormalizedPrefixes != 1 {
		t.Fatalf("expected invalid=1 normalized=1, got invalid=%d normalized=%d", m.IPverse.InvalidPrefixes, m.IPverse.NormalizedPrefixes)
	}
	if m.IPverse.IPv6GuardError != "" {
		t.Fatalf("ipv6_guard must not fail on unparsed IPv4 strings or host-bits IPv6, got %q", m.IPverse.IPv6GuardError)
	}
	if m.IPverse.ShadowError == "" {
		t.Fatal("shadow_error should record strict IPv4 parse error")
	}

	// Non-canonical RIS CIDR (host bits set) must fail with code 1.
	badRIS := filepath.Join(tmp, "bad_ris4.gz")
	writeSyntheticGzipText(t, badRIS, []string{"13335\t198.51.100.5/24\t10"})
	if code, err := runBGPIndexCLI([]string{
		"--ipverse-archive", mixedTar,
		"--ris-ipv4", badRIS,
		"--out-dir", filepath.Join(tmp, "bad2"),
	}); err == nil || code != 1 {
		t.Fatalf("expected exit code 1 on non-canonical RIS CIDR, got code=%d err=%v", code, err)
	}
}

func TestBGPIndexNullFamilyIsolation(t *testing.T) {
	nullFamily := decodePrefixFamily(json.RawMessage("null"), true)
	if !nullFamily.extractEmpty || nullFamily.isList {
		t.Fatalf("null family must be empty only for extractor: %+v", nullFamily)
	}
	nullItem := decodePrefixFamily(json.RawMessage(`[null,"198.51.100.0/24"]`), true)
	if !nullItem.isList || nullItem.allStrings || nullItem.nonStringCount != 1 || len(nullItem.strings) != 1 {
		t.Fatalf("null element must not be treated as a valid string: %+v", nullItem)
	}

	tmp := t.TempDir()
	archive := filepath.Join(tmp, "null.tar.gz")
	out := filepath.Join(tmp, "out")
	writeSyntheticTarGz(t, archive, []syntheticTarMember{
		{
			name:    "as-ip-blocks/as/12389/aggregated.json",
			content: []byte(`{"asn":12389,"prefixes":{"ipv4":null,"ipv6":["2001:db8::/32"]}}`),
		},
		{
			name:    "as-ip-blocks/as/12390/aggregated.json",
			content: []byte(`{"asn":12390,"prefixes":{"ipv4":[null],"ipv6":[]}}`),
		},
	})
	if code, err := runBGPIndexCLI([]string{"--ipverse-archive", archive, "--out-dir", out}); err != nil || code != 0 {
		t.Fatalf("extractor-compatible archive rejected: code=%d err=%v", code, err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "index-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m bgpIndexManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.IPverse.InvalidPrefixes != 1 || m.IPverse.ShadowError == "" || m.IPverse.IPv6GuardError == "" {
		t.Fatalf("unexpected null family/element validation: %+v", m.IPverse)
	}
}
