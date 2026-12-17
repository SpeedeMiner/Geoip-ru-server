package ipset

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func assertCanonical32(t *testing.T, s Set32) {
	t.Helper()
	rs := s.Ranges()
	for i, r := range rs {
		if r.Start > r.End {
			t.Fatalf("range %d inverted: %+v", i, r)
		}
		if i > 0 {
			prev := rs[i-1]
			if r.Start <= prev.End {
				t.Fatalf("ranges %d and %d overlap: %+v vs %+v", i-1, i, prev, r)
			}
			if prev.End < math.MaxUint32 && r.Start == prev.End+1 {
				t.Fatalf("ranges %d and %d adjacent (not coalesced): %+v vs %+v", i-1, i, prev, r)
			}
		}
	}
}

func assertCanonical128(t *testing.T, s Set128) {
	t.Helper()
	rs := s.Ranges()
	for i, r := range rs {
		if r.End.Less(r.Start) {
			t.Fatalf("range %d inverted: %+v", i, r)
		}
		if i > 0 {
			prev := rs[i-1]
			if !prev.End.Less(r.Start) {
				t.Fatalf("ranges %d and %d overlap: %+v vs %+v", i-1, i, prev, r)
			}
			if adj, ok := prev.End.AddOne(); ok && adj.Equal(r.Start) {
				t.Fatalf("ranges %d and %d adjacent (not coalesced): %+v vs %+v", i-1, i, prev, r)
			}
		}
	}
}

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, v := range values {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

func TestSet32Boundaries(t *testing.T) {
	all, err := FromPrefixes32(mustPrefixes("0.0.0.0/0"))
	if err != nil {
		t.Fatal(err)
	}
	assertCanonical32(t, all)
	if got := all.Count(); got != "4294967296" {
		t.Fatalf("0.0.0.0/0 count = %s, want 4294967296", got)
	}
	if !slices.Equal(all.ToCIDRs(), mustPrefixes("0.0.0.0/0")) {
		t.Fatalf("0.0.0.0/0 ToCIDRs = %v", all.ToCIDRs())
	}

	first, _ := FromPrefixes32(mustPrefixes("0.0.0.0/32"))
	last, _ := FromPrefixes32(mustPrefixes("255.255.255.255/32"))
	mid, _ := FromPrefixes32(mustPrefixes("127.255.255.255/32", "128.0.0.0/32"))
	assertCanonical32(t, mid)
	if mid.Len() != 1 {
		t.Fatalf("expected 127.255.255.255 and 128.0.0.0 to coalesce, got %v", mid.Ranges())
	}

	withoutEnds := all.Subtract(first.Union(last))
	assertCanonical32(t, withoutEnds)
	if withoutEnds.Contains(0) || withoutEnds.Contains(math.MaxUint32) {
		t.Fatalf("expected endpoints removed")
	}
	if !withoutEnds.Contains(1) || !withoutEnds.Contains(math.MaxUint32-1) {
		t.Fatalf("expected interior endpoints preserved")
	}
	if !withoutEnds.Union(first).Union(last).Equal(all) {
		t.Fatalf("re-union did not recover 0.0.0.0/0")
	}
	if !all.Subtract(all).IsEmpty() {
		t.Fatalf("all \\ all not empty")
	}
	if !all.Subtract(last).Union(last).Equal(all) {
		t.Fatalf("MaxUint32 subtract round-trip failed")
	}
	if !all.Subtract(first).Union(first).Equal(all) {
		t.Fatalf("0 subtract round-trip failed")
	}
}

func TestSet128BoundariesAndIPv4Mapped(t *testing.T) {
	all, err := FromPrefixes128(mustPrefixes("::/0"))
	if err != nil {
		t.Fatal(err)
	}
	assertCanonical128(t, all)
	wantAll := "340282366920938463463374607431768211456"
	if got := all.Count(); got != wantAll {
		t.Fatalf("::/0 count = %s, want %s", got, wantAll)
	}
	if !slices.Equal(all.ToCIDRs(), mustPrefixes("::/0")) {
		t.Fatalf("::/0 ToCIDRs = %v", all.ToCIDRs())
	}

	loCarry, err := FromPrefixes128(mustPrefixes("0:0:0:0:ffff:ffff:ffff:ffff/128", "0:0:0:1::/128"))
	if err != nil {
		t.Fatal(err)
	}
	assertCanonical128(t, loCarry)
	if loCarry.Len() != 1 {
		t.Fatalf("expected Lo->Hi carry coalescence, got %+v", loCarry.Ranges())
	}

	signBit, err := FromPrefixes128(mustPrefixes("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "8000::/128"))
	if err != nil {
		t.Fatal(err)
	}
	assertCanonical128(t, signBit)
	if signBit.Len() != 1 {
		t.Fatalf("expected 7fff..ffff and 8000:: coalescence, got %+v", signBit.Ranges())
	}

	first, _ := FromPrefixes128(mustPrefixes("::/128"))
	last, _ := FromPrefixes128(mustPrefixes("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"))
	if !all.Subtract(first.Union(last)).Union(first).Union(last).Equal(all) {
		t.Fatalf("IPv6 endpoint subtract round-trip failed")
	}

	// IPv4-mapped IPv6 must remain in IPv6 and be rejected by Set32.
	mapped := netip.MustParsePrefix("::ffff:192.0.2.0/120")
	if _, err := FromPrefixes32([]netip.Prefix{mapped}); err == nil {
		t.Fatalf("expected FromPrefixes32 to reject IPv4-mapped IPv6")
	}
	sp, err := FromPrefixes([]netip.Prefix{mapped})
	if err != nil {
		t.Fatal(err)
	}
	if !sp.V4.IsEmpty() || sp.V6.IsEmpty() {
		t.Fatalf("IPv4-mapped IPv6 must stay in V6 only, got v4=%v v6=%v", sp.V4.Ranges(), sp.V6.Ranges())
	}
	if sp.V4.ContainsAddr(netip.MustParseAddr("192.0.2.1")) {
		t.Fatalf("IPv4-mapped IPv6 leaked into V4")
	}
	if !sp.V6.ContainsAddr(netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatalf("IPv4-mapped IPv6 missing from V6")
	}
}

// referenceSummarizePolicySpace is a literal copy of summarizePolicySpace()
// from .github/scripts/geoip-v37-builder/policy_cli.go:250-267 to guarantee
// byte-for-byte digest compatibility with PR #190 golden files.
func referenceSummarizePolicySpace(sp Space) string {
	type address128 struct{ hi, lo uint64 }
	type addressInterval struct{ first, last address128 }
	var space [2][]addressInterval
	for _, r := range sp.V4.Ranges() {
		space[0] = append(space[0], addressInterval{
			first: address128{0, uint64(r.Start)},
			last:  address128{0, uint64(r.End)},
		})
	}
	for _, r := range sp.V6.Ranges() {
		space[1] = append(space[1], addressInterval{
			first: address128{r.Start.Hi, r.Start.Lo},
			last:  address128{r.End.Hi, r.End.Lo},
		})
	}
	digest := sha256.New()
	for family, set := range space {
		var header [9]byte
		header[0] = byte(family*2 + 4)
		binary.BigEndian.PutUint64(header[1:], uint64(len(set)))
		digest.Write(header[:])
		var buf [32]byte
		for _, value := range set {
			binary.BigEndian.PutUint64(buf[:8], value.first.hi)
			binary.BigEndian.PutUint64(buf[8:16], value.first.lo)
			binary.BigEndian.PutUint64(buf[16:24], value.last.hi)
			binary.BigEndian.PutUint64(buf[24:], value.last.lo)
			digest.Write(buf[:])
		}
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func TestBinaryDigestMatchesSummarizePolicySpace(t *testing.T) {
	cases := []struct {
		name     string
		prefixes []string
	}{
		{"empty", nil},
		{"ipv4_only", []string{"192.0.2.0/24", "198.51.100.0/24", "255.255.255.255/32"}},
		{"ipv6_only", []string{"2001:db8::/32", "fe80::/10", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}},
		{"dual_stack", []string{"0.0.0.0/0", "::/0"}},
		{"mapped_and_boundaries", []string{"0.0.0.0/32", "127.255.255.255/32", "128.0.0.0/32", "::/128", "::ffff:192.0.2.0/120", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "8000::/128"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp, err := FromPrefixes(mustPrefixes(tc.prefixes...))
			if err != nil {
				t.Fatal(err)
			}
			got := sp.BinaryDigest()
			want := referenceSummarizePolicySpace(sp)
			if got != want {
				t.Fatalf("BinaryDigest = %s, want %s", got, want)
			}
		})
	}
}

func TestCanonicalHexDigestLF(t *testing.T) {
	s4, _ := FromRanges32([]Range32{{Start: 0x0a000000, End: 0x0a0000ff}, {Start: 0xffffffff, End: 0xffffffff}})
	want4 := sha256.Sum256([]byte("0a000000-0a0000ff\nffffffff-ffffffff\n"))
	if got := s4.CanonicalHexDigest(); got != hex.EncodeToString(want4[:]) {
		t.Fatalf("Set32 CanonicalHexDigest = %s, want %s", got, hex.EncodeToString(want4[:]))
	}

	s6, _ := FromRanges128([]Range128{{Start: ZeroUint128, End: Uint128{Hi: 0, Lo: 1}}})
	want6Str := strings.Repeat("0", 32) + "-" + strings.Repeat("0", 31) + "1\n"
	want6 := sha256.Sum256([]byte(want6Str))
	if got := s6.CanonicalHexDigest(); got != hex.EncodeToString(want6[:]) {
		t.Fatalf("Set128 CanonicalHexDigest = %s, want %s", got, hex.EncodeToString(want6[:]))
	}
}

func TestImmutability(t *testing.T) {
	s4, _ := FromPrefixes32(mustPrefixes("10.0.0.0/24"))
	rs4 := s4.Ranges()
	rs4[0].Start = 999
	if s4.Ranges()[0].Start == 999 {
		t.Fatalf("Set32 mutated via Ranges() slice")
	}

	s6, _ := FromPrefixes128(mustPrefixes("2001:db8::/32"))
	rs6 := s6.Ranges()
	rs6[0].Start.Hi = 999
	if s6.Ranges()[0].Start.Hi == 999 {
		t.Fatalf("Set128 mutated via Ranges() slice")
	}
}
