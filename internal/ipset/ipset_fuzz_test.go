package ipset

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"testing"
)

var v4BoundaryCluster = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("0.0.0.0/0"),
	netip.MustParsePrefix("127.255.255.255/32"),
	netip.MustParsePrefix("128.0.0.0/32"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("10.0.0.0/16"),
	netip.MustParsePrefix("10.0.1.0/24"),
	netip.MustParsePrefix("192.0.2.0/30"),
	netip.MustParsePrefix("192.0.2.4/30"),
	netip.MustParsePrefix("198.51.100.0/24"),
}

var v6BoundaryCluster = []netip.Prefix{
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::/0"),
	netip.MustParsePrefix("0:0:0:0:ffff:ffff:ffff:ffff/128"),
	netip.MustParsePrefix("0:0:0:1::/128"),
	netip.MustParsePrefix("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	netip.MustParsePrefix("8000::/128"),
	netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	netip.MustParsePrefix("::ffff:192.0.2.0/120"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:db8:1::/48"),
	netip.MustParsePrefix("2001:db8:1:2::/64"),
}

func decodePrefixes32(data []byte) ([]netip.Prefix, []byte) {
	if len(data) == 0 {
		return nil, data
	}
	count := int(data[0]%12) + 1
	data = data[1:]
	out := make([]netip.Prefix, 0, count)
	for i := 0; i < count && len(data) > 0; i++ {
		mode := data[0] % 3
		data = data[1:]
		if mode == 0 && len(data) >= 1 {
			out = append(out, v4BoundaryCluster[int(data[0])%len(v4BoundaryCluster)])
			data = data[1:]
			continue
		}
		if len(data) < 5 {
			break
		}
		raw := binary.BigEndian.Uint32(data[:4])
		bits := 16 + int(data[4]%17) // dense /16../32
		if mode == 2 {
			bits = int(data[4] % 33) // full /0../32
		}
		data = data[5:]
		out = append(out, netip.PrefixFrom(AddrFromUint32(raw), bits).Masked())
	}
	return out, data
}

func decodePrefixes128(data []byte) ([]netip.Prefix, []byte) {
	if len(data) == 0 {
		return nil, data
	}
	count := int(data[0]%12) + 1
	data = data[1:]
	out := make([]netip.Prefix, 0, count)
	for i := 0; i < count && len(data) > 0; i++ {
		mode := data[0] % 3
		data = data[1:]
		if mode == 0 && len(data) >= 1 {
			out = append(out, v6BoundaryCluster[int(data[0])%len(v6BoundaryCluster)])
			data = data[1:]
			continue
		}
		if len(data) < 17 {
			break
		}
		hi := binary.BigEndian.Uint64(data[:8])
		lo := binary.BigEndian.Uint64(data[8:16])
		bits := 32 + int(data[16]%33) // dense /32../64
		if mode == 2 {
			bits = int(data[16] % 129) // full /0../128
		}
		data = data[17:]
		out = append(out, netip.PrefixFrom(AddrFromUint128(Uint128{Hi: hi, Lo: lo}), bits).Masked())
	}
	return out, data
}

func verifySet32VsTrie(t *testing.T, label string, s Set32, tr *trieOracle32) {
	t.Helper()
	assertCanonical32(t, s)
	gotCIDRs := s.ToCIDRs()
	wantCIDRs := tr.ToCIDRs()
	if !slices.Equal(gotCIDRs, wantCIDRs) {
		t.Fatalf("%s ToCIDRs mismatch:\n got: %v\nwant: %v", label, gotCIDRs, wantCIDRs)
	}
	rt, err := FromPrefixes32(gotCIDRs)
	if err != nil {
		t.Fatalf("%s round-trip FromPrefixes32 failed: %v", label, err)
	}
	if !s.SymDiff(rt).IsEmpty() {
		t.Fatalf("%s round-trip SymDiff non-empty", label)
	}
	for _, r := range s.Ranges() {
		probes := []uint32{r.Start, r.End}
		if r.Start > 0 {
			probes = append(probes, r.Start-1)
		}
		if r.End < math.MaxUint32 {
			probes = append(probes, r.End+1)
		}
		for _, p := range probes {
			if s.Contains(p) != tr.Contains(AddrFromUint32(p)) {
				t.Fatalf("%s Contains(%d) mismatch", label, p)
			}
		}
	}
}

func verifySet128VsTrie(t *testing.T, label string, s Set128, tr *trieOracle128) {
	t.Helper()
	assertCanonical128(t, s)
	gotCIDRs := s.ToCIDRs()
	wantCIDRs := tr.ToCIDRs()
	if !slices.Equal(gotCIDRs, wantCIDRs) {
		t.Fatalf("%s ToCIDRs mismatch:\n got: %v\nwant: %v", label, gotCIDRs, wantCIDRs)
	}
	rt, err := FromPrefixes128(gotCIDRs)
	if err != nil {
		t.Fatalf("%s round-trip FromPrefixes128 failed: %v", label, err)
	}
	if !s.SymDiff(rt).IsEmpty() {
		t.Fatalf("%s round-trip SymDiff non-empty", label)
	}
	for _, r := range s.Ranges() {
		probes := []Uint128{r.Start, r.End}
		if prev, ok := r.Start.SubOne(); ok {
			probes = append(probes, prev)
		}
		if next, ok := r.End.AddOne(); ok {
			probes = append(probes, next)
		}
		for _, p := range probes {
			if s.Contains(p) != tr.Contains(AddrFromUint128(p)) {
				t.Fatalf("%s Contains(%v) mismatch", label, p)
			}
		}
	}
}

func FuzzSet32OperationsVsTrie(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0, 4, 2, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 2, 0, 3})
	f.Add([]byte{1, 0, 1, 2, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		pa, rest := decodePrefixes32(data)
		pb, _ := decodePrefixes32(rest)
		sa, err := FromPrefixes32(pa)
		if err != nil {
			t.Fatal(err)
		}
		sb, err := FromPrefixes32(pb)
		if err != nil {
			t.Fatal(err)
		}
		ta, tb := &trieOracle32{}, &trieOracle32{}
		for _, p := range pa {
			ta.InsertPrefix(p)
		}
		for _, p := range pb {
			tb.InsertPrefix(p)
		}
		verifySet32VsTrie(t, "A", sa, ta)
		verifySet32VsTrie(t, "B", sb, tb)
		verifySet32VsTrie(t, "Union", sa.Union(sb), ta.Union(tb))
		verifySet32VsTrie(t, "Subtract", sa.Subtract(sb), ta.Subtract(tb))
		verifySet32VsTrie(t, "Intersect", sa.Intersect(sb), ta.Intersect(tb))
		verifySet32VsTrie(t, "SymDiff", sa.SymDiff(sb), ta.SymDiff(tb))
	})
}

func FuzzSet32AlgebraVsTrie(f *testing.F) {
	f.Add([]byte{3, 0, 2, 0, 3, 0, 4, 2, 0, 0, 0, 7})
	f.Fuzz(func(t *testing.T, data []byte) {
		pa, rest := decodePrefixes32(data)
		pb, _ := decodePrefixes32(rest)
		sa, _ := FromPrefixes32(pa)
		sb, _ := FromPrefixes32(pb)
		if !sa.Subtract(sb).Intersect(sb).IsEmpty() {
			t.Fatal("(A \\ B) ∩ B != empty")
		}
		if !sa.Subtract(sa).IsEmpty() {
			t.Fatal("A \\ A != empty")
		}
		added, removed := sa.Diff(sb)
		if !added.Union(removed).Equal(sa.SymDiff(sb)) {
			t.Fatal("Diff != SymDiff")
		}
		if !sa.Union(sb).Equal(sb.Union(sa)) {
			t.Fatal("Union not commutative")
		}
		if !sa.Intersect(sb).Equal(sb.Intersect(sa)) {
			t.Fatal("Intersect not commutative")
		}
	})
}

func FuzzSet128OperationsVsTrie(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0, 6, 2, 0, 2, 0, 3})
	f.Add([]byte{1, 0, 1, 2, 0, 7, 0, 8})
	f.Fuzz(func(t *testing.T, data []byte) {
		pa, rest := decodePrefixes128(data)
		pb, _ := decodePrefixes128(rest)
		sa, err := FromPrefixes128(pa)
		if err != nil {
			t.Fatal(err)
		}
		sb, err := FromPrefixes128(pb)
		if err != nil {
			t.Fatal(err)
		}
		ta, tb := &trieOracle128{}, &trieOracle128{}
		for _, p := range pa {
			ta.InsertPrefix(p)
		}
		for _, p := range pb {
			tb.InsertPrefix(p)
		}
		verifySet128VsTrie(t, "A", sa, ta)
		verifySet128VsTrie(t, "B", sb, tb)
		verifySet128VsTrie(t, "Union", sa.Union(sb), ta.Union(tb))
		verifySet128VsTrie(t, "Subtract", sa.Subtract(sb), ta.Subtract(tb))
		verifySet128VsTrie(t, "Intersect", sa.Intersect(sb), ta.Intersect(tb))
		verifySet128VsTrie(t, "SymDiff", sa.SymDiff(sb), ta.SymDiff(tb))
	})
}

func FuzzSet128AlgebraVsTrie(f *testing.F) {
	f.Add([]byte{3, 0, 2, 0, 3, 0, 6, 2, 0, 4, 0, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		pa, rest := decodePrefixes128(data)
		pb, _ := decodePrefixes128(rest)
		sa, _ := FromPrefixes128(pa)
		sb, _ := FromPrefixes128(pb)
		if !sa.Subtract(sb).Intersect(sb).IsEmpty() {
			t.Fatal("(A \\ B) ∩ B != empty")
		}
		if !sa.Subtract(sa).IsEmpty() {
			t.Fatal("A \\ A != empty")
		}
		added, removed := sa.Diff(sb)
		if !added.Union(removed).Equal(sa.SymDiff(sb)) {
			t.Fatal("Diff != SymDiff")
		}
		if !sa.Union(sb).Equal(sb.Union(sa)) {
			t.Fatal("Union not commutative")
		}
		if !sa.Intersect(sb).Equal(sb.Intersect(sa)) {
			t.Fatal("Intersect not commutative")
		}
	})
}
