package ipset

import (
	"net/netip"
)

type oracleNode struct {
	covered bool
	child   [2]*oracleNode
}

func oracleClone(n *oracleNode) *oracleNode {
	if n == nil {
		return nil
	}
	return &oracleNode{
		covered: n.covered,
		child:   [2]*oracleNode{oracleClone(n.child[0]), oracleClone(n.child[1])},
	}
}

func oracleBit(b []byte, pos int) int {
	return int((b[pos/8] >> (7 - (pos % 8))) & 1)
}

func oracleSetBit(b []byte, pos int) {
	b[pos/8] |= 1 << (7 - (pos % 8))
}

func oracleCompress(n *oracleNode) *oracleNode {
	if n == nil {
		return nil
	}
	if n.covered {
		n.child[0], n.child[1] = nil, nil
		return n
	}
	n.child[0] = oracleCompress(n.child[0])
	n.child[1] = oracleCompress(n.child[1])
	if n.child[0] != nil && n.child[0].covered && n.child[1] != nil && n.child[1].covered {
		return &oracleNode{covered: true}
	}
	if n.child[0] == nil && n.child[1] == nil {
		return nil
	}
	return n
}

func oracleInsert(root *oracleNode, addrBytes []byte, bits int) *oracleNode {
	if root == nil {
		root = &oracleNode{}
	}
	curr := root
	for i := 0; i < bits; i++ {
		if curr.covered {
			return root
		}
		bit := oracleBit(addrBytes, i)
		if curr.child[bit] == nil {
			curr.child[bit] = &oracleNode{}
		}
		curr = curr.child[bit]
	}
	curr.covered = true
	curr.child[0], curr.child[1] = nil, nil
	return oracleCompress(root)
}

func oracleContains(root *oracleNode, addrBytes []byte, maxBits int) bool {
	curr := root
	for i := 0; i < maxBits; i++ {
		if curr == nil {
			return false
		}
		if curr.covered {
			return true
		}
		curr = curr.child[oracleBit(addrBytes, i)]
	}
	return curr != nil && curr.covered
}

func oracleUnion(a, b *oracleNode) *oracleNode {
	if a == nil {
		return oracleClone(b)
	}
	if b == nil {
		return oracleClone(a)
	}
	if a.covered || b.covered {
		return &oracleNode{covered: true}
	}
	return oracleCompress(&oracleNode{
		child: [2]*oracleNode{
			oracleUnion(a.child[0], b.child[0]),
			oracleUnion(a.child[1], b.child[1]),
		},
	})
}

func oracleIntersect(a, b *oracleNode) *oracleNode {
	if a == nil || b == nil {
		return nil
	}
	if a.covered {
		return oracleClone(b)
	}
	if b.covered {
		return oracleClone(a)
	}
	return oracleCompress(&oracleNode{
		child: [2]*oracleNode{
			oracleIntersect(a.child[0], b.child[0]),
			oracleIntersect(a.child[1], b.child[1]),
		},
	})
}

func oracleComplement(n *oracleNode) *oracleNode {
	if n == nil {
		return &oracleNode{covered: true}
	}
	if n.covered {
		return nil
	}
	return oracleCompress(&oracleNode{
		child: [2]*oracleNode{
			oracleComplement(n.child[0]),
			oracleComplement(n.child[1]),
		},
	})
}

func oracleSubtract(a, b *oracleNode) *oracleNode {
	if a == nil {
		return nil
	}
	if b == nil {
		return oracleClone(a)
	}
	if b.covered {
		return nil
	}
	if a.covered {
		return oracleComplement(b)
	}
	return oracleCompress(&oracleNode{
		child: [2]*oracleNode{
			oracleSubtract(a.child[0], b.child[0]),
			oracleSubtract(a.child[1], b.child[1]),
		},
	})
}

func oracleSymDiff(a, b *oracleNode) *oracleNode {
	return oracleUnion(oracleSubtract(a, b), oracleSubtract(b, a))
}

func oracleCollectPrefixes(n *oracleNode, prefix []byte, depth int, makePrefix func([]byte, int) netip.Prefix, out *[]netip.Prefix) {
	if n == nil {
		return
	}
	if n.covered {
		*out = append(*out, makePrefix(prefix, depth))
		return
	}
	left := append([]byte(nil), prefix...)
	oracleCollectPrefixes(n.child[0], left, depth+1, makePrefix, out)
	right := append([]byte(nil), prefix...)
	oracleSetBit(right, depth)
	oracleCollectPrefixes(n.child[1], right, depth+1, makePrefix, out)
}

// trieOracle32 is an independent pure-bit-trie oracle for IPv4 (no +1/-1 math).
type trieOracle32 struct {
	root *oracleNode
}

func (t *trieOracle32) InsertPrefix(p netip.Prefix) {
	p = p.Masked()
	b := p.Addr().As4()
	t.root = oracleInsert(t.root, b[:], p.Bits())
}

func (t *trieOracle32) Union(other *trieOracle32) *trieOracle32 {
	return &trieOracle32{root: oracleUnion(t.root, other.root)}
}

func (t *trieOracle32) Subtract(other *trieOracle32) *trieOracle32 {
	return &trieOracle32{root: oracleSubtract(t.root, other.root)}
}

func (t *trieOracle32) Intersect(other *trieOracle32) *trieOracle32 {
	return &trieOracle32{root: oracleIntersect(t.root, other.root)}
}

func (t *trieOracle32) SymDiff(other *trieOracle32) *trieOracle32 {
	return &trieOracle32{root: oracleSymDiff(t.root, other.root)}
}

func (t *trieOracle32) Contains(addr netip.Addr) bool {
	b := addr.As4()
	return oracleContains(t.root, b[:], 32)
}

func (t *trieOracle32) ToCIDRs() []netip.Prefix {
	var out []netip.Prefix
	var buf [4]byte
	oracleCollectPrefixes(oracleCompress(oracleClone(t.root)), buf[:], 0, func(b []byte, bits int) netip.Prefix {
		var a [4]byte
		copy(a[:], b)
		return netip.PrefixFrom(netip.AddrFrom4(a), bits)
	}, &out)
	return out
}

// trieOracle128 is an independent pure-bit-trie oracle for IPv6 (no +1/-1 math).
type trieOracle128 struct {
	root *oracleNode
}

func (t *trieOracle128) InsertPrefix(p netip.Prefix) {
	p = p.Masked()
	b := p.Addr().As16()
	t.root = oracleInsert(t.root, b[:], p.Bits())
}

func (t *trieOracle128) Union(other *trieOracle128) *trieOracle128 {
	return &trieOracle128{root: oracleUnion(t.root, other.root)}
}

func (t *trieOracle128) Subtract(other *trieOracle128) *trieOracle128 {
	return &trieOracle128{root: oracleSubtract(t.root, other.root)}
}

func (t *trieOracle128) Intersect(other *trieOracle128) *trieOracle128 {
	return &trieOracle128{root: oracleIntersect(t.root, other.root)}
}

func (t *trieOracle128) SymDiff(other *trieOracle128) *trieOracle128 {
	return &trieOracle128{root: oracleSymDiff(t.root, other.root)}
}

func (t *trieOracle128) Contains(addr netip.Addr) bool {
	b := addr.As16()
	return oracleContains(t.root, b[:], 128)
}

func (t *trieOracle128) ToCIDRs() []netip.Prefix {
	var out []netip.Prefix
	var buf [16]byte
	oracleCollectPrefixes(oracleCompress(oracleClone(t.root)), buf[:], 0, func(b []byte, bits int) netip.Prefix {
		var a [16]byte
		copy(a[:], b)
		return netip.PrefixFrom(netip.AddrFrom16(a), bits)
	}, &out)
	return out
}
