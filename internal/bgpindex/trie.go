package bgpindex

import (
	"bufio"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type trieNode struct {
	covered bool
	child   [2]*trieNode
}

type ipTrie struct {
	v4 *trieNode
	v6 *trieNode
}

func newIPTrie() *ipTrie                { return &ipTrie{v4: &trieNode{}, v6: &trieNode{}} }
func normalizeName(value string) string { return strings.ToLower(strings.TrimSpace(value)) }

func getBit(addr netip.Addr, pos int) int {
	if addr.Is4() {
		b := addr.As4()
		return int((b[pos/8] >> (7 - (pos % 8))) & 1)
	}
	b := addr.As16()
	return int((b[pos/8] >> (7 - (pos % 8))) & 1)
}

func setBit(addr netip.Addr, pos int) netip.Addr {
	if addr.Is4() {
		b := addr.As4()
		b[pos/8] |= 1 << (7 - (pos % 8))
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	b[pos/8] |= 1 << (7 - (pos % 8))
	return netip.AddrFrom16(b)
}

func (t *ipTrie) insert(prefix netip.Prefix) {
	prefix = prefix.Masked()
	addr, bits := prefix.Addr(), prefix.Bits()
	curr := t.v6
	if addr.Is4() {
		curr = t.v4
	}
	for i := 0; i < bits; i++ {
		if curr.covered {
			return
		}
		bit := getBit(addr, i)
		if curr.child[bit] == nil {
			curr.child[bit] = &trieNode{}
		}
		curr = curr.child[bit]
	}
	curr.covered = true
	curr.child[0], curr.child[1] = nil, nil
}

func compressNode(n *trieNode) bool {
	if n == nil {
		return false
	}
	if n.covered {
		n.child[0], n.child[1] = nil, nil
		return true
	}
	if !compressNode(n.child[0]) {
		n.child[0] = nil
	}
	if !compressNode(n.child[1]) {
		n.child[1] = nil
	}
	if n.child[0] != nil && n.child[0].covered && n.child[1] != nil && n.child[1].covered {
		n.covered = true
		n.child[0], n.child[1] = nil, nil
		return true
	}
	return n.child[0] != nil || n.child[1] != nil
}

func (t *ipTrie) compress() {
	if !compressNode(t.v4) {
		t.v4 = &trieNode{}
	}
	if !compressNode(t.v6) {
		t.v6 = &trieNode{}
	}
}

func expandCovered(n *trieNode) {
	n.covered = false
	n.child[0] = &trieNode{covered: true}
	n.child[1] = &trieNode{covered: true}
}

func subtractNode(target, mask *trieNode) {
	if target == nil || mask == nil {
		return
	}
	if mask.covered {
		target.covered = false
		target.child[0], target.child[1] = nil, nil
		return
	}
	if target.covered && (mask.child[0] != nil || mask.child[1] != nil) {
		expandCovered(target)
	}
	if mask.child[0] != nil && target.child[0] != nil {
		subtractNode(target.child[0], mask.child[0])
	}
	if mask.child[1] != nil && target.child[1] != nil {
		subtractNode(target.child[1], mask.child[1])
	}
}

func (t *ipTrie) subtract(mask *ipTrie) {
	subtractNode(t.v4, mask.v4)
	subtractNode(t.v6, mask.v6)
	t.compress()
}

func extractPrefixes(n *trieNode, addr netip.Addr, depth, bitLen int, out *[]netip.Prefix) {
	if n == nil {
		return
	}
	if n.covered {
		*out = append(*out, netip.PrefixFrom(addr, depth).Masked())
		return
	}
	if depth >= bitLen {
		return
	}
	if n.child[0] != nil {
		extractPrefixes(n.child[0], addr, depth+1, bitLen, out)
	}
	if n.child[1] != nil {
		extractPrefixes(n.child[1], setBit(addr, depth), depth+1, bitLen, out)
	}
}

func (t *ipTrie) toPrefixes() []netip.Prefix {
	var out []netip.Prefix
	extractPrefixes(t.v4, netip.IPv4Unspecified(), 0, 32, &out)
	extractPrefixes(t.v6, netip.IPv6Unspecified(), 0, 128, &out)
	return out
}

func unionInto(dst, src *ipTrie) {
	for _, prefix := range src.toPrefixes() {
		dst.insert(prefix)
	}
	dst.compress()
}

func cidrPrefix(cidr *router.CIDR) (netip.Prefix, bool) {
	if cidr == nil || cidr.Prefix > 128 {
		return netip.Prefix{}, false
	}
	var addr netip.Addr
	switch len(cidr.Ip) {
	case 4:
		var b [4]byte
		copy(b[:], cidr.Ip)
		addr = netip.AddrFrom4(b)
	case 16:
		var b [16]byte
		copy(b[:], cidr.Ip)
		addr = netip.AddrFrom16(b)
	default:
		return netip.Prefix{}, false
	}
	if int(cidr.Prefix) > addr.BitLen() {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(addr, int(cidr.Prefix))
	return prefix, prefix == prefix.Masked()
}

func textRecord(record, path string) (netip.Prefix, bool, error) {
	line := strings.TrimSpace(strings.TrimPrefix(record, "\ufeff"))
	if line == "" || strings.HasPrefix(line, "#") {
		return netip.Prefix{}, false, nil
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	upper := strings.ToUpper(line)
	for _, prefix := range []string{"IP-CIDR,", "IP-CIDR6,", "IPSET,", "CIDR,"} {
		if strings.HasPrefix(upper, prefix) {
			line = strings.TrimSpace(line[len(prefix):])
			break
		}
	}
	fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
	for _, field := range fields {
		field = strings.Trim(field, "[](){}\"'")
		if field == "" {
			continue
		}
		if prefix, parseErr := netip.ParsePrefix(field); parseErr == nil {
			if prefix.Bits() == 0 || prefix != prefix.Masked() {
				return netip.Prefix{}, false, fmt.Errorf("invalid or non-canonical prefix in %s: %s", path, field)
			}
			return prefix, true, nil
		}
		if addr, parseErr := netip.ParseAddr(field); parseErr == nil {
			if addr.Zone() != "" {
				return netip.Prefix{}, false, fmt.Errorf("scoped IPv6 address in %s: %s", path, field)
			}
			return netip.PrefixFrom(addr, addr.BitLen()).Masked(), true, nil
		}
	}
	return netip.Prefix{}, false, nil
}

func insertBuiltInPrivate(t *ipTrie) {
	for _, value := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
	} {
		if p, err := netip.ParsePrefix(value); err == nil {
			t.insert(p)
		}
	}
}

func loadGeoIP(path string) (*router.GeoIPList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("empty GeoIP file: %s", path)
	}
	list := new(router.GeoIPList)
	if err := proto.Unmarshal(data, list); err != nil {
		return nil, fmt.Errorf("invalid GeoIP %s: %w", path, err)
	}
	return list, nil
}

func loadTextPrefixes(trie *ipTrie, path string) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	added := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		prefix, ok, err := textRecord(scanner.Text(), path)
		if err != nil {
			return added, err
		}
		if ok {
			trie.insert(prefix)
			added++
		}
	}
	if err := scanner.Err(); err != nil {
		return added, err
	}
	return added, nil
}

func sortPrefixes(prefixes []netip.Prefix) {
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Addr().BitLen() != prefixes[j].Addr().BitLen() {
			return prefixes[i].Addr().BitLen() < prefixes[j].Addr().BitLen()
		}
		if cmp := prefixes[i].Addr().Compare(prefixes[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
}

func countAddressSpace(prefixes []netip.Prefix, bitLen int) *big.Int {
	total := new(big.Int)
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() != bitLen {
			continue
		}
		count := new(big.Int).Lsh(big.NewInt(1), uint(bitLen-prefix.Bits()))
		total.Add(total, count)
	}
	return total
}

func parallelPair[T any](work func(int) (T, error)) ([2]T, error) {
	var results [2]T
	var errs [2]error
	var workers sync.WaitGroup
	for i := range results {
		workers.Go(func() { results[i], errs[i] = work(i) })
	}
	workers.Wait()
	for _, err := range errs {
		if err != nil {
			return results, err
		}
	}
	return results, nil
}
