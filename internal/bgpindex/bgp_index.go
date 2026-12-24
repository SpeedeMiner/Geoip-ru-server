package bgpindex

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// Per-family expanded RIS limits leave headroom above the observed ~1.3M IPv4 rows.
	RISMaxExpandedBytes = 256 << 20
	RISMaxRecords       = 4_000_000

	// IPverseMaxExpandedBytes is the shared whole-archive expanded size budget.
	IPverseMaxExpandedBytes = 1 << 30

	bgpIndexSchemaVersion = "v42-bgp-index-v1"
	maxIPverseMemberRead  = 32 * 1024 * 1024
	maxShadowMemberBytes  = 10 * 1024 * 1024
	maxGuardMemberBytes   = 16 * 1024 * 1024
)

type bgpIndexConfig struct {
	IPverseArchive      string
	RISIPv4             string
	RISIPv6             string
	RIRRUASNs           string
	RIRBYKZASNs         string
	CompanyASNs         string
	TargetASNs          string
	GlobalASNs          string
	ScopePrefixes       string
	OutDir              string
	MinPeers            int
	MinRISIPv6PrefixLen int
}

type bgpIndexIPverseStats struct {
	SHA256                   string `json:"sha256"`
	Bytes                    int64  `json:"bytes"`
	ArchiveJSONFiles         int    `json:"archive_json_files"`
	MalformedJSON            int    `json:"malformed_json"`
	NonObjectJSON            int    `json:"non_object_json"`
	InvalidPrefixes          int    `json:"invalid_prefixes"`
	NormalizedPrefixes       int    `json:"normalized_prefixes"`
	RawGlobalIPv4            int    `json:"raw_global_ipv4"`
	RawGlobalIPv6            int    `json:"raw_global_ipv6"`
	UniqueGlobalPrefixes     int    `json:"unique_global_prefixes"`
	ShadowError              string `json:"shadow_error"`
	IPv6GuardError           string `json:"ipv6_guard_error"`
	IPv6GuardSeenASNs        int    `json:"ipv6_guard_seen_asns"`
	IPv6GuardRawIPv6Prefixes int    `json:"ipv6_guard_raw_ipv6_prefixes"`
	IPv6GuardCompressedCIDRs int    `json:"ipv6_guard_compressed_cidrs"`
}

type bgpIndexRISCounts struct {
	ASSet         int `json:"as_set"`
	Excluded      int `json:"excluded"`
	LowVisibility int `json:"low_visibility"`
	Rows          int `json:"rows"`
}

type bgpIndexRISFamilyStats struct {
	Present                        bool              `json:"present"`
	SHA256                         string            `json:"sha256"`
	Bytes                          int64             `json:"bytes"`
	Counts                         bgpIndexRISCounts `json:"counts"`
	DistinctPrefixes               int               `json:"distinct_prefixes"`
	RetainedRows                   int               `json:"retained_rows"`
	IPv6GuardIgnoredOverbroadCount int               `json:"ipv6_guard_ignored_overbroad_routes,omitempty"`
	IPv6GuardStrongCIDRs           int               `json:"ipv6_guard_strong_cidrs,omitempty"`
	IPv6GuardWeakCIDRs             int               `json:"ipv6_guard_weak_cidrs,omitempty"`
}

type bgpIndexManifest struct {
	Schema              string                            `json:"schema"`
	MinPeers            int                               `json:"min_peers"`
	MinRISIPv6PrefixLen int                               `json:"min_ris_ipv6_prefixlen"`
	HasScope            bool                              `json:"has_scope"`
	TargetASNsCount     int                               `json:"target_asns_count"`
	GlobalASNsCount     int                               `json:"global_asns_count"`
	ExactMOASSHA256     string                            `json:"exact_moas_sha256"`
	ExactMOASError      string                            `json:"exact_moas_error,omitempty"`
	IPverse             bgpIndexIPverseStats              `json:"ipverse"`
	RIS                 map[string]bgpIndexRISFamilyStats `json:"ris"`
}

type regionalASNObservation struct {
	ASN         uint32   `json:"asn"`
	CountryCode string   `json:"country_code"`
	Handle      string   `json:"handle"`
	Description string   `json:"description"`
	RawIPv4     int      `json:"raw_ipv4"`
	RawIPv6     int      `json:"raw_ipv6"`
	IPv4        []string `json:"ipv4"`
	IPv6        []string `json:"ipv6"`
	order       int
}

type globalASNIPverseRecord struct {
	ASN      uint32          `json:"asn"`
	IPv4     []string        `json:"ipv4"`
	IPv6     []string        `json:"ipv6"`
	Metadata json.RawMessage `json:"metadata"`
	order    int
}

type ipverseConflictRow struct {
	family int
	prefix netip.Prefix
	asn    uint32
	order  int
}

type risKey struct {
	prefix netip.Prefix
	asn    uint32
}

type risRow struct {
	prefix netip.Prefix
	asn    uint32
	peers  risPeerCount
}

type countingHashReader struct {
	r     io.Reader
	h     hash.Hash
	bytes int64
}

func (c *countingHashReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.bytes += int64(n)
		_, _ = c.h.Write(p[:n])
	}
	return n, err
}

func hasCoveredDescendant(node *trieNode) bool {
	if node == nil {
		return false
	}
	if node.covered {
		return true
	}
	return hasCoveredDescendant(node.child[0]) || hasCoveredDescendant(node.child[1])
}

func (t *ipTrie) overlaps(prefix netip.Prefix) bool {
	prefix = prefix.Masked()
	addr, bits := prefix.Addr(), prefix.Bits()
	node := t.v6
	if addr.Is4() {
		node = t.v4
	}
	for depth := 0; depth < bits; depth++ {
		if node == nil {
			return false
		}
		if node.covered {
			return true
		}
		node = node.child[getBit(addr, depth)]
	}
	return hasCoveredDescendant(node)
}

// formatCanonicalPrefix uses netip's canonical masked representation, including
// dotted-quad IPv4-mapped IPv6 as in current Python ipaddress.
func formatCanonicalPrefix(p netip.Prefix) string {
	return p.Masked().String()
}

func compareCanonicalPrefixes(a, b netip.Prefix) int {
	a, b = a.Masked(), b.Masked()
	aIs4, bIs4 := a.Addr().Is4(), b.Addr().Is4()
	if aIs4 != bIs4 {
		if aIs4 {
			return -1
		}
		return 1
	}
	if aIs4 {
		a4, b4 := a.Addr().As4(), b.Addr().As4()
		if c := bytes.Compare(a4[:], b4[:]); c != 0 {
			return c
		}
	} else {
		a16, b16 := a.Addr().As16(), b.Addr().As16()
		if c := bytes.Compare(a16[:], b16[:]); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

func sortAndDedupePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	for i := range prefixes {
		prefixes[i] = prefixes[i].Masked()
	}
	slices.SortFunc(prefixes, compareCanonicalPrefixes)
	return slices.Compact(prefixes)
}

func formatPrefixSlice(prefixes []netip.Prefix) []string {
	deduped := sortAndDedupePrefixes(prefixes)
	out := make([]string, len(deduped))
	for i, p := range deduped {
		out[i] = formatCanonicalPrefix(p)
	}
	return out
}

// IsASCIIDigits reports whether s is a nonempty sequence of ASCII digits.
func IsASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isIPv4MappedIPv6(p netip.Prefix) bool {
	p = p.Masked()
	return !p.Addr().Is4() && p.Bits() >= 96 && p.Addr().Is4In6()
}

// parsePythonCIDR parses an IPv4 or IPv6 CIDR (or bare IP address) using the
// same lexical and masking rules as Python's ipaddress.ip_network.
func parsePythonCIDR(raw string) (prefix netip.Prefix, family int, hostBitsSet bool, err error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsRune(raw, '%') {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	if p, parseErr := netip.ParsePrefix(raw); parseErr == nil {
		fam := 6
		if p.Addr().Is4() {
			fam = 4
		}
		masked := p.Masked()
		return masked, fam, p != masked, nil
	}
	addrPart, bitsPart, hasSlash := strings.Cut(raw, "/")
	if !hasSlash {
		addr, addrErr := netip.ParseAddr(raw)
		if addrErr != nil || addr.Zone() != "" {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
		}
		fam := 6
		if addr.Is4() {
			fam = 4
		}
		return netip.PrefixFrom(addr, addr.BitLen()), fam, false, nil
	}
	addr, addrErr := netip.ParseAddr(addrPart)
	if addrErr != nil || addr.Zone() != "" {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	bits, convErr := strconv.Atoi(bitsPart)
	if !IsASCIIDigits(bitsPart) && addr.Is4() {
		mask, maskErr := netip.ParseAddr(bitsPart)
		if maskErr == nil && mask.Is4() {
			octets := mask.As4()
			var width int
			bits, width = net.IPMask(octets[:]).Size()
			if width == 0 {
				for i := range octets {
					octets[i] = ^octets[i]
				}
				bits, width = net.IPMask(octets[:]).Size()
			}
			if width == 32 {
				convErr = nil
			}
		}
	}
	if convErr != nil || bits < 0 || bits > addr.BitLen() ||
		(!IsASCIIDigits(bitsPart) && !strings.Contains(bitsPart, ".")) {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	p := netip.PrefixFrom(addr, bits)
	masked := p.Masked()
	fam := 6
	if addr.Is4() {
		fam = 4
	}
	return masked, fam, p != masked, nil
}

func parseASNToken(raw string) (uint32, error) {
	token := strings.TrimSpace(raw)
	upper := strings.ToUpper(token)
	upper = strings.TrimPrefix(upper, "AS")
	if !IsASCIIDigits(upper) {
		return 0, fmt.Errorf("invalid ASN %q", raw)
	}
	val, err := strconv.ParseUint(upper, 10, 64)
	if err != nil || val == 0 || val > 4294967295 {
		return 0, fmt.Errorf("ASN out of range %q", raw)
	}
	return uint32(val), nil
}

// loadASNSpec loads ASNs into dst from either an existing file (plain list or
// TSV with ASN in column 0) or a comma-separated inline list.
func loadASNSpec(spec string, dst map[uint32]bool) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	info, statErr := os.Stat(spec)
	if statErr == nil && !info.IsDir() {
		file, err := os.Open(spec)
		if err != nil {
			return err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			raw := scanner.Text()
			trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			firstCol := trimmed
			if tabIdx := strings.IndexByte(trimmed, '\t'); tabIdx >= 0 {
				firstCol = strings.TrimSpace(trimmed[:tabIdx])
			}
			if lineNo == 1 && strings.EqualFold(firstCol, "ASN") {
				continue
			}
			for _, part := range strings.FieldsFunc(firstCol, func(r rune) bool {
				return r == ',' || r == ' '
			}) {
				if part == "" {
					continue
				}
				asn, err := parseASNToken(part)
				if err != nil {
					return fmt.Errorf("%s:%d: %w", spec, lineNo, err)
				}
				dst[asn] = true
			}
		}
		return scanner.Err()
	}
	// If spec looks like inline comma-separated ASNs rather than a file path, parse inline.
	parts := strings.Split(spec, ",")
	parsedAny := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		asn, err := parseASNToken(part)
		if err != nil {
			if statErr != nil {
				return statErr
			}
			return err
		}
		dst[asn] = true
		parsedAny = true
	}
	if !parsedAny && statErr != nil {
		return statErr
	}
	return nil
}

func parseJSONStrictInt(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	start := 0
	if b[0] == '-' {
		start = 1
	}
	if start >= len(b) {
		return 0, false
	}
	for i := start; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseJSONPythonInt(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return 0, false
	}
	if v, ok := parseJSONStrictInt(b); ok {
		return v, true
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return 0, false
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, false
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

func jsonMetaString(raw json.RawMessage, fallback string) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return fallback
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			if s == "" {
				return fallback
			}
			return s
		}
	}
	var anyVal any
	if err := json.Unmarshal(b, &anyVal); err == nil && anyVal != nil {
		switch v := anyVal.(type) {
		case bool:
			if !v {
				return fallback
			}
			return "True"
		case float64:
			if v == 0 {
				return fallback
			}
			return strconv.FormatFloat(v, 'f', -1, 64)
		default:
			s := fmt.Sprint(v)
			if s != "" {
				return s
			}
		}
	}
	return fallback
}

func sanitizeTSVField(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isASCIIWhitespace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x1f:
		return true
	default:
		return false
	}
}

// rsplitWhitespace2 matches Python's line.rsplit(None, 2) on a whitespace-trimmed ASCII line.
func rsplitWhitespace2(s string) (origin, prefix, peers string, ok bool) {
	end := len(s)
	for end > 0 && isASCIIWhitespace(s[end-1]) {
		end--
	}
	if end == 0 {
		return "", "", "", false
	}
	i := end - 1
	for i >= 0 && !isASCIIWhitespace(s[i]) {
		i--
	}
	if i < 0 {
		return "", "", "", false
	}
	peers = s[i+1 : end]
	for i >= 0 && isASCIIWhitespace(s[i]) {
		i--
	}
	if i < 0 {
		return "", "", "", false
	}
	pEnd := i + 1
	for i >= 0 && !isASCIIWhitespace(s[i]) {
		i--
	}
	if i < 0 {
		return "", "", "", false
	}
	prefix = s[i+1 : pEnd]
	for i >= 0 && isASCIIWhitespace(s[i]) {
		i--
	}
	if i < 0 {
		return "", "", "", false
	}
	origin = s[:i+1]
	return origin, prefix, peers, true
}

type decodedFamilyList struct {
	present        bool
	extractEmpty   bool
	isList         bool
	allStrings     bool
	strings        []string
	nonStringCount int
}

func decodePrefixFamily(raw json.RawMessage, exists bool) decodedFamilyList {
	if !exists {
		return decodedFamilyList{}
	}
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		// The extractor treats a null family as empty; strict readers require lists.
		return decodedFamilyList{present: true, extractEmpty: true}
	}
	if b[0] != '[' {
		return decodedFamilyList{present: true, isList: false}
	}
	var strList []string
	// Unmarshal into []string silently accepts null elements as empty strings.
	// Such elements must still be rejected by the strict IPv4 guard.
	if err := json.Unmarshal(b, &strList); err == nil && !bytes.Contains(b, []byte("null")) {
		return decodedFamilyList{
			present:    true,
			isList:     true,
			allStrings: true,
			strings:    strList,
		}
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(b, &rawItems); err != nil {
		return decodedFamilyList{present: true, isList: false}
	}
	out := decodedFamilyList{
		present:    true,
		isList:     true,
		allStrings: true,
		strings:    make([]string, 0, len(rawItems)),
	}
	for _, item := range rawItems {
		ib := bytes.TrimSpace(item)
		if len(ib) > 0 && ib[0] == '"' {
			var s string
			if err := json.Unmarshal(ib, &s); err == nil {
				out.strings = append(out.strings, s)
				continue
			}
		}
		out.allStrings = false
		out.nonStringCount++
	}
	return out
}

// parseRISStream validates every row before applying any consumer's selection.
func parseRISStream(path string, family, minPeers int, visit func(risRow)) (stats bgpIndexRISFamilyStats, err error) {
	return parseRISStreamBounded(path, family, minPeers, RISMaxExpandedBytes, RISMaxRecords, visit)
}

func parseRISStreamBounded(path string, family, minPeers int, maxBytes int64, maxRecords int, visit func(risRow)) (stats bgpIndexRISFamilyStats, err error) {
	file, err := os.Open(path)
	if err != nil {
		return stats, err
	}
	defer file.Close()

	chr := &countingHashReader{r: file, h: sha256.New()}
	gz, err := gzip.NewReader(chr)
	if err != nil {
		return stats, fmt.Errorf("open RIS IPv%d gzip %s: %w", family, path, err)
	}
	defer gz.Close()

	limited := &io.LimitedReader{R: gz, N: maxBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	scanner.Split(scanRISLine)
	for scanner.Scan() && limited.N > 0 {
		rawLine := scanner.Text()
		if !isASCIIString(rawLine) {
			return stats, fmt.Errorf("non-ASCII byte in RIS IPv%d dump %s", family, path)
		}
		line := strings.TrimFunc(rawLine, func(r rune) bool { return isASCIIWhitespace(byte(r)) })
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		if stats.Counts.Rows >= maxRecords {
			return stats, fmt.Errorf("RIS IPv%d record limit exceeded", family)
		}
		origin, prefixStr, peersStr, ok := rsplitWhitespace2(line)
		if !ok {
			return stats, fmt.Errorf("malformed RIS IPv%d row", family)
		}
		p, fam, hostBits, parseErr := parsePythonCIDR(prefixStr)
		if parseErr != nil || hostBits {
			return stats, fmt.Errorf("invalid or non-canonical RIS IPv%d prefix", family)
		}
		peers, peersErr := parseRISPeerCount(peersStr)
		if peersErr != nil {
			return stats, fmt.Errorf("invalid RIS peer count in IPv%d", family)
		}
		if fam != family || peers.small < 0 {
			return stats, fmt.Errorf("invalid RIS family or peer count in IPv%d", family)
		}
		stats.Counts.Rows++
		if p.Bits() == 0 || (family == 6 && isIPv4MappedIPv6(p)) {
			stats.Counts.Excluded++
			continue
		}
		token := strings.TrimPrefix(origin, "AS")
		var asn uint32
		if IsASCIIDigits(token) {
			if len(token) > 4300 {
				return stats, fmt.Errorf("RIS origin is too long in IPv%d", family)
			}
			parsed, asnErr := parseASNToken(token)
			if asnErr != nil {
				stats.Counts.Excluded++
				continue
			}
			asn = parsed
		} else {
			stats.Counts.ASSet++
			asn = 0
		}
		if peers.small < int64(minPeers) {
			stats.Counts.LowVisibility++
		}
		visit(risRow{prefix: p, asn: asn, peers: peers})
	}
	if limited.N == 0 {
		return stats, fmt.Errorf("RIS IPv%d expanded size exceeds limit", family)
	}
	if err := scanner.Err(); err != nil {
		return stats, fmt.Errorf("read RIS IPv%d gzip %s: %w", family, path, err)
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return stats, fmt.Errorf("drain RIS IPv%d gzip %s: %w", family, path, err)
	}
	if limited.N == 0 {
		return stats, fmt.Errorf("RIS IPv%d expanded size exceeds limit", family)
	}
	if err := gz.Close(); err != nil {
		return stats, fmt.Errorf("close RIS IPv%d gzip %s: %w", family, path, err)
	}
	if _, err := io.Copy(io.Discard, chr); err != nil {
		return stats, err
	}
	stats.Present = true
	stats.Bytes = chr.bytes
	stats.SHA256 = hex.EncodeToString(chr.h.Sum(nil))
	return stats, nil
}

func scanRISLine(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		n := i + 1
		if data[i] == '\r' {
			if n == len(data) && !atEOF {
				return 0, nil, nil
			}
			if n < len(data) && data[n] == '\n' {
				n++
			}
		}
		return n, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func withoutIntegerSeparators(token string) (string, error) {
	if strings.Contains(token, "_") {
		for i := range len(token) {
			if token[i] == '_' && (i == 0 || i == len(token)-1 ||
				!IsASCIIDigits(token[i-1:i]) || !IsASCIIDigits(token[i+1:i+2])) {
				return "", errors.New("invalid integer separator")
			}
		}
		token = strings.ReplaceAll(token, "_", "")
	}
	return token, nil
}

func parsePythonInt64(token string) (int64, error) {
	token, err := withoutIntegerSeparators(token)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(token, 10, 64)
}

type risPeerCount struct {
	small int64
	wide  *string
}

func parseRISPeerCount(token string) (risPeerCount, error) {
	token, err := withoutIntegerSeparators(token)
	if err != nil {
		return risPeerCount{}, err
	}
	// Preserve Python's decimal integer cap and exact counts beyond int64.
	digits := strings.TrimPrefix(token, "+")
	if len(strings.TrimPrefix(digits, "-")) > 4300 {
		return risPeerCount{}, errors.New("RIS peer count is too long")
	}
	small, err := strconv.ParseInt(token, 10, 64)
	if errors.Is(err, strconv.ErrRange) && IsASCIIDigits(digits) {
		wide := strings.TrimLeft(digits, "0")
		return risPeerCount{small: small, wide: &wide}, nil
	}
	return risPeerCount{small: small}, err
}

func (p risPeerCount) String() string {
	if p.wide != nil {
		return *p.wide
	}
	return strconv.FormatInt(p.small, 10)
}

func (p risPeerCount) greater(other risPeerCount) bool {
	switch {
	case p.wide == nil:
		return other.wide == nil && p.small > other.small
	case other.wide == nil:
		return true
	case len(*p.wide) != len(*other.wide):
		return len(*p.wide) > len(*other.wide)
	default:
		return *p.wide > *other.wide
	}
}

func keepMaxPeers(table map[risKey]risPeerCount, key risKey, peers risPeerCount) {
	if previous, found := table[key]; !found || peers.greater(previous) {
		table[key] = peers
	}
}

func indexRISFamily(
	path string,
	family int,
	minPeers int,
	minRISIPv6PrefixLen int,
	globalASNs map[uint32]bool,
	hasScope bool,
	scopeTrie *ipTrie,
) (
	stats bgpIndexRISFamilyStats,
	retained []risRow,
	v6Strong []netip.Prefix,
	v6Weak []netip.Prefix,
	err error,
) {
	retainedMap := make(map[risKey]risPeerCount)
	distinctPrefixes := make(map[netip.Prefix]struct{})
	var v6AllOrigins map[risKey]risPeerCount
	if family == 6 {
		v6AllOrigins = make(map[risKey]risPeerCount)
	}
	stats, err = parseRISStream(path, family, minPeers, func(row risRow) {
		p, asn, peers := row.prefix, row.asn, row.peers
		distinctPrefixes[p] = struct{}{}
		key := risKey{prefix: p, asn: asn}
		if family == 6 {
			keepMaxPeers(v6AllOrigins, key, peers)
		}
		if globalASNs[asn] || !hasScope || scopeTrie.overlaps(p) {
			keepMaxPeers(retainedMap, key, peers)
		}
	})
	if err != nil {
		return stats, nil, nil, nil, err
	}
	if stats.Counts.Rows == 0 || len(distinctPrefixes) == 0 {
		return stats, nil, nil, nil, fmt.Errorf("RIS dump unexpectedly small or empty: %s", path)
	}

	retained = make([]risRow, 0, len(retainedMap))
	for k, peers := range retainedMap {
		retained = append(retained, risRow{prefix: k.prefix, asn: k.asn, peers: peers})
	}
	slices.SortFunc(retained, func(a, b risRow) int {
		if c := compareCanonicalPrefixes(a.prefix, b.prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.asn, b.asn)
	})

	if family == 6 {
		ignoredSet := make(map[netip.Prefix]struct{})
		strongTrie := newIPTrie()
		weakTrie := newIPTrie()
		for k, maxPeers := range v6AllOrigins {
			if k.prefix.Bits() < minRISIPv6PrefixLen {
				ignoredSet[k.prefix] = struct{}{}
				continue
			}
			if maxPeers.small >= int64(minPeers) {
				strongTrie.insert(k.prefix)
			} else if maxPeers.small > 0 {
				weakTrie.insert(k.prefix)
			}
		}
		strongTrie.compress()
		weakTrie.compress()
		v6Strong = sortAndDedupePrefixes(strongTrie.toPrefixes())
		v6Weak = sortAndDedupePrefixes(weakTrie.toPrefixes())
		stats.IPv6GuardIgnoredOverbroadCount = len(ignoredSet)
		stats.IPv6GuardStrongCIDRs = len(v6Strong)
		stats.IPv6GuardWeakCIDRs = len(v6Weak)
	}

	stats.DistinctPrefixes = len(distinctPrefixes)
	stats.RetainedRows = len(retained)
	return stats, retained, v6Strong, v6Weak, nil
}

// Exact MOAS includes global ASNs, normalized host bits and exact prefixes
// outside the shadow scope. Shadow conflicts have different evidence rules.
type exactMOAS struct {
	first map[netip.Prefix]uint32
	multi map[netip.Prefix]map[uint32]struct{}
}

func (m *exactMOAS) observe(prefix netip.Prefix, asn uint32) {
	first, exists := m.first[prefix]
	if !exists {
		m.first[prefix] = asn
	} else if first != asn {
		origins := m.multi[prefix]
		if origins == nil {
			origins = map[uint32]struct{}{first: {}}
			m.multi[prefix] = origins
		}
		origins[asn] = struct{}{}
	}
}

func (m *exactMOAS) write(path string) (string, error) {
	prefixes := make([]netip.Prefix, 0, len(m.multi))
	for prefix := range m.multi {
		prefixes = append(prefixes, prefix)
	}
	slices.SortFunc(prefixes, compareCanonicalPrefixes)
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	out := bufio.NewWriter(io.MultiWriter(file, digest))
	fmt.Fprintln(out, "cidr\tasn")
	for _, prefix := range prefixes {
		asns := make([]uint32, 0, len(m.multi[prefix]))
		for asn := range m.multi[prefix] {
			asns = append(asns, asn)
		}
		slices.Sort(asns)
		text := formatCanonicalPrefix(prefix)
		for _, asn := range asns {
			fmt.Fprintf(out, "%s\t%d\n", text, asn)
		}
	}
	if err := out.Flush(); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func buildBGPIndex(cfg bgpIndexConfig) error {
	return buildBGPIndexBounded(cfg, IPverseMaxExpandedBytes)
}

func buildBGPIndexBounded(cfg bgpIndexConfig, maxExpanded int64) error {
	if cfg.IPverseArchive == "" {
		return errors.New("--ipverse-archive is required")
	}
	if cfg.OutDir == "" {
		return errors.New("--out-dir is required")
	}
	if cfg.MinPeers < 1 {
		return fmt.Errorf("--min-peers must be >= 1, got %d", cfg.MinPeers)
	}
	if cfg.MinRISIPv6PrefixLen < 0 || cfg.MinRISIPv6PrefixLen > 128 {
		return fmt.Errorf("--min-ris-ipv6-prefixlen out of range: %d", cfg.MinRISIPv6PrefixLen)
	}

	targetASNs := make(map[uint32]bool)
	for _, spec := range []string{cfg.RIRRUASNs, cfg.RIRBYKZASNs, cfg.CompanyASNs, cfg.TargetASNs} {
		if err := loadASNSpec(spec, targetASNs); err != nil {
			return fmt.Errorf("load target ASNs: %w", err)
		}
	}
	globalASNs := make(map[uint32]bool)
	if err := loadASNSpec(cfg.GlobalASNs, globalASNs); err != nil {
		return fmt.Errorf("load global ASNs: %w", err)
	}

	hasScope := strings.TrimSpace(cfg.ScopePrefixes) != ""
	scopeTrie := newIPTrie()
	if hasScope {
		if _, err := loadTextPrefixes(scopeTrie, cfg.ScopePrefixes); err != nil {
			return fmt.Errorf("load scope prefixes: %w", err)
		}
		scopeTrie.compress()
	}

	// Single streaming pass over as-ip-blocks.tar.gz.
	ipverseFile, err := os.Open(cfg.IPverseArchive)
	if err != nil {
		return fmt.Errorf("open ipverse archive: %w", err)
	}
	defer ipverseFile.Close()

	ipverseHash := &countingHashReader{r: ipverseFile, h: sha256.New()}
	gz, err := gzip.NewReader(ipverseHash)
	if err != nil {
		return fmt.Errorf("open ipverse gzip: %w", err)
	}
	defer gz.Close()

	limited := &io.LimitedReader{R: gz, N: maxExpanded + 1}
	tr := tar.NewReader(limited)

	var ipStats bgpIndexIPverseStats
	setShadowErr := func(msg string) {
		if ipStats.ShadowError == "" {
			ipStats.ShadowError = msg
		}
	}
	setGuardErr := func(msg string) {
		if ipStats.IPv6GuardError == "" {
			ipStats.IPv6GuardError = msg
		}
	}

	globalPrefixSet := make(map[netip.Prefix]struct{})
	moas := exactMOAS{make(map[netip.Prefix]uint32), make(map[netip.Prefix]map[uint32]struct{})}
	var moasError string
	ipv6GuardTrie := newIPTrie()
	guardSeenASNs := make(map[int64]struct{})
	var regionalRecords []regionalASNObservation
	var globalASNRecords []globalASNIPverseRecord
	var ipverseConflicts []ipverseConflictRow

	memberOrder := 0
	for {
		hdr, nextErr := tr.Next()
		if limited.N == 0 {
			return errors.New("ipverse expanded size exceeds limit")
		}
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return fmt.Errorf("read ipverse tar header: %w", nextErr)
		}
		memberOrder++
		isReg := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
		endsAgg := strings.HasSuffix(hdr.Name, "aggregated.json")
		endsSlashAgg := strings.HasSuffix(hdr.Name, "/aggregated.json")

		if endsSlashAgg {
			if !isReg || hdr.Size <= 0 || hdr.Size > maxGuardMemberBytes {
				setGuardErr("invalid ipverse member")
			}
			if isReg && (hdr.Size <= 0 || hdr.Size > maxShadowMemberBytes) {
				setShadowErr("invalid ipverse member size")
			}
		}
		if !isReg || !endsAgg {
			continue
		}
		if hdr.Size > maxIPverseMemberRead {
			return fmt.Errorf("ipverse member %s exceeds %d-byte limit (%d)", hdr.Name, maxIPverseMemberRead, hdr.Size)
		}

		rawBytes, readErr := io.ReadAll(tr)
		if limited.N == 0 {
			return errors.New("ipverse expanded size exceeds limit")
		}
		if readErr != nil {
			return fmt.Errorf("read ipverse member %s: %w", hdr.Name, readErr)
		}
		if !utf8.Valid(rawBytes) || !json.Valid(rawBytes) {
			if endsSlashAgg {
				moasError = "malformed ipverse JSON"
			}
			ipStats.MalformedJSON++
			if endsSlashAgg {
				setShadowErr("malformed ipverse json")
				setGuardErr("malformed ipverse json")
			}
			continue
		}

		ipStats.ArchiveJSONFiles++
		trimmedDoc := bytes.TrimSpace(rawBytes)
		if len(trimmedDoc) == 0 || trimmedDoc[0] != '{' {
			ipStats.NonObjectJSON++
			if endsSlashAgg {
				moasError = "ipverse member is not an object"
			}
			if endsSlashAgg {
				setShadowErr("ipverse member is not a JSON object")
				setGuardErr("ipverse member is not a JSON object")
			}
			continue
		}

		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmedDoc, &obj); err != nil || obj == nil {
			ipStats.MalformedJSON++
			ipStats.ArchiveJSONFiles--
			if endsSlashAgg {
				setShadowErr("malformed ipverse json")
				setGuardErr("malformed ipverse json")
			}
			continue
		}

		rawASN, hasASNKey := obj["asn"]
		if endsSlashAgg {
			if strictASN, ok := parseJSONStrictInt(rawASN); !hasASNKey || !ok {
				setGuardErr("invalid or duplicate ipverse ASN")
			} else if _, dup := guardSeenASNs[strictASN]; dup {
				setGuardErr("invalid or duplicate ipverse ASN")
			} else {
				guardSeenASNs[strictASN] = struct{}{}
			}
		}

		pyASN, pyASNValid := parseJSONPythonInt(rawASN)
		if endsSlashAgg && (!hasASNKey || !pyASNValid) {
			setShadowErr("invalid ipverse ASN")
		}

		var asnU32 uint32
		hasValidU32ASN := pyASNValid && pyASN > 0 && pyASN <= 4294967295
		if hasValidU32ASN {
			asnU32 = uint32(pyASN)
		}
		isTargetASN := hasValidU32ASN && targetASNs[asnU32]
		isGlobalASN := endsSlashAgg && hasValidU32ASN && globalASNs[asnU32]

		// Decode "prefixes" map once.
		rawPrefixes, hasPrefixesKey := obj["prefixes"]
		var v4List, v6List decodedFamilyList
		prefixesIsObject := false
		if hasPrefixesKey {
			pb := bytes.TrimSpace(rawPrefixes)
			if len(pb) > 0 && pb[0] == '{' {
				var prefMap map[string]json.RawMessage
				if err := json.Unmarshal(pb, &prefMap); err == nil && prefMap != nil {
					prefixesIsObject = true
					rawV4, ok4 := prefMap["ipv4"]
					rawV6, ok6 := prefMap["ipv6"]
					v4List = decodePrefixFamily(rawV4, ok4)
					v6List = decodePrefixFamily(rawV6, ok6)
				}
			} else if !bytes.Equal(pb, []byte("null")) {
				// Non-null, non-object "prefixes" fails in all consumers if ASN is valid.
				if pyASNValid {
					return fmt.Errorf("invalid non-object prefixes in %s", hdr.Name)
				}
			}
		}

		if endsSlashAgg {
			if !prefixesIsObject || !v4List.isList || !v6List.isList {
				setShadowErr("invalid ipverse families")
				setGuardErr("invalid ipverse families")
			} else {
				if !v4List.allStrings {
					setShadowErr("invalid ipverse prefixes")
					setGuardErr("invalid ipverse prefixes")
				}
				if !v6List.allStrings {
					setShadowErr("invalid ipverse prefixes")
					if len(v6List.strings)+v6List.nonStringCount > 0 {
						setGuardErr("invalid ipverse prefixes")
					}
				}
			}
		}

		if prefixesIsObject {
			for _, famList := range []decodedFamilyList{v4List, v6List} {
				if famList.present && !famList.isList && !famList.extractEmpty && pyASNValid {
					// If ipv4/ipv6 is neither null/absent nor a JSON array (e.g. an int),
					// Python's `for raw in prefixes.get(family, []) or []` raises TypeError.
					return fmt.Errorf("non-array prefix list in %s", hdr.Name)
				}
			}
		}

		if pyASNValid {
			ipStats.InvalidPrefixes += v4List.nonStringCount + v6List.nonStringCount
		}

		indexMOAS := endsSlashAgg && hasValidU32ASN && hdr.Size > 0 && hdr.Size <= maxGuardMemberBytes
		if endsSlashAgg && (!indexMOAS || v4List.nonStringCount+v6List.nonStringCount > 0) {
			moasError = "invalid ipverse MOAS member"
		}

		var targetV4, targetV6 []netip.Prefix
		rawTargetV4, rawTargetV6 := 0, 0
		var globalV4, globalV6 []netip.Prefix
		var conflictSeenV4 map[netip.Prefix]struct{}
		var conflictSeenV6 map[netip.Prefix]struct{}

		// IPv4 loop: parsed once for extract + shadow; ipv6_guard intentionally skips IPv4 CIDR parsing.
		if v4List.isList {
			for _, rawCIDR := range v4List.strings {
				p, fam, hostBits, parseErr := parsePythonCIDR(rawCIDR)
				if indexMOAS && parseErr == nil && fam == 4 {
					moas.observe(p, asnU32)
				}
				if pyASNValid {
					if parseErr != nil || fam != 4 || p.Bits() == 0 {
						ipStats.InvalidPrefixes++
					} else {
						if hostBits {
							ipStats.NormalizedPrefixes++
						}
						ipStats.RawGlobalIPv4++
						globalPrefixSet[p] = struct{}{}
						if isTargetASN {
							rawTargetV4++
							targetV4 = append(targetV4, p)
						}
					}
				}
				if endsSlashAgg && hasASNKey && pyASNValid && ipStats.ShadowError == "" {
					switch {
					case parseErr != nil:
						setShadowErr(fmt.Sprintf("invalid prefix: %s", rawCIDR))
					case fam != 4:
						setShadowErr("ipverse family mismatch")
					case hostBits:
						setShadowErr(fmt.Sprintf("%s has host bits set", rawCIDR))
					case p.Bits() > 0:
						if isGlobalASN {
							globalV4 = append(globalV4, p)
						} else if hasValidU32ASN && (!hasScope || scopeTrie.overlaps(p)) {
							if conflictSeenV4 == nil {
								conflictSeenV4 = map[netip.Prefix]struct{}{p: {}}
								ipverseConflicts = append(ipverseConflicts, ipverseConflictRow{
									family: 4, prefix: p, asn: asnU32, order: memberOrder,
								})
							} else if _, dup := conflictSeenV4[p]; !dup {
								conflictSeenV4[p] = struct{}{}
								ipverseConflicts = append(ipverseConflicts, ipverseConflictRow{
									family: 4, prefix: p, asn: asnU32, order: memberOrder,
								})
							}
						}
					}
				}
			}
		}

		// IPv6 loop: parsed once for extract + shadow + ipv6_guard.
		if v6List.isList {
			for _, rawCIDR := range v6List.strings {
				p, fam, hostBits, parseErr := parsePythonCIDR(rawCIDR)
				if indexMOAS && parseErr == nil && fam == 6 {
					moas.observe(p, asnU32)
				}
				if pyASNValid {
					if parseErr != nil || fam != 6 || p.Bits() == 0 {
						ipStats.InvalidPrefixes++
					} else {
						if hostBits {
							ipStats.NormalizedPrefixes++
						}
						ipStats.RawGlobalIPv6++
						globalPrefixSet[p] = struct{}{}
						if isTargetASN {
							rawTargetV6++
							targetV6 = append(targetV6, p)
						}
					}
				}
				if endsSlashAgg && ipStats.IPv6GuardError == "" {
					if parseErr != nil || fam != 6 || p.Bits() == 0 {
						setGuardErr("invalid ipverse prefixes")
					} else {
						ipv6GuardTrie.insert(p)
						ipStats.IPv6GuardRawIPv6Prefixes++
					}
				}
				if endsSlashAgg && hasASNKey && pyASNValid && ipStats.ShadowError == "" {
					switch {
					case parseErr != nil:
						setShadowErr(fmt.Sprintf("invalid prefix: %s", rawCIDR))
					case fam != 6:
						setShadowErr("ipverse family mismatch")
					case hostBits:
						setShadowErr(fmt.Sprintf("%s has host bits set", rawCIDR))
					case p.Bits() > 0 && !isIPv4MappedIPv6(p):
						if isGlobalASN {
							globalV6 = append(globalV6, p)
						} else if hasValidU32ASN && (!hasScope || scopeTrie.overlaps(p)) {
							if conflictSeenV6 == nil {
								conflictSeenV6 = map[netip.Prefix]struct{}{p: {}}
								ipverseConflicts = append(ipverseConflicts, ipverseConflictRow{
									family: 6, prefix: p, asn: asnU32, order: memberOrder,
								})
							} else if _, dup := conflictSeenV6[p]; !dup {
								conflictSeenV6[p] = struct{}{}
								ipverseConflicts = append(ipverseConflicts, ipverseConflictRow{
									family: 6, prefix: p, asn: asnU32, order: memberOrder,
								})
							}
						}
					}
				}
			}
		}

		if isTargetASN {
			countryCode := "UNKNOWN"
			handle := "-"
			description := "-"
			if rawMeta, ok := obj["metadata"]; ok {
				mb := bytes.TrimSpace(rawMeta)
				if len(mb) > 0 && mb[0] == '{' {
					var metaMap map[string]json.RawMessage
					if err := json.Unmarshal(mb, &metaMap); err == nil && metaMap != nil {
						countryCode = strings.ToUpper(jsonMetaString(metaMap["countryCode"], "UNKNOWN"))
						handle = sanitizeTSVField(jsonMetaString(metaMap["handle"], "-"))
						description = sanitizeTSVField(jsonMetaString(metaMap["description"], "-"))
					}
				}
			}
			regionalRecords = append(regionalRecords, regionalASNObservation{
				ASN:         asnU32,
				CountryCode: countryCode,
				Handle:      handle,
				Description: description,
				RawIPv4:     rawTargetV4,
				RawIPv6:     rawTargetV6,
				IPv4:        formatPrefixSlice(targetV4),
				IPv6:        formatPrefixSlice(targetV6),
				order:       memberOrder,
			})
		}

		if isGlobalASN {
			metaRaw := json.RawMessage("{}")
			if m, exists := obj["metadata"]; exists && len(bytes.TrimSpace(m)) > 0 {
				var compact bytes.Buffer
				if err := json.Compact(&compact, m); err == nil {
					metaRaw = json.RawMessage(compact.Bytes())
				}
			}
			globalASNRecords = append(globalASNRecords, globalASNIPverseRecord{
				ASN:      asnU32,
				IPv4:     formatPrefixSlice(globalV4),
				IPv6:     formatPrefixSlice(globalV6),
				Metadata: metaRaw,
				order:    memberOrder,
			})
		}
	}

	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("drain ipverse gzip: %w", err)
	}
	if limited.N == 0 {
		return errors.New("ipverse expanded size exceeds limit")
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close ipverse gzip: %w", err)
	}
	if _, err := io.Copy(io.Discard, ipverseHash); err != nil {
		return err
	}

	ipv6GuardTrie.compress()
	ipv6GuardPrefixes := sortAndDedupePrefixes(ipv6GuardTrie.toPrefixes())

	ipStats.Bytes = ipverseHash.bytes
	ipStats.SHA256 = hex.EncodeToString(ipverseHash.h.Sum(nil))
	ipStats.UniqueGlobalPrefixes = len(globalPrefixSet)
	ipStats.IPv6GuardSeenASNs = len(guardSeenASNs)
	ipStats.IPv6GuardCompressedCIDRs = len(ipv6GuardPrefixes)

	// Optional RISwhois streaming passes.
	risMeta := map[string]bgpIndexRISFamilyStats{
		"4": {Present: false},
		"6": {Present: false},
	}
	var risRowsV4, risRowsV6 []risRow
	var risStrongV6, risWeakV6 []netip.Prefix

	paths := [2]string{cfg.RISIPv4, cfg.RISIPv6}
	type indexResult struct {
		stats        bgpIndexRISFamilyStats
		rows         []risRow
		strong, weak []netip.Prefix
	}
	results, err := parallelPair(func(i int) (result indexResult, err error) {
		if strings.TrimSpace(paths[i]) != "" {
			result.stats, result.rows, result.strong, result.weak, err = indexRISFamily(
				paths[i], 4+2*i, cfg.MinPeers, cfg.MinRISIPv6PrefixLen, globalASNs, hasScope, scopeTrie)
		}
		return result, err
	})
	if err != nil {
		return err
	}
	risMeta["4"], risMeta["6"] = results[0].stats, results[1].stats
	risRowsV4, risRowsV6 = results[0].rows, results[1].rows
	risStrongV6, risWeakV6 = results[1].strong, results[1].weak

	// Deterministic sorting for all index outputs.
	globalPrefixes := make([]netip.Prefix, 0, len(globalPrefixSet))
	for p := range globalPrefixSet {
		globalPrefixes = append(globalPrefixes, p)
	}
	slices.SortFunc(globalPrefixes, compareCanonicalPrefixes)

	slices.SortFunc(regionalRecords, func(a, b regionalASNObservation) int {
		if c := cmp.Compare(a.ASN, b.ASN); c != 0 {
			return c
		}
		return cmp.Compare(a.order, b.order)
	})
	slices.SortFunc(globalASNRecords, func(a, b globalASNIPverseRecord) int {
		if c := cmp.Compare(a.ASN, b.ASN); c != 0 {
			return c
		}
		return cmp.Compare(a.order, b.order)
	})
	slices.SortFunc(ipverseConflicts, func(a, b ipverseConflictRow) int {
		if c := cmp.Compare(a.family, b.family); c != 0 {
			return c
		}
		if c := compareCanonicalPrefixes(a.prefix, b.prefix); c != 0 {
			return c
		}
		if c := cmp.Compare(a.asn, b.asn); c != 0 {
			return c
		}
		return cmp.Compare(a.order, b.order)
	})

	if err := os.MkdirAll(cfg.OutDir, 0755); err != nil {
		return err
	}

	if err := writeASNSetFile(filepath.Join(cfg.OutDir, "target_asns.txt"), targetASNs); err != nil {
		return err
	}
	if err := writeASNSetFile(filepath.Join(cfg.OutDir, "global_asns.txt"), globalASNs); err != nil {
		return err
	}
	if hasScope {
		scopePrefixes := sortAndDedupePrefixes(scopeTrie.toPrefixes())
		if err := writePrefixListFile(filepath.Join(cfg.OutDir, "scope_prefixes.txt"), []string{
			"# Disjoint canonical scope prefixes configured for bgp-index",
		}, scopePrefixes); err != nil {
			return err
		}
	}

	if err := writePrefixListFile(filepath.Join(cfg.OutDir, "global_bgp_prefixes.txt"), []string{
		"# Union of prefixes in ipverse/as-ip-blocks aggregated.json files",
		"# Observation window is up to 90 days; absence here is NOT proof of global unroutability.",
	}, globalPrefixes); err != nil {
		return err
	}

	if err := writeJSONLinesFile(filepath.Join(cfg.OutDir, "regional_asn_observations.jsonl"), regionalRecords); err != nil {
		return err
	}
	if err := writeJSONLinesFile(filepath.Join(cfg.OutDir, "global_asn_ipverse.jsonl"), globalASNRecords); err != nil {
		return err
	}
	if err := writeIPverseConflictsFile(filepath.Join(cfg.OutDir, "ipverse_conflicts.tsv"), ipverseConflicts); err != nil {
		return err
	}

	if risMeta["4"].Present {
		if err := writeRISRoutesFile(filepath.Join(cfg.OutDir, "ris_routes_v4.tsv"), risRowsV4); err != nil {
			return err
		}
	}
	if risMeta["6"].Present {
		if err := writeRISRoutesFile(filepath.Join(cfg.OutDir, "ris_routes_v6.tsv"), risRowsV6); err != nil {
			return err
		}
		if err := writePrefixListFile(filepath.Join(cfg.OutDir, "ipv6_guard_ris_strong_prefixes.txt"), []string{
			fmt.Sprintf("# Disjoint canonical IPv6 prefixes in RISwhois with prefixlen >= %d and peers >= %d", cfg.MinRISIPv6PrefixLen, cfg.MinPeers),
		}, risStrongV6); err != nil {
			return err
		}
		if err := writePrefixListFile(filepath.Join(cfg.OutDir, "ipv6_guard_ris_weak_prefixes.txt"), []string{
			fmt.Sprintf("# Disjoint canonical IPv6 prefixes in RISwhois with prefixlen >= %d and 0 < peers < %d", cfg.MinRISIPv6PrefixLen, cfg.MinPeers),
		}, risWeakV6); err != nil {
			return err
		}
	}

	if err := writePrefixListFile(filepath.Join(cfg.OutDir, "ipv6_guard_ipverse_prefixes.txt"), []string{
		"# Disjoint canonical IPv6 prefixes observed in ipverse aggregated.json",
	}, ipv6GuardPrefixes); err != nil {
		return err
	}

	moasSHA256, err := moas.write(filepath.Join(cfg.OutDir, "exact_moas.tsv"))
	if err != nil {
		return err
	}
	manifest := bgpIndexManifest{
		ExactMOASSHA256:     moasSHA256,
		ExactMOASError:      moasError,
		Schema:              bgpIndexSchemaVersion,
		MinPeers:            cfg.MinPeers,
		MinRISIPv6PrefixLen: cfg.MinRISIPv6PrefixLen,
		HasScope:            hasScope,
		TargetASNsCount:     len(targetASNs),
		GlobalASNsCount:     len(globalASNs),
		IPverse:             ipStats,
		RIS:                 risMeta,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cfg.OutDir, "index-manifest.json"), append(manifestBytes, '\n'), 0644)
}

func writeASNSetFile(path string, asns map[uint32]bool) error {
	list := make([]uint32, 0, len(asns))
	for asn := range asns {
		list = append(list, asn)
	}
	slices.Sort(list)
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, asn := range list {
		if _, err := fmt.Fprintf(w, "AS%d\n", asn); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writePrefixListFile(path string, headers []string, prefixes []netip.Prefix) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 256*1024)
	for _, h := range headers {
		if _, err := fmt.Fprintln(w, h); err != nil {
			return err
		}
	}
	for _, p := range prefixes {
		if _, err := fmt.Fprintln(w, formatCanonicalPrefix(p)); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writeJSONLinesFile[T any](path string, rows []T) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 256*1024)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writeIPverseConflictsFile(path string, rows []ipverseConflictRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 256*1024)
	if _, err := fmt.Fprintln(w, "family\tcidr\tasn"); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%d\t%s\t%d\n", r.family, formatCanonicalPrefix(r.prefix), r.asn); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writeRISRoutesFile(path string, rows []risRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 256*1024)
	if _, err := fmt.Fprintln(w, "cidr\tasn\tpeers"); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%s\t%d\t%s\n", formatCanonicalPrefix(r.prefix), r.asn, r.peers); err != nil {
			return err
		}
	}
	return w.Flush()
}

func runBGPIndexCLI(args []string) (int, error) {
	var cfg bgpIndexConfig
	fs := flag.NewFlagSet("bgp-index", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.IPverseArchive, "ipverse-archive", "", "path to as-ip-blocks.tar.gz")
	fs.StringVar(&cfg.RISIPv4, "ris-ipv4", "", "optional path to riswhoisdump.IPv4.gz")
	fs.StringVar(&cfg.RISIPv6, "ris-ipv6", "", "optional path to riswhoisdump.IPv6.gz")
	fs.StringVar(&cfg.RIRRUASNs, "rir-ru-asns", "", "optional path to RU RIR ASN list")
	fs.StringVar(&cfg.RIRBYKZASNs, "rir-by-kz-asns", "", "optional path to BY/KZ RIR ASN list")
	fs.StringVar(&cfg.CompanyASNs, "company-asns", "", "optional path to curated company ASN TSV")
	fs.StringVar(&cfg.TargetASNs, "target-asns", "", "optional path or CSV of target RU/BY/KZ ASNs")
	fs.StringVar(&cfg.GlobalASNs, "global-asns", "", "optional path or CSV of global infrastructure ASNs")
	fs.StringVar(&cfg.ScopePrefixes, "scope-prefixes", "", "optional path to scope CIDR prefixes")
	fs.StringVar(&cfg.OutDir, "out-dir", "", "output directory for BGP index files")
	fs.IntVar(&cfg.MinPeers, "min-peers", RISMinPeers, "minimum RIS peer visibility threshold")
	fs.IntVar(&cfg.MinRISIPv6PrefixLen, "min-ris-ipv6-prefixlen", RISMinIPv6PrefixLen, "minimum IPv6 prefix length for unobserved IPv6 guard RIS index")

	if err := fs.Parse(args); err != nil {
		return 2, fmt.Errorf("bgp-index usage error: %w", err)
	}
	if fs.NArg() != 0 {
		return 2, fmt.Errorf("bgp-index unexpected positional arguments: %v", fs.Args())
	}
	if cfg.IPverseArchive == "" || cfg.OutDir == "" {
		return 2, errors.New("usage: geoip-v37-builder bgp-index --ipverse-archive <path> --out-dir <dir> [--ris-ipv4 <path>] [--ris-ipv6 <path>] [--rir-ru-asns <path>] [--rir-by-kz-asns <path>] [--company-asns <path>] [--target-asns <path|csv>] [--global-asns <path|csv>] [--scope-prefixes <path>]")
	}
	if err := buildBGPIndex(cfg); err != nil {
		return 1, err
	}
	return 0, nil
}

// ris-parse exchanges route data through private files. A single request can
// contain both families, or one family when acquisition already runs workers.
type risParseRequest struct {
	Paths        [2]string `json:"paths"`
	MinimumRows  [2]int    `json:"minimum_rows"`
	ASNs         []uint32  `json:"asns"`
	AllowEmpty   bool      `json:"allow_empty_selection"`
	IPv6Coverage int       `json:"ipv6_minimum_prefixlen"`
}

func runRISParseCLI(args []string) error {
	if len(args) != 2 {
		return errors.New("ris-parse requires a request file and an output directory")
	}
	var req risParseRequest
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	selected := make(map[uint32]bool, len(req.ASNs))
	for _, asn := range req.ASNs {
		selected[asn] = true
	}
	const minPeers = RISMinPeers
	results, err := parallelPair(func(i int) (bgpIndexRISFamilyStats, error) {
		path, family := req.Paths[i], 4+2*i
		var stats bgpIndexRISFamilyStats
		if path == "" {
			return stats, nil
		}
		if family == 6 && req.IPv6Coverage > 0 {
			stats, _, strong, weak, err := indexRISFamily(path, 6, minPeers, req.IPv6Coverage, nil, false, nil)
			if err == nil && stats.Counts.Rows < req.MinimumRows[i] {
				err = errors.New("RIS dump unexpectedly small")
			}
			if err != nil {
				return stats, err
			}
			if err := writePrefixListFile(filepath.Join(args[1], "strong.txt"), nil, strong); err != nil {
				return stats, err
			}
			return stats, writePrefixListFile(filepath.Join(args[1], "weak.txt"), nil, weak)
		}

		retained := make(map[risKey]risPeerCount)
		hasRoutes := false
		stats, err := parseRISStream(path, family, minPeers, func(row risRow) {
			hasRoutes = true
			if req.ASNs == nil || selected[row.asn] {
				keepMaxPeers(retained, risKey{row.prefix, row.asn}, row.peers)
			}
		})
		if err != nil {
			return stats, err
		}
		if stats.Counts.Rows < req.MinimumRows[i] || !hasRoutes || (!req.AllowEmpty && len(retained) == 0) {
			return stats, errors.New("RIS dump unexpectedly small or empty")
		}
		rows := make([]risRow, 0, len(retained))
		for key, peers := range retained {
			rows = append(rows, risRow{key.prefix, key.asn, peers})
		}
		slices.SortFunc(rows, func(a, b risRow) int {
			if c := compareCanonicalPrefixes(a.prefix, b.prefix); c != 0 {
				return c
			}
			return cmp.Compare(a.asn, b.asn)
		})
		stats.RetainedRows = len(rows)
		return stats, writeRISRoutesFile(filepath.Join(args[1], fmt.Sprintf("ipv%d.tsv", family)), rows)
	})
	if err != nil {
		return err
	}
	meta, err := json.Marshal(results)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[1], "ris.json"), meta, 0600)
}
