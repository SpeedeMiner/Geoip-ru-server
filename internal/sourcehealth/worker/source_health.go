package worker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	healthIPverseName       = "as-ip-blocks.tar.gz"
	healthMinIPverseBytes   = 5_000_000
	healthMaxIPverseBytes   = 64 << 20
	healthMaxTarBytes       = 1 << 30
	healthMinIPverseRecords = 10_000
	healthIPv6BroadBits     = bgpindex.RISMinIPv6PrefixLen
	healthMinPeers          = bgpindex.RISMinPeers
)

type healthPrefixSet map[netip.Prefix]struct{}
type healthInventory map[string]healthPrefixSet

type healthAssignment struct {
	asn    uint32
	prefix netip.Prefix
}

type healthIPverse struct {
	prefixes    healthPrefixSet
	assignments []healthAssignment
}

type healthArchiveLimits struct {
	minBytes, maxExpanded int64
	minRecords            int
}

// tar.Reader accepts EOF without a footer. Make gzip EOF an error until
// tar.Reader has seen both zero blocks, then validate all padding and gzip CRC.
type strictTarInput struct {
	input         io.Reader
	left          int64
	requireFooter bool
}

func (r *strictTarInput) Read(p []byte) (int, error) {
	if r.left < 0 {
		return 0, errors.New("expanded archive exceeds size cap")
	}
	if int64(len(p)) > r.left+1 {
		p = p[:r.left+1]
	}
	n, err := r.input.Read(p)
	r.left -= int64(n)
	if r.left < 0 {
		return n, errors.New("expanded archive exceeds size cap")
	}
	if err == io.EOF && r.requireFooter {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (r *strictTarInput) finish() error {
	r.requireFooter = false
	var buf [64 << 10]byte
	var zero [64 << 10]byte
	for {
		n, err := r.Read(buf[:])
		if !bytes.Equal(buf[:n], zero[:n]) {
			return errors.New("data after tar footer")
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readHealthIPverse(filename string, limits healthArchiveLimits) (result healthIPverse, err error) {
	file, err := os.Open(filename)
	if err != nil {
		return result, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return result, err
	}
	if stat.Size() < limits.minBytes || stat.Size() > healthMaxIPverseBytes {
		return result, errors.New("invalid compressed ipverse size")
	}
	gz, err := gzip.NewReader(file)
	if err != nil {
		return result, err
	}
	defer gz.Close()
	input := &strictTarInput{input: gz, left: limits.maxExpanded, requireFooter: true}
	archive := tar.NewReader(input)
	result.prefixes = make(healthPrefixSet)
	seen := make(map[uint32]bool)
	families := [2]bool{}
	for member := 0; ; {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
		// Git archives carry a global PAX comment with the source revision.
		// Go exposes global headers separately. Accept descriptive metadata
		// only, since structural overrides would affect following members.
		if header.Typeflag == tar.TypeXGlobalHeader {
			for key := range header.PAXRecords {
				switch key {
				case "comment", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname":
				default:
					return result, errors.New("structural global PAX override")
				}
			}
			continue
		}
		member++
		if member > 1_000_000 || strings.HasPrefix(header.Name, "/") ||
			slices.Contains(strings.Split(header.Name, "/"), "..") || path.Clean(header.Name) == "." ||
			(header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir) {
			return result, errors.New("invalid ipverse tar member")
		}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return result, errors.New("invalid sparse ipverse tar member")
			}
		}
		name := path.Clean(header.Name)
		parent, base := path.Split(name)
		parent = strings.TrimSuffix(parent, "/")
		if base != "aggregated.json" || path.Base(path.Dir(parent)) != "as" {
			if header.Typeflag == tar.TypeReg && strings.HasSuffix(header.Name, "/aggregated.json") {
				return result, errors.New("ipverse aggregate outside ASN directory")
			}
			continue
		}
		token := path.Base(parent)
		asn, err := bgpindex.ParseASNToken(token)
		if err != nil || !bgpindex.IsASCIIDigits(token) || token[0] == '0' || len(token) > 10 ||
			seen[asn] || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 16<<20 {
			return result, errors.New("invalid or duplicate ipverse aggregate")
		}
		raw, err := io.ReadAll(archive)
		if err != nil {
			return result, err
		}
		// Decode through a map to keep JSON keys case sensitive like Python.
		raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
		var fields map[string]json.RawMessage
		if !utf8.Valid(raw) || json.Unmarshal(raw, &fields) != nil {
			return result, errors.New("invalid ipverse JSON")
		}
		parsed, ok := parseJSONStrictInt(fields["asn"])
		metadata := fields["metadata"]
		var familiesJSON map[string]json.RawMessage
		if !ok || parsed != int64(asn) || len(metadata) == 0 || metadata[0] != '{' ||
			json.Unmarshal(fields["prefixes"], &familiesJSON) != nil {
			return result, errors.New("invalid ipverse aggregate schema")
		}
		seen[asn] = true
		for i, family := range []string{"ipv4", "ipv6"} {
			values := familiesJSON[family]
			var prefixes []string
			if len(values) == 0 || values[0] != '[' || json.Unmarshal(values, &prefixes) != nil {
				return result, errors.New("invalid ipverse prefix array")
			}
			memberPrefixes := make(healthPrefixSet, len(prefixes))
			for _, token := range prefixes {
				net, fam, hostBits, err := parsePythonCIDR(token)
				if err != nil || fam != 4+2*i || hostBits || net.Bits() == 0 {
					return result, errors.New("invalid ipverse network")
				}
				if _, duplicate := memberPrefixes[net]; duplicate {
					return result, errors.New("duplicate ipverse network")
				}
				memberPrefixes[net] = struct{}{}
				result.prefixes[net] = struct{}{}
				result.assignments = append(result.assignments, healthAssignment{asn, net})
				families[i] = true
			}
		}
	}
	if err := input.finish(); err != nil {
		return result, err
	}
	if len(seen) < limits.minRecords || !families[0] || !families[1] {
		return result, errors.New("incomplete ipverse inventory")
	}
	slices.SortFunc(result.assignments, compareHealthAssignments)
	return result, nil
}

func compareHealthAssignments(a, b healthAssignment) int {
	if c := cmp.Compare(a.asn, b.asn); c != 0 {
		return c
	}
	return a.prefix.Compare(b.prefix)
}

type healthDATSpec struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Expected []string `json:"expected"`
}

func consumeHealthFields(data []byte, visit func(protowire.Number, protowire.Type, []byte, uint64) error) error {
	for len(data) > 0 {
		number, kind, head := protowire.ConsumeTag(data)
		if head < 0 {
			return errors.New("invalid DAT field")
		}
		data = data[head:]
		var value []byte
		var integer uint64
		var n int
		switch kind {
		case protowire.BytesType:
			value, n = protowire.ConsumeBytes(data)
		case protowire.VarintType:
			integer, n = protowire.ConsumeVarint(data)
		case protowire.Fixed32Type:
			_, n = protowire.ConsumeFixed32(data)
		case protowire.Fixed64Type:
			_, n = protowire.ConsumeFixed64(data)
		default:
			return errors.New("unsupported DAT wire type")
		}
		if n < 0 {
			return errors.New("truncated DAT field")
		}
		if err := visit(number, kind, value, integer); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func healthDATPrefix(data []byte) (netip.Prefix, error) {
	var addr netip.Addr
	var bits uint64
	var hasBits bool
	err := consumeHealthFields(data, func(number protowire.Number, kind protowire.Type, raw []byte, value uint64) error {
		switch {
		case number == 1 && kind == protowire.BytesType:
			if addr.IsValid() {
				return errors.New("duplicate DAT address field")
			}
			var ok bool
			if addr, ok = netip.AddrFromSlice(raw); !ok {
				return errors.New("invalid DAT address")
			}
		case number == 2 && kind == protowire.VarintType:
			if hasBits {
				return errors.New("duplicate DAT prefix field")
			}
			hasBits, bits = true, value
		}
		return nil
	})
	if err != nil {
		return netip.Prefix{}, err
	}
	if !addr.IsValid() || !hasBits || bits == 0 || bits > uint64(addr.BitLen()) {
		return netip.Prefix{}, errors.New("invalid DAT network")
	}
	p := netip.PrefixFrom(addr, int(bits))
	if p != p.Masked() {
		return netip.Prefix{}, errors.New("DAT prefix has host bits")
	}
	return p, nil
}

func readHealthDAT(spec healthDATSpec) (healthInventory, error) {
	file, err := os.Open(spec.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	input := &io.LimitedReader{R: file, N: stat.Size()}
	reader := bufio.NewReaderSize(input, 64<<10)
	remaining := func() uint64 { return uint64(input.N + int64(reader.Buffered())) }
	var data []byte
	result := make(healthInventory)
	for remaining() != 0 {
		tag, err := binary.ReadUvarint(reader)
		if err != nil || tag != 10 {
			return nil, errors.New("unexpected DAT root field")
		}
		size, err := binary.ReadUvarint(reader)
		if err != nil || size > remaining() {
			return nil, errors.New("invalid DAT entry length")
		}
		data = slices.Grow(data[:0], int(size))[:size]
		if _, err := io.ReadFull(reader, data); err != nil {
			return nil, err
		}

		var category string
		var categorySeen, inverseSeen bool
		prefixes := make(healthPrefixSet)
		err = consumeHealthFields(data, func(number protowire.Number, kind protowire.Type, raw []byte, value uint64) error {
			switch {
			case number == 1 && kind == protowire.BytesType:
				if categorySeen || !isASCIIString(string(raw)) {
					return errors.New("invalid or duplicate DAT category")
				}
				categorySeen, category = true, strings.ToUpper(string(raw))
			case number == 2 && kind == protowire.BytesType:
				p, err := healthDATPrefix(raw)
				if err != nil {
					return err
				}
				if _, duplicate := prefixes[p]; duplicate {
					return errors.New("duplicate DAT network")
				}
				prefixes[p] = struct{}{}
			case number == 3:
				if kind != protowire.VarintType || value != 0 || inverseSeen {
					return errors.New("inverted or malformed DAT category")
				}
				inverseSeen = true
			}
			return nil
		})
		if err != nil || category == "" || len(prefixes) == 0 || result[spec.Name+":"+category] != nil {
			return nil, errors.New("invalid, empty or duplicate DAT category")
		}
		if slices.Contains(spec.Expected, category) && category != "PRIVATE" {
			for p := range prefixes {
				// Decision DAT categories use /8 and /24 limits independently of RIS.
				if p.Bits() < 24 && !p.Addr().Is4() || p.Bits() < 8 && p.Addr().Is4() {
					return nil, errors.New("overbroad decision DAT category")
				}
			}
		}
		result[spec.Name+":"+category] = prefixes
	}
	if len(result) == 0 {
		return nil, errors.New("empty DAT inventory")
	}
	for _, category := range spec.Expected {
		if len(result[spec.Name+":"+category]) == 0 {
			return nil, errors.New("missing DAT category")
		}
	}
	return result, nil
}

type healthRISInput struct {
	Path   string            `json:"path"`
	SHA256 string            `json:"sha256"`
	Bytes  int64             `json:"bytes"`
	Counts bgpIndexRISCounts `json:"counts"`
}

type healthRIRSpec struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Registry string `json:"registry"`
}

type healthBlockSpec struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type healthSnapshotSpec struct {
	Prefixes      string              `json:"prefixes"`
	RIR           []healthRIRSpec     `json:"rir"`
	Block         []healthBlockSpec   `json:"block"`
	DAT           []healthDATSpec     `json:"dat"`
	IPverse       string              `json:"ipverse"`
	RIS           [2]*healthRISInput  `json:"ris"`
	IANA          [2]*healthBlockSpec `json:"iana"`
	Provenance    string              `json:"provenance"`
	BoundPaths    map[string]string   `json:"bound_paths"`
	Materialize   bool                `json:"materialize_upstream"`
	NativePrivate bool                `json:"native_private"`
}

type sourceHealthRequest struct {
	Snapshots    [2]healthSnapshotSpec `json:"snapshots"`
	SentinelPath string                `json:"sentinel_path"`
	SentinelSHA  string                `json:"sentinel_sha256"`
	GuardPath    string                `json:"guard_path"`

	OverlayExclusions map[uint32][]netip.Prefix `json:"overlay_exclusions"`
}

type healthSnapshot struct {
	inventory   [2]healthInventory // derived, raw
	assignments []healthAssignment
	rirRecords  map[string]map[healthASNRange]struct{}
}

type healthWorkerError struct {
	Code   string `json:"code"`
	Source string `json:"source"`
}

func (e *healthWorkerError) Error() string {
	return e.Code + ": " + e.Source
}

// Scan a text source using the line boundaries accepted by str.splitlines.
func scanHealthLine(data []byte, atEOF bool) (int, []byte, error) {
	for i := 0; i < len(data); {
		r, n := utf8.DecodeRune(data[i:])
		switch r {
		case '\r':
			if i+1 == len(data) && !atEOF {
				return 0, nil, nil
			}
			if i+1 < len(data) && data[i+1] == '\n' {
				n++
			}
			return i + n, data[:i], nil
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			return i + n, data[:i], nil
		}
		i += n
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func readHealthBlock(spec healthBlockSpec) (healthPrefixSet, error) {
	file, err := os.Open(spec.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseHealthBlock(file, spec.Name)
}

func parseHealthBlock(input io.Reader, name string) (healthPrefixSet, error) {
	scanner := bufio.NewScanner(input)
	scanner.Split(scanHealthLine)
	prefixes := make(healthPrefixSet)
	for first := true; scanner.Scan(); first = false {
		line := scanner.Text()
		if !utf8.ValidString(line) {
			return nil, errors.New("invalid block source encoding")
		}
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimLeft(line, "\ufeff")
		if before, _, found := strings.Cut(line, "#"); found {
			line = strings.TrimSpace(before)
		}
		for _, marker := range []string{"IP-CIDR6,", "IP-CIDR,", "CIDR,"} {
			if len(line) >= len(marker) && strings.EqualFold(line[:len(marker)], marker) {
				line = strings.TrimSpace(line[len(marker):])
				break
			}
		}
		end := strings.IndexFunc(line, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
		if end >= 0 {
			line = line[:end]
		}
		prefix, family, hostBits, err := parsePythonCIDR(strings.Trim(line, `[](){}"'`))
		if err != nil || hostBits || family == 4 && prefix.Bits() < 8 ||
			family == 6 && (prefix.Bits() < 16 || name != "geoip_RU_v38_approved_blocked_baseline.txt") {
			return nil, errors.New("invalid or broad block record")
		}
		if _, duplicate := prefixes[prefix]; duplicate {
			return nil, errors.New("duplicate block record")
		}
		prefixes[prefix] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, errors.New("empty block source")
	}
	return prefixes, nil
}

type healthASNRange struct {
	country, status string
	first, count    uint64
}

func compareHealthRIRRecords(old, new map[healthASNRange]struct{}) healthRecordDelta {
	result := healthRecordDelta{Previous: len(old), Current: len(new)}
	for item := range old {
		if _, present := new[item]; !present {
			result.Removed++
		}
	}
	for item := range new {
		if _, present := old[item]; !present {
			result.Added++
		}
	}
	return result
}

func rirNetworkPrefixes(kind, start, value string) ([]netip.Prefix, error) {
	if kind == "ipv6" {
		p, family, hostBits, err := parsePythonCIDR(start + "/" + value)
		if err != nil || hostBits || family != 6 {
			return nil, errors.New("invalid RIR IPv6 allocation")
		}
		return []netip.Prefix{p}, nil
	}
	first, err := netip.ParseAddr(start)
	count, countErr := parsePythonInt64(value)
	if err != nil || !first.Is4() || countErr != nil || count <= 0 || count > 1<<32 {
		return nil, errors.New("invalid RIR IPv4 allocation")
	}
	a := first.As4()
	low := uint64(binary.BigEndian.Uint32(a[:]))
	high := low + uint64(count)
	if high > 1<<32 {
		return nil, errors.New("invalid RIR IPv4 range")
	}
	var result []netip.Prefix
	for low < high {
		host := min(bits.TrailingZeros64(low), bits.Len64(high-low)-1)
		binary.BigEndian.PutUint32(a[:], uint32(low))
		result = append(result, netip.PrefixFrom(netip.AddrFrom4(a), 32-host))
		low += 1 << host
	}
	return result, nil
}

func readHealthRIR(spec healthRIRSpec) (healthInventory, map[healthASNRange]struct{}, error) {
	file, err := os.Open(spec.Path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Split(scanHealthLine)
	var header []string
	summaries, totals := make(map[string]int64), make(map[string]int64)
	asns := make(map[healthASNRange]struct{})
	seen := make(map[[5]string]struct{})
	groups := make(healthInventory)
	add := func(group string, prefix netip.Prefix) {
		name := spec.Name + ":" + group
		if groups[name] == nil {
			groups[name] = make(healthPrefixSet)
		}
		groups[name][prefix] = struct{}{}
	}
	for first := true; scanner.Scan(); first = false {
		line := scanner.Text()
		if !utf8.ValidString(line) {
			return nil, nil, errors.New("invalid RIR source encoding")
		}
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		if len(fields) >= 7 && (fields[0] == "2" || strings.HasPrefix(fields[0], "2.")) &&
			strings.EqualFold(fields[1], spec.Registry) && header == nil {
			header = fields
			continue
		}
		if slices.Equal(fields, header) {
			continue
		}
		if fields[0] != spec.Registry {
			return nil, nil, errors.New("wrong RIR registry")
		}
		if len(fields) == 6 && strings.EqualFold(fields[5], "summary") {
			kind := fields[2]
			_, duplicate := summaries[kind]
			count, err := parsePythonInt64(fields[4])
			if err != nil || duplicate {
				return nil, nil, errors.New("invalid or duplicate RIR summary")
			}
			summaries[kind] = count
			continue
		}
		if len(fields) < 7 {
			return nil, nil, errors.New("malformed RIR row")
		}
		country, kind, start, value, status := fields[1], fields[2], fields[3], fields[4], fields[6]
		allocated := status == "allocated" || status == "assigned" || status == "legacy"
		if !allocated && status != "reserved" && status != "available" {
			return nil, nil, errors.New("unknown RIR record class")
		}
		key := [5]string{country, kind, start, value, status}
		if _, duplicate := seen[key]; duplicate {
			return nil, nil, errors.New("duplicate RIR record")
		}
		seen[key] = struct{}{}
		totals[kind]++
		switch kind {
		case "asn":
			first, firstErr := parsePythonInt64(start)
			count, countErr := parsePythonInt64(value)
			if firstErr != nil || countErr != nil || first < 0 || count <= 0 || count > 1<<32 || first > 1<<32-count {
				return nil, nil, errors.New("invalid RIR ASN range")
			}
			asns[healthASNRange{country, status, uint64(first), uint64(count)}] = struct{}{}
		case "ipv4", "ipv6":
			prefixes, err := rirNetworkPrefixes(kind, start, value)
			if err != nil {
				return nil, nil, err
			}
			minimum := 16
			if kind == "ipv4" {
				minimum = 8
			}
			for _, prefix := range prefixes {
				if prefix.Bits() == 0 || allocated && prefix.Bits() < minimum {
					return nil, nil, errors.New("overbroad RIR allocation")
				}
				add(status, prefix)
				add("all", prefix)
			}
		default:
			return nil, nil, errors.New("unknown RIR resource")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	if header == nil || len(asns) == 0 || len(summaries) != 3 {
		return nil, nil, errors.New("incomplete RIR inventory")
	}
	var total int64
	for _, kind := range []string{"asn", "ipv4", "ipv6"} {
		if totals[kind] == 0 || totals[kind] != summaries[kind] {
			return nil, nil, errors.New("incomplete RIR record class")
		}
		total += totals[kind]
	}
	if count, err := parsePythonInt64(header[3]); err != nil || count != total {
		return nil, nil, errors.New("incomplete RIR header count")
	}
	return groups, asns, nil
}

func loadHealthSnapshot(spec healthSnapshotSpec, limits healthArchiveLimits) (result healthSnapshot, err error) {
	if spec.Provenance != "" || len(spec.BoundPaths) != 0 {
		if err := bindHealthRawInputs(spec.Provenance, spec.BoundPaths); err != nil {
			return result, err
		}
	}
	derived, raw := make(healthInventory), make(healthInventory)
	file, err := os.Open(spec.Prefixes)
	if err != nil {
		return result, err
	}
	defer file.Close()
	inventories := [2]healthInventory{derived, raw}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		scope, rest, ok := strings.Cut(lines.Text(), "\t")
		name, text, hasPrefix := strings.Cut(rest, "\t")
		prefix, _, hostBits, err := parsePythonCIDR(text)
		if !ok || name == "" || !hasPrefix || err != nil || hostBits || (scope != "raw" && scope != "derived") {
			return result, errors.New("invalid semantic inventory record")
		}
		inventory := raw
		if scope == "derived" {
			inventory = derived
		}
		if inventory[name] == nil {
			inventory[name] = make(healthPrefixSet)
		}
		inventory[name][prefix] = struct{}{}
	}
	if err := lines.Err(); err != nil {
		return result, err
	}
	for i, input := range spec.IANA {
		if input == nil {
			continue
		}
		groups, err := readHealthIANA(*input, 4+2*i)
		if err != nil {
			return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", input.Name}
		}
		for name, prefixes := range groups {
			raw[name] = prefixes
		}
	}
	for _, spec := range spec.DAT {
		categories, err := readHealthDAT(spec)
		if err != nil {
			return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", spec.Name}
		}
		for name, prefixes := range categories {
			raw[name] = prefixes
		}
	}
	if spec.Materialize {
		if !spec.NativePrivate {
			return result, errors.New("native PRIVATE profile required")
		}
		var private healthPrefixSet
		{
			if len(spec.DAT) != 0 || spec.IANA[0] == nil || spec.IANA[1] == nil {
				return result, errors.New("native PRIVATE requires both IANA inputs and no DAT")
			}
			var included, excluded []netip.Prefix
			for _, prefix := range bgpindex.BuiltInPrivatePrefixes() {
				p, err := netip.ParsePrefix(prefix)
				if err != nil {
					return result, err
				}
				included = append(included, p)
			}
			for _, input := range spec.IANA {
				for p := range raw[input.Name+":False"] {
					included = append(included, p)
				}
				for p := range raw[input.Name+":True"] {
					excluded = append(excluded, p)
				}
			}
			base, err := ipset.FromPrefixes(included)
			if err != nil {
				return result, err
			}
			allow, err := ipset.FromPrefixes(excluded)
			if err != nil {
				return result, err
			}
			private = make(healthPrefixSet)
			for _, p := range base.Subtract(allow).ToCIDRs() {
				private[p] = struct{}{}
			}
		}
		var v4, v6 bool
		for prefix := range private {
			v4 = v4 || prefix.Addr().Is4()
			v6 = v6 || !prefix.Addr().Is4()
		}
		if !v4 || !v6 {
			return result, errors.New("PRIVATE requires both address families")
		}
		derived["IANA:PRIVATE"] = private
	}
	result.rirRecords = make(map[string]map[healthASNRange]struct{})
	for _, spec := range spec.RIR {
		groups, asns, err := readHealthRIR(spec)
		if err != nil {
			return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", spec.Name}
		}
		result.rirRecords[spec.Name] = asns
		for name, prefixes := range groups {
			raw[name] = prefixes
		}
	}
	for _, spec := range spec.Block {
		var prefixes healthPrefixSet
		var err error
		if spec.Name == healthHostSource {
			raw, readErr := os.ReadFile(spec.Path)
			if readErr != nil {
				return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", spec.Name}
			}
			prefixes, err = parseHealthHostFeed(bytes.NewReader(raw))
		} else {
			prefixes, err = readHealthBlock(spec)
		}
		if err != nil {
			return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", spec.Name}
		}
		raw[spec.Name] = prefixes
	}
	if spec.IPverse != "" {
		ipverse, err := readHealthIPverse(spec.IPverse, limits)
		if err != nil {
			return result, &healthWorkerError{"MANDATORY_RAW_SEMANTIC_INVALID", healthIPverseName}
		}
		raw[healthIPverseName] = ipverse.prefixes
		result.assignments = ipverse.assignments
	}
	result.inventory = inventories
	return result, nil
}

type healthDelta struct {
	PreviousAddresses       string `json:"previous_addresses"`
	CurrentAddresses        string `json:"current_addresses"`
	Added                   string `json:"added"`
	Removed                 string `json:"removed"`
	AffectedIntervalsDigest string `json:"affected_intervals_digest"`
	PreviousRecords         int    `json:"previous_records"`
	CurrentRecords          int    `json:"current_records"`
	NewBroad                bool   `json:"new_broad"`
}

type healthSourceDelta struct {
	Source string `json:"source"`
	Family int    `json:"family"`
	healthDelta
	PreviousSentinels int  `json:"previous_sentinels"`
	LostSentinels     int  `json:"lost_sentinels"`
	HasSentinels      bool `json:"has_sentinels"`
}

type healthRecordDelta struct {
	Previous int `json:"previous"`
	Current  int `json:"current"`
	Added    int `json:"added"`
	Removed  int `json:"removed"`
}

func compareHealthAssignmentSets(old, new []healthAssignment) healthRecordDelta {
	result := healthRecordDelta{Previous: len(old), Current: len(new)}
	for len(old) > 0 && len(new) > 0 {
		c := compareHealthAssignments(old[0], new[0])
		if c <= 0 {
			old = old[1:]
		}
		if c >= 0 {
			new = new[1:]
		}
		if c < 0 {
			result.Removed++
		}
		if c > 0 {
			result.Added++
		}
	}
	result.Removed += len(old)
	result.Added += len(new)
	return result
}

func inventoryIntervals(prefixes healthPrefixSet, is4 bool) (intervalSet, error) {
	values := make(intervalSet, 0, len(prefixes)/2)
	for prefix := range prefixes {
		if prefix.Addr().Is4() == is4 {
			if prefix.Bits() == 0 {
				return nil, errors.New("default route in semantic inventory")
			}
			values = append(values, prefixInterval(prefix))
		}
	}
	return values, nil
}

func intervalDeltaDigest(added, removed intervalSet) string {
	h := sha256.New()
	var buf [66]byte
	const hexDigits = "0123456789abcdef"
	write128 := func(dst []byte, v address128) {
		for i := 15; i >= 0; i-- {
			dst[i] = hexDigits[v.Hi&0xf]
			v.Hi >>= 4
		}
		for i := 31; i >= 16; i-- {
			dst[i] = hexDigits[v.Lo&0xf]
			v.Lo >>= 4
		}
	}
	writeSet := func(tag byte, set intervalSet) {
		h.Write([]byte{tag, '\n'})
		for _, iv := range set {
			write128(buf[0:32], iv.first)
			buf[32] = '-'
			write128(buf[33:65], iv.last)
			buf[65] = '\n'
			h.Write(buf[:])
		}
	}
	writeSet('A', added)
	writeSet('R', removed)
	return hex.EncodeToString(h.Sum(nil))
}

func compareHealthPrefixes(old, new healthPrefixSet, is4 bool, minimum int) (healthDelta, intervalSet, intervalSet, error) {
	var delta healthDelta
	before, err := inventoryIntervals(old, is4)
	if err != nil {
		return delta, nil, nil, err
	}
	after, err := inventoryIntervals(new, is4)
	if err != nil {
		return delta, nil, nil, err
	}
	delta.PreviousRecords, delta.CurrentRecords = len(before), len(after)
	before, after = mergeIntervals(before), mergeIntervals(after)
	delta.PreviousAddresses, delta.CurrentAddresses = before.size(), after.size()
	addedSet := after.subtract(before)
	removedSet := before.subtract(after)
	delta.Added, delta.Removed = addedSet.size(), removedSet.size()
	delta.AffectedIntervalsDigest = intervalDeltaDigest(addedSet, removedSet)
	for prefix := range new {
		if prefix.Addr().Is4() == is4 && prefix.Bits() < minimum {
			if _, found := old[prefix]; !found {
				delta.NewBroad = true
				break
			}
		}
	}
	return delta, before, after, nil
}

func compareHealthInventory(old, new healthInventory, controls map[string][]netip.Addr) ([]healthSourceDelta, error) {
	if len(old) == 0 && len(new) == 0 {
		return []healthSourceDelta{}, nil
	}
	if len(old) != len(new) {
		return nil, errors.New("semantic source inventory mismatch")
	}
	names := make([]string, 0, len(old))
	for name, prefixes := range old {
		if len(prefixes) == 0 || len(new[name]) == 0 {
			return nil, errors.New("empty or missing semantic source")
		}
		names = append(names, name)
	}
	slices.Sort(names)
	families, err := parallelPair(func(i int) ([]healthSourceDelta, error) {
		rows := make([]healthSourceDelta, 0, len(names))
		is4, family, minimum := i == 0, 4+i*2, 8+i*8
		for _, name := range names {
			delta, before, after, err := compareHealthPrefixes(old[name], new[name], is4, minimum)
			if err != nil {
				return nil, err
			}
			row := healthSourceDelta{Source: name, Family: family, healthDelta: delta}
			for _, role := range healthSentinelRoles(name) {
				for _, addr := range controls[role] {
					if addr.Is4() != is4 {
						continue
					}
					row.HasSentinels = true
					key := addressValue(addr)
					if before.contains(key) {
						row.PreviousSentinels++
						if !after.contains(key) {
							row.LostSentinels++
						}
					}
				}
			}
			rows = append(rows, row)
		}
		return rows, nil
	})
	if err != nil {
		return nil, err
	}
	rows := make([]healthSourceDelta, 0, len(names)*2)
	for i := range names {
		rows = append(rows, families[0][i], families[1][i])
	}
	return rows, nil
}

type healthRISFamily struct {
	groups  [3]healthPrefixSet
	origins map[risKey]risPeerCount
}

func loadHealthRIS(input *healthRISInput, family, minimumRows int, visit func(risRow)) (*healthRISFamily, error) {
	if input == nil {
		return nil, nil
	}
	minimum := bgpindex.RISMinIPv4PrefixLen
	if family == 6 {
		minimum = healthIPv6BroadBits
	}
	result := &healthRISFamily{
		groups:  [3]healthPrefixSet{make(healthPrefixSet), make(healthPrefixSet), make(healthPrefixSet)},
		origins: make(map[risKey]risPeerCount),
	}
	// Track positive weak observations by exact origin. A later strong
	// announcement overwrites weak evidence from that origin only.
	visibility := make(map[risKey]bool)
	stats, err := parseRISStream(input.Path, family, healthMinPeers, func(row risRow) {
		key := risKey{prefix: row.prefix, asn: row.asn}
		switch {
		case row.prefix.Bits() < minimum:
			result.groups[2][row.prefix] = struct{}{}
			if family == 6 {
				keepMaxPeers(result.origins, key, row.peers)
			}
		case row.peers.small >= healthMinPeers:
			if visit != nil {
				visit(row)
			}
			visibility[key] = true
		case row.peers.small > 0:
			if _, exists := visibility[key]; !exists {
				visibility[key] = false
			}
		}
	})
	if err != nil || stats.Counts.Rows < minimumRows || stats.Counts != input.Counts ||
		stats.Bytes != input.Bytes || stats.SHA256 != input.SHA256 {
		return nil, errors.New("invalid bound RIS evidence")
	}
	for key, strong := range visibility {
		if strong {
			result.groups[0][key.prefix] = struct{}{}
		} else {
			result.groups[1][key.prefix] = struct{}{}
		}
	}
	if len(result.groups[0]) == 0 {
		return nil, errors.New("missing strong RIS evidence")
	}
	return result, nil
}

type healthRISDelta struct {
	PreviousAvailable bool          `json:"previous_available"`
	CurrentAvailable  bool          `json:"current_available"`
	Groups            []healthDelta `json:"groups,omitempty"`
}

type sourceHealthResult struct {
	Derived           []healthCIDRRow     `json:"derived"`
	DerivedSentinels  []healthSentinelRow `json:"derived_sentinels"`
	Raw               []healthCIDRRow     `json:"raw"`
	RawSentinels      []healthSentinelRow `json:"raw_sentinels"`
	Records           []healthRecordRow   `json:"records"`
	RegionalASNRanges [][2]uint64         `json:"regional_asn_ranges,omitempty"`
	GuardASNs         map[uint32]bool     `json:"guard_asns,omitempty"`
	FallbackPrefixes  []netip.Prefix      `json:"fallback_prefixes,omitempty"`
	RIS               []any               `json:"ris"`
	Error             *healthWorkerError  `json:"error,omitempty"`

	RoutingExtra     []netip.Prefix          `json:"routing_extra,omitempty"`
	RoutingHard      []netip.Prefix          `json:"routing_hard,omitempty"`
	RoutingSentinels map[string][]netip.Addr `json:"routing_sentinels,omitempty"`
}

func extractRegionalASNRanges(rirRecords map[string]map[healthASNRange]struct{}) [][2]uint64 {
	var ranges [][2]uint64
	for _, set := range rirRecords {
		for rec := range set {
			if (rec.country == "RU" || rec.country == "BY" || rec.country == "KZ") &&
				(rec.status == "allocated" || rec.status == "assigned" || rec.status == "legacy") &&
				rec.count > 0 {
				ranges = append(ranges, [2]uint64{rec.first, rec.first + rec.count - 1})
			}
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	slices.SortFunc(ranges, func(a, b [2]uint64) int {
		if c := cmp.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return cmp.Compare(a[1], b[1])
	})
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) > 0 && r[0] <= merged[len(merged)-1][1]+1 {
			if r[1] > merged[len(merged)-1][1] {
				merged[len(merged)-1][1] = r[1]
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func compareSourceHealth(req sourceHealthRequest, limits healthArchiveLimits, minimumRows [2]int) (result sourceHealthResult, err error) {
	controls, err := readHealthSentinels(req.SentinelPath, req.SentinelSHA)
	if err != nil {
		return result, err
	}
	snapshots, err := parallelPair(func(i int) (healthSnapshot, error) {
		return loadHealthSnapshot(req.Snapshots[i], limits)
	})
	if err != nil {
		return result, err
	}
	derived, err := compareHealthInventory(snapshots[0].inventory[0], snapshots[1].inventory[0], controls)
	if err != nil {
		return result, err
	}
	raw, err := compareHealthInventory(snapshots[0].inventory[1], snapshots[1].inventory[1], controls)
	if err != nil {
		return result, err
	}
	result.Derived, result.DerivedSentinels = assessHealthInventory(derived, false)
	result.Raw, result.RawSentinels = assessHealthInventory(raw, true)
	records := make(map[string]healthRecordDelta)
	for name, oldRecords := range snapshots[0].rirRecords {
		newRecords, found := snapshots[1].rirRecords[name]
		if !found {
			return result, &healthWorkerError{"MANDATORY_INVENTORY_INCOMPLETE", "record corpus"}
		}
		records[name] = compareHealthRIRRecords(oldRecords, newRecords)
	}
	if len(records) != len(snapshots[1].rirRecords) || (req.Snapshots[0].IPverse == "") != (req.Snapshots[1].IPverse == "") {
		return result, &healthWorkerError{"MANDATORY_INVENTORY_INCOMPLETE", "record corpus"}
	}
	if req.Snapshots[0].IPverse != "" {
		records[healthIPverseName] = compareHealthAssignmentSets(snapshots[0].assignments, snapshots[1].assignments)
	}
	result.Records = assessHealthRecords(records)
	result.RegionalASNRanges = extractRegionalASNRanges(snapshots[1].rirRecords)
	guards, err := readHealthGuardASNs(req.GuardPath)
	if err != nil {
		return result, fmt.Errorf("read source health guard ASNs: %w", err)
	}
	var regionalRIS [2][]netip.Prefix
	type risComparison struct {
		delta    healthRISDelta
		evidence [2]map[risKey]risPeerCount
	}
	compared, err := parallelPair(func(i int) (pair risComparison, err error) {
		family := 4 + 2*i
		var old, new *healthRISFamily
		// Each family runs independently. Load its two generations in order
		// to bound the number of route tables in flight.
		old, err = loadHealthRIS(req.Snapshots[0].RIS[i], family, minimumRows[i], nil)
		if err != nil {
			return pair, err
		}
		var visit func(risRow)
		if req.Snapshots[1].Materialize && len(guards) != 0 {
			visit = func(row risRow) {
				if regionalRISRoute(row, result.RegionalASNRanges, guards) {
					regionalRIS[i] = append(regionalRIS[i], row.prefix)
				}
				if overlayRISRoute(row, req.OverlayExclusions, guards) {
					regionalRIS[i] = append(regionalRIS[i], row.prefix)
				}
			}
		}
		new, err = loadHealthRIS(req.Snapshots[1].RIS[i], family, minimumRows[i], visit)
		if err != nil {
			return pair, err
		}
		pair.delta.PreviousAvailable, pair.delta.CurrentAvailable = old != nil, new != nil
		if old == nil || new == nil {
			return pair, nil
		}
		for group := range old.groups {
			minimum := healthRISBroadBits(i)
			delta, _, _, err := compareHealthPrefixes(old.groups[group], new.groups[group], i == 0, minimum)
			if err != nil {
				return pair, err
			}
			pair.delta.Groups = append(pair.delta.Groups, delta)
		}
		pair.evidence = [2]map[risKey]risPeerCount{old.origins, new.origins}
		return pair, nil
	})
	if err != nil {
		return result, &healthWorkerError{"RIS_SEMANTIC_INVALID", "RIS"}
	}
	result.GuardASNs = guards
	if req.Snapshots[1].Materialize {
		// The stream's digest and counts have been verified by loadHealthRIS.
		// Corroborate only exact regional origins with strong visibility.
		result.RoutingExtra = append(result.RoutingExtra, regionalRIS[0]...)
		result.RoutingExtra = append(result.RoutingExtra, regionalRIS[1]...)
		for _, name := range []string{"RIR:RU", "RIR:BY", "RIR:KZ"} {
			for prefix := range snapshots[1].inventory[0][name] {
				result.FallbackPrefixes = append(result.FallbackPrefixes, prefix)
			}
		}
		// Reuse the already validated candidate inputs; no second archive scan.
		// Overlay prefixes are corroboration for the outcome check only.
		for _, name := range []string{"Telegram", "IANA:PRIVATE"} {
			for prefix := range snapshots[1].inventory[0][name] {
				result.RoutingHard = append(result.RoutingHard, prefix)
			}
		}
		for _, assignment := range snapshots[1].assignments {
			if excluded, ok := req.OverlayExclusions[assignment.asn]; ok && !overlayPrefixExcluded(assignment.prefix, excluded) {
				result.RoutingExtra = append(result.RoutingExtra, assignment.prefix)
			}
		}
		result.RoutingSentinels = controls
		for _, prefixes := range [][]netip.Prefix{result.FallbackPrefixes, result.RoutingExtra, result.RoutingHard} {
			slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
				if c := a.Addr().Compare(b.Addr()); c != 0 {
					return c
				}
				return cmp.Compare(a.Bits(), b.Bits())
			})
		}
	}
	evidence := compared[1].evidence
	var assignments map[risKey]bool
	if req.Snapshots[0].IPverse != "" {
		assignments = make(map[risKey]bool)
		for _, snapshot := range snapshots {
			for _, entry := range snapshot.assignments {
				key := risKey{entry.prefix, entry.asn}
				_, before := evidence[0][key]
				_, after := evidence[1][key]
				if before || after {
					assignments[key] = true
				}
			}
		}
	}
	for i, comparison := range compared {
		result.RIS = append(result.RIS, assessHealthRIS(4+2*i, comparison.delta, comparison.evidence, assignments, guards)...)
	}
	return result, nil
}

func overlayPrefixExcluded(prefix netip.Prefix, excluded []netip.Prefix) bool {
	for _, exclusion := range excluded {
		if exclusion.IsValid() && prefix.IsValid() && exclusion.Overlaps(prefix) {
			return true
		}
	}
	return false
}

func healthRISBroadBits(familyIndex int) int {
	if familyIndex == 1 {
		return healthIPv6BroadBits
	}
	return bgpindex.RISMinIPv4PrefixLen
}

func runSourceHealthCLI(args []string) error {
	if len(args) != 2 {
		return errors.New("source-health-inventory requires a request file and an output directory")
	}
	// A soft limit keeps GC paced against the two concurrent archive readers.
	debug.SetMemoryLimit(768 << 20)
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var req sourceHealthRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	limits := healthArchiveLimits{healthMinIPverseBytes, healthMaxTarBytes, healthMinIPverseRecords}
	result, err := compareSourceHealth(req, limits, [2]int{100_000, 10_000})
	if err != nil {
		var failure *healthWorkerError
		if !errors.As(err, &failure) {
			failure = &healthWorkerError{"MANDATORY_SOURCE_INVALID", "input"}
		}
		result = sourceHealthResult{Error: failure}
	}
	output, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode health result: %w", err)
	}
	return os.WriteFile(filepath.Join(args[1], "health.json"), output, 0600)
}
