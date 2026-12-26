package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	rpkiMaxVRPBytes = 256 << 20
	rpkiMaxDATBytes = 64 << 20
	rpkiMaxRISBytes = 256 << 20
	rpkiMaxRISRows  = bgpindex.RISMaxRecords
)

// RPKIValidityOptions names local inputs and an optional JSON output file.
// A zero Limit uses the default of 200 findings.
type RPKIValidityOptions struct {
	DAT, RISv4, RISv6, VRPJSON, Output string
	Limit                              int
}

// RPKIFamilySummary counts distinct observed prefix/origin pairs.
type RPKIFamilySummary struct {
	TotalObserved int     `json:"total_observed"`
	Valid         int     `json:"valid"`
	InvalidASN    int     `json:"invalid_asn"`
	InvalidLength int     `json:"invalid_length"`
	NotFound      int     `json:"not_found"`
	InvalidRatio  float64 `json:"invalid_ratio"`
}

type RPKIInvalidFinding struct {
	Prefix             string   `json:"prefix"`
	OriginASN          uint32   `json:"origin_asn"`
	ROAASNs            []uint32 `json:"roa_asns"`
	Peers              uint64   `json:"peers"`
	Status             string   `json:"status"`
	AutomaticAdmission bool     `json:"automatic_admission"`
	ReviewRequired     bool     `json:"review_required"`
}

type RPKIValidityReport struct {
	Schema                     string               `json:"schema"`
	AutomaticAdmission         bool                 `json:"automatic_admission"`
	ProductionRegistryMutation bool                 `json:"production_registry_mutation"`
	IPv4                       RPKIFamilySummary    `json:"ipv4"`
	IPv6                       RPKIFamilySummary    `json:"ipv6"`
	InvalidFindings            []RPKIInvalidFinding `json:"invalid_findings"`
}

type rpkiVRP struct {
	asn       uint32
	maxLength int
}

type rpkiVRPs struct {
	byPrefix map[netip.Prefix][]rpkiVRP
	lengths  [2][129]bool
}

// openRPKILocal rejects URLs, network paths and non-regular inputs.
func openRPKILocal(path string, maxBytes int64) (*os.File, error) {
	if err := checkRPKILocalPath(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("expected regular file of at most %d bytes: %s", maxBytes, path)
	}
	return f, nil
}

func checkRPKILocalPath(path string) error {
	if path == "" || strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") || strings.Contains(path, "://") {
		return fmt.Errorf("expected a local file path, got %q", path)
	}
	return nil
}

func parseRPKIPrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("invalid or non-canonical CIDR %q", raw)
	}
	return p, nil
}

// AS0 is valid in a VRP and never matches a route origin.
func parseRPKIASN(raw string, allowZero bool) (uint32, error) {
	s := strings.TrimPrefix(strings.ToUpper(raw), "AS")
	if s == "" || strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, fmt.Errorf("invalid ASN %q", raw)
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || (!allowZero && n == 0) {
		return 0, fmt.Errorf("invalid ASN %q", raw)
	}
	return uint32(n), nil
}

func readRPKIVRPs(path string) (*rpkiVRPs, error) {
	f, err := openRPKILocal(path, rpkiMaxVRPBytes)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: rpkiMaxVRPBytes + 1}
	dec := json.NewDecoder(limited)
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("VRP JSON must be an object")
	}
	result := &rpkiVRPs{byPrefix: make(map[netip.Prefix][]rpkiVRP)}
	found := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("VRP JSON: %w", err)
		}
		if key != "roas" {
			var ignored json.RawMessage
			if err := dec.Decode(&ignored); err != nil {
				return nil, fmt.Errorf("VRP JSON: %w", err)
			}
			continue
		}
		if found {
			return nil, fmt.Errorf("duplicate roas field")
		}
		found = true
		token, err := dec.Token()
		if err != nil || token != json.Delim('[') {
			return nil, fmt.Errorf("VRP roas must be an array")
		}
		for i := 0; dec.More(); i++ {
			var row struct {
				ASN       json.RawMessage `json:"asn"`
				Prefix    string          `json:"prefix"`
				MaxLength *int            `json:"maxLength"`
			}
			if err := dec.Decode(&row); err != nil {
				return nil, fmt.Errorf("VRP %d: %w", i, err)
			}
			asnRaw := bytes.TrimSpace(row.ASN)
			asnText := string(asnRaw)
			if len(asnRaw) > 0 && asnRaw[0] == '"' {
				if err := json.Unmarshal(asnRaw, &asnText); err != nil {
					return nil, fmt.Errorf("VRP %d ASN: %w", i, err)
				}
			}
			asn, err := parseRPKIASN(asnText, true)
			if err != nil {
				return nil, fmt.Errorf("VRP %d: %w", i, err)
			}
			p, err := parseRPKIPrefix(row.Prefix)
			if err != nil {
				return nil, fmt.Errorf("VRP %d: %w", i, err)
			}
			if row.MaxLength == nil || *row.MaxLength < p.Bits() || *row.MaxLength > p.Addr().BitLen() {
				return nil, fmt.Errorf("VRP %d: invalid maxLength for %s", i, p)
			}
			result.byPrefix[p] = append(result.byPrefix[p], rpkiVRP{asn, *row.MaxLength})
			family := 1
			if p.Addr().Is4() {
				family = 0
			}
			result.lengths[family][p.Bits()] = true
		}
		if token, err := dec.Token(); err != nil || token != json.Delim(']') {
			return nil, fmt.Errorf("invalid end of VRP roas array")
		}
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return nil, fmt.Errorf("invalid end of VRP JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing VRP JSON data")
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("VRP JSON exceeds size limit")
	}
	if !found {
		return nil, fmt.Errorf("VRP JSON is missing roas")
	}
	return result, nil
}

// classify checks every covering VRP. A matching ASN with an insufficient
// maximum length takes precedence over other ASN mismatches.
func (v *rpkiVRPs) classify(p netip.Prefix, asn uint32) (string, []uint32) {
	family := 1
	if p.Addr().Is4() {
		family = 0
	}
	covered, sameASN := false, false
	var roaASNs []uint32
	for bits := 0; bits <= p.Bits(); bits++ {
		if !v.lengths[family][bits] {
			continue
		}
		cover := netip.PrefixFrom(p.Addr(), bits).Masked()
		for _, vrp := range v.byPrefix[cover] {
			covered = true
			if vrp.asn != 0 && vrp.asn == asn {
				if p.Bits() <= vrp.maxLength {
					return "VALID", nil
				}
				sameASN = true
			} else {
				roaASNs = append(roaASNs, vrp.asn)
			}
		}
	}
	if sameASN {
		return "INVALID_LENGTH", nil
	}
	if covered {
		sort.Slice(roaASNs, func(i, j int) bool { return roaASNs[i] < roaASNs[j] })
		roaASNs = uniqueUint32(roaASNs)
		return "INVALID_ASN", roaASNs
	}
	return "NOT_FOUND", nil
}

func uniqueUint32(values []uint32) []uint32 {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

type rpkiRUScope struct {
	space    ipset.Space
	prefixes []netip.Prefix
}

// A route may contain a RU interval even when its own first address is outside RU.
func (s rpkiRUScope) overlaps(p netip.Prefix) bool {
	if p.Addr().Is4() && s.space.V4.ContainsAddr(p.Addr()) ||
		!p.Addr().Is4() && s.space.V6.ContainsAddr(p.Addr()) {
		return true
	}
	i := sort.Search(len(s.prefixes), func(i int) bool {
		return s.prefixes[i].Addr().Compare(p.Addr()) >= 0
	})
	return i < len(s.prefixes) && p.Contains(s.prefixes[i].Addr())
}

// readRPKIRoutes accepts the bgpindex TSV or a compressed RISwhois dump.
func readRPKIRoutes(path string, family int, visit func(netip.Prefix, uint32, uint64)) error {
	f, err := openRPKILocal(path, rpkiMaxRISBytes)
	if err != nil {
		return err
	}
	var magic [2]byte
	n, err := io.ReadFull(f, magic[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		f.Close()
		return err
	}
	if n == 2 && magic == [2]byte{0x1f, 0x8b} || strings.EqualFold(filepath.Ext(path), ".gz") {
		f.Close()
		var visitErr error
		stats, err := bgpindex.ReadRISStream(path, family, bgpindex.RISMinPeers, func(p netip.Prefix, asn uint32, peers string) {
			if visitErr != nil || asn == 0 {
				return
			}
			count, err := strconv.ParseUint(peers, 10, 64)
			if err != nil {
				visitErr = fmt.Errorf("invalid RIS peer count: %w", err)
				return
			}
			if count >= bgpindex.RISMinPeers {
				visit(p, asn, count)
			}
		})
		if err != nil {
			return err
		}
		if stats.Rows == 0 {
			return fmt.Errorf("empty RIS IPv%d dump", family)
		}
		return visitErr
	}
	defer f.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	limited := &io.LimitedReader{R: f, N: rpkiMaxRISBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	header, rows, line := false, 0, 0
	for scanner.Scan() {
		line++
		raw := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		fields := strings.Split(raw, "\t")
		if len(fields) != 3 {
			return fmt.Errorf("RIS IPv%d line %d: expected three TSV columns", family, line)
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		if !header {
			if !(fields[0] == "cidr" || fields[0] == "prefix") ||
				!(fields[1] == "asn" || fields[1] == "origin_asn") || fields[2] != "peers" {
				return fmt.Errorf("RIS IPv%d: expected cidr/asn/peers header", family)
			}
			header = true
			continue
		}
		rows++
		if rows > rpkiMaxRISRows {
			return fmt.Errorf("RIS IPv%d record limit exceeded", family)
		}
		p, err := parseRPKIPrefix(fields[0])
		if err != nil || p.Addr().Is4() != (family == 4) {
			return fmt.Errorf("RIS IPv%d line %d: invalid prefix %q", family, line, fields[0])
		}
		// bgpindex uses ASN 0 for an ambiguous AS_SET origin.
		asn, err := parseRPKIASN(fields[1], true)
		if err != nil {
			return fmt.Errorf("RIS IPv%d line %d: %w", family, line, err)
		}
		peers, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			return fmt.Errorf("RIS IPv%d line %d: invalid peers", family, line)
		}
		if asn != 0 && peers >= bgpindex.RISMinPeers {
			visit(p, asn, peers)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("RIS IPv%d: %w", family, err)
	}
	if limited.N == 0 {
		return fmt.Errorf("RIS IPv%d exceeds size limit", family)
	}
	if !header {
		return fmt.Errorf("RIS IPv%d: missing TSV header", family)
	}
	return nil
}

// RunRPKIValidity audits local RPKI and RIS snapshots against RU coverage.
// It never changes policy or performs network requests.
func RunRPKIValidity(opts RPKIValidityOptions) (*RPKIValidityReport, error) {
	if opts.DAT == "" || opts.RISv4 == "" || opts.RISv6 == "" || opts.VRPJSON == "" {
		return nil, fmt.Errorf("--dat, --ris-v4, --ris-v6 and --vrp-json are required")
	}
	if opts.Limit < 0 {
		return nil, fmt.Errorf("limit must be non-negative")
	}
	if opts.Limit == 0 {
		opts.Limit = 200
	}
	f, err := openRPKILocal(opts.DAT, rpkiMaxDATBytes)
	if err != nil {
		return nil, fmt.Errorf("DAT: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, rpkiMaxDATBytes+1))
	closeErr := f.Close()
	if err != nil {
		return nil, fmt.Errorf("DAT: %w", err)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) > rpkiMaxDATBytes {
		return nil, fmt.Errorf("DAT exceeds size limit")
	}
	categories, err := emit.DecodeDAT(data)
	if err != nil {
		return nil, fmt.Errorf("DAT: %w", err)
	}
	ru, ok := categories["RU"]
	if !ok || ru.IsEmpty() {
		return nil, fmt.Errorf("DAT has no RU coverage")
	}
	scope := rpkiRUScope{space: ru, prefixes: ru.ToCIDRs()}
	vrps, err := readRPKIVRPs(opts.VRPJSON)
	if err != nil {
		return nil, fmt.Errorf("VRP JSON: %w", err)
	}
	report := &RPKIValidityReport{Schema: "rpki-validity-v1", InvalidFindings: []RPKIInvalidFinding{}}
	type routeKey struct {
		p   netip.Prefix
		asn uint32
	}
	for _, input := range []struct {
		path    string
		family  int
		summary *RPKIFamilySummary
	}{{opts.RISv4, 4, &report.IPv4}, {opts.RISv6, 6, &report.IPv6}} {
		// Repeated observations of the same NLRI and origin count once.
		seen := make(map[routeKey]uint64)
		err := readRPKIRoutes(input.path, input.family, func(p netip.Prefix, asn uint32, peers uint64) {
			if !scope.overlaps(p) {
				return
			}
			key := routeKey{p, asn}
			if peers > seen[key] {
				seen[key] = peers
			}
		})
		if err != nil {
			return nil, fmt.Errorf("RIS IPv%d: %w", input.family, err)
		}
		for key, peers := range seen {
			input.summary.TotalObserved++
			status, roaASNs := vrps.classify(key.p, key.asn)
			switch status {
			case "VALID":
				input.summary.Valid++
			case "INVALID_ASN":
				input.summary.InvalidASN++
			case "INVALID_LENGTH":
				input.summary.InvalidLength++
			case "NOT_FOUND":
				input.summary.NotFound++
			}
			if status == "INVALID_ASN" || status == "INVALID_LENGTH" {
				report.InvalidFindings = append(report.InvalidFindings, RPKIInvalidFinding{
					Prefix: key.p.String(), OriginASN: key.asn, ROAASNs: roaASNs, Peers: peers, Status: status, ReviewRequired: true,
				})
			}
		}
		if input.summary.TotalObserved != 0 {
			input.summary.InvalidRatio = float64(input.summary.InvalidASN+input.summary.InvalidLength) / float64(input.summary.TotalObserved)
		}
	}
	sort.Slice(report.InvalidFindings, func(i, j int) bool {
		a, b := report.InvalidFindings[i], report.InvalidFindings[j]
		pa, pb := netip.MustParsePrefix(a.Prefix), netip.MustParsePrefix(b.Prefix)
		if c := pa.Addr().Compare(pb.Addr()); c != 0 {
			return c < 0
		}
		if pa.Bits() != pb.Bits() {
			return pa.Bits() < pb.Bits()
		}
		return a.OriginASN < b.OriginASN
	})
	if len(report.InvalidFindings) > opts.Limit {
		report.InvalidFindings = report.InvalidFindings[:opts.Limit]
	}
	if opts.Output != "" {
		if err := checkRPKILocalPath(opts.Output); err != nil {
			return nil, err
		}
		// Never overwrite one of the inputs through a path alias or hard link.
		if out, err := os.Stat(opts.Output); err == nil {
			for _, path := range []string{opts.DAT, opts.RISv4, opts.RISv6, opts.VRPJSON} {
				if in, err := os.Stat(path); err == nil && os.SameFile(out, in) {
					return nil, fmt.Errorf("output aliases an input file")
				}
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		if err := writeJSONFile(opts.Output, report); err != nil {
			return nil, fmt.Errorf("write RPKI report: %w", err)
		}
	}
	return report, nil
}
