package audit

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	compactionDATName        = "geoip_RU.dat"
	compactionPolicyName     = "geoip_RU_v41_policy_manifest.json"
	compactionProvenanceName = "geoip_RU_input_provenance.tsv"
	compactionArchiveName    = "as-ip-blocks.tar.gz"
	compactionRegionalName   = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"
	compactionHardName       = "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	compactionEffectiveName  = "geoip_RU_v41_blocked_ip_exclusions.txt"
	compactionBlockedProv    = "geoip_RU_v41_blocked_provenance.tsv"
)

var (
	compactionCountries   = map[string]bool{"RU": true, "BY": true, "KZ": true}
	compactionASNMemberRe = regexp.MustCompile(`^(?:[^/]+/)?as/([1-9][0-9]*)/aggregated\.json$`)
)

// CompactionOptions configures RunCompactionAudit.
type CompactionOptions struct {
	Snapshot  string
	Restored  string
	Providers string
	DataDir   string
	Limit     int
}

// CompactionASNInfo holds metadata for an observed regional/company ASN.
type CompactionASNInfo struct {
	Country      string   `json:"country"`
	RIRCountries []string `json:"rir_countries"`
	Holder       any      `json:"holder"`
	Handle       any      `json:"handle"`
}

// CompactionObservation is one (asn, route) pair overlapping a fragment block.
type CompactionObservation struct {
	ASN    uint32
	Prefix netip.Prefix
}

func v4PrefixBounds(p netip.Prefix) (uint32, uint32) {
	p = p.Masked()
	a := p.Addr().As4()
	lo := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	bits := p.Bits()
	if bits == 0 {
		return 0, ^uint32(0)
	}
	mask := ^uint32(0) << (32 - bits)
	return lo, lo | ^mask
}

func v4PrefixCount(p netip.Prefix) uint64 {
	return uint64(1) << (32 - p.Bits())
}

func v4Supernet(p netip.Prefix, newBits int) netip.Prefix {
	return netip.PrefixFrom(p.Addr(), newBits).Masked()
}

func set32CountU64(s ipset.Set32) uint64 {
	v, _ := strconv.ParseUint(s.Count(), 10, 64)
	return v
}

func set32ToCIDRStrings(s ipset.Set32) []string {
	cidrs := s.ToCIDRs()
	out := make([]string, len(cidrs))
	for i, c := range cidrs {
		out[i] = c.String()
	}
	return out
}

func readV4CIDRFile(path string) (ipset.Set32, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Set32{}, err
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		v := strings.TrimSpace(line)
		if v == "" || strings.Contains(v, ":") {
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return ipset.Set32{}, fmt.Errorf("invalid IPv4 CIDR %q in %s: %w", v, path, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return ipset.FromPrefixes32(prefixes)
}

func readTSVRows(path string) ([]map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	hdr := recs[0]
	out := make([]map[string]string, 0, len(recs)-1)
	for _, rec := range recs[1:] {
		row := make(map[string]string, len(hdr))
		for i, col := range hdr {
			if i < len(rec) {
				row[col] = rec[i]
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func readDelegatedRegionalASNs(root string) (map[uint32]map[string]bool, error) {
	matches, err := filepath.Glob(filepath.Join(root, "delegated-*"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	res := make(map[uint32]map[string]bool)
	// Bound total expansion work, including overlapping and repeated ranges.
	const maxASNExpansion = 100000
	var expanded uint64
	for _, p := range matches {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Split(strings.TrimRight(sc.Text(), "\r\n"), "|")
			if len(fields) >= 7 && compactionCountries[fields[1]] && fields[2] == "asn" &&
				(fields[6] == "allocated" || fields[6] == "assigned" || fields[6] == "legacy") {
				first, err1 := strconv.ParseUint(fields[3], 10, 32)
				count, err2 := strconv.ParseUint(fields[4], 10, 32)
				if err1 != nil || err2 != nil || first == 0 || count == 0 || first+count-1 > 4294967295 {
					f.Close()
					return nil, fmt.Errorf("invalid delegated ASN range in %s", p)
				}
				if count > maxASNExpansion-expanded {
					f.Close()
					return nil, fmt.Errorf("delegated ASN expansion limit exceeded in %s", p)
				}
				expanded += count
				for value := first; value < first+count; value++ {
					n := uint32(value)
					if res[n] == nil {
						res[n] = make(map[string]bool)
					}
					res[n][fields[1]] = true
				}
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read delegated ASNs from %s: %w", p, err)
		}
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("no regional RIR ASN records in restored inputs")
	}
	return res, nil
}

// FragmentBlocks enumerates /20../23 ancestor blocks of collapsed IPv4 CIDRs with >=6 parts and >=75% fill.
func FragmentBlocks(ruV4 ipset.Set32) map[netip.Prefix][]netip.Prefix {
	blocks := make(map[netip.Prefix][]netip.Prefix)
	for _, p := range ruV4.ToCIDRs() {
		maxSize := p.Bits() - 1
		if maxSize > 23 {
			maxSize = 23
		}
		for sz := 20; sz <= maxSize; sz++ {
			sup := v4Supernet(p, sz)
			blocks[sup] = append(blocks[sup], p)
		}
	}
	out := make(map[netip.Prefix][]netip.Prefix)
	for blk, parts := range blocks {
		if len(parts) < 6 {
			continue
		}
		var covered uint64
		for _, part := range parts {
			covered += v4PrefixCount(part)
		}
		if 4*covered >= 3*v4PrefixCount(blk) {
			out[blk] = parts
		}
	}
	return out
}

// SingleOrigin determines whether a fragment block has a unique most-specific observed origin ASN.
func SingleOrigin(block netip.Prefix, direct ipset.Set32, observed []CompactionObservation) (uint32, ipset.Set32) {
	if len(observed) == 0 {
		return 0, ipset.Set32{}
	}
	bLo, bHi := v4PrefixBounds(block)
	// Collect split points within [bLo, bHi].
	ptsMap := map[uint64]bool{uint64(bLo): true, uint64(bHi) + 1: true}
	type obsRange struct {
		lo, hi uint64
		bits   int
		asn    uint32
	}
	var ranges []obsRange
	for _, ob := range observed {
		lo, hi := v4PrefixBounds(ob.Prefix)
		cLo := uint64(lo)
		cHi := uint64(hi) + 1
		if cLo < uint64(bLo) {
			cLo = uint64(bLo)
		}
		if cHi > uint64(bHi)+1 {
			cHi = uint64(bHi) + 1
		}
		if cLo >= cHi {
			continue
		}
		ptsMap[cLo] = true
		ptsMap[cHi] = true
		ranges = append(ranges, obsRange{lo: cLo, hi: cHi, bits: ob.Prefix.Bits(), asn: ob.ASN})
	}
	pts := make([]uint64, 0, len(ptsMap))
	for p := range ptsMap {
		pts = append(pts, p)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i] < pts[j] })

	owners := make(map[uint32]bool)
	var unknownRanges []ipset.Range32
	for i := 0; i+1 < len(pts); i++ {
		segLo, segHi := pts[i], pts[i+1]
		maxBits := -1
		segOwners := make(map[uint32]bool)
		for _, r := range ranges {
			if r.lo <= segLo && r.hi >= segHi {
				if r.bits > maxBits {
					maxBits = r.bits
					segOwners = map[uint32]bool{r.asn: true}
				} else if r.bits == maxBits {
					segOwners[r.asn] = true
				}
			}
		}
		if maxBits < 0 {
			segSet, _ := ipset.FromRanges32([]ipset.Range32{{Start: uint32(segLo), End: uint32(segHi - 1)}})
			if !segSet.Intersect(direct).IsEmpty() {
				return 0, ipset.Set32{}
			}
			unknownRanges = append(unknownRanges, ipset.Range32{Start: uint32(segLo), End: uint32(segHi - 1)})
			continue
		}
		for asn := range segOwners {
			owners[asn] = true
		}
		if len(owners) > 1 {
			return 0, ipset.Set32{}
		}
	}
	if len(owners) != 1 {
		return 0, ipset.Set32{}
	}
	var only uint32
	for asn := range owners {
		only = asn
	}
	unknownSet, _ := ipset.FromRanges32(unknownRanges)
	return only, unknownSet
}

func readResolverWitness(path string) (ipset.Set32, error) {
	rows, err := readTSVRows(path)
	if err != nil {
		return ipset.Set32{}, err
	}
	var prefixes []netip.Prefix
	for _, row := range rows {
		if row["source_id"] != "v41-resolver-only-candidates" || row["family"] != "IPv4" {
			continue
		}
		if row["overlap_preblock_direct"] != "" && row["overlap_preblock_direct"] == row["addresses"] {
			p, err := netip.ParsePrefix(row["prefix"])
			if err != nil {
				return ipset.Set32{}, err
			}
			prefixes = append(prefixes, p.Masked())
		}
	}
	return ipset.FromPrefixes32(prefixes)
}

func compactionStats(before, gain ipset.Set32, ruV6 ipset.Set128, priv ipset.Space) (map[string]any, error) {
	after := before.Union(gain)
	ruSpace := ipset.Space{V4: after, V6: ruV6}
	payload, err := emit.EncodeDAT(priv, ruSpace)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	return map[string]any{
		"added_ipv4": set32CountU64(after.Subtract(before)),
		"ipv4_cidrs": len(after.ToCIDRs()),
		"dat_bytes":  len(payload),
		"dat_sha256": hex.EncodeToString(sum[:]),
	}, nil
}

func touchingCIDRCount(observed ipset.Set32, finalV4 []netip.Prefix) int {
	count := 0
	for _, p := range finalV4 {
		lo, hi := v4PrefixBounds(p)
		s, _ := ipset.FromRanges32([]ipset.Range32{{Start: lo, End: hi}})
		if !observed.Intersect(s).IsEmpty() {
			count++
		}
	}
	return count
}

func parseASNField(s string) (uint32, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(s), "AS"))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

// RunCompactionAudit executes the read-only v41 IPv4 compaction audit.
func RunCompactionAudit(opts CompactionOptions, stdout io.Writer) (map[string]any, error) {
	if opts.Limit <= 0 {
		opts.Limit = 15
	}
	if opts.DataDir == "" {
		opts.DataDir = filepath.Join(".github", "data")
	}
	policyPath := filepath.Join(opts.Snapshot, compactionPolicyName)
	rawPolicy, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		OutputSHA256          string            `json:"output_sha256"`
		InputProvenanceSHA256 string            `json:"input_provenance_sha256"`
		InputSHA256           map[string]string `json:"input_sha256"`
	}
	if err := json.Unmarshal(rawPolicy, &manifest); err != nil {
		return nil, err
	}
	pins := map[string]string{
		compactionDATName:      manifest.OutputSHA256,
		compactionRegionalName: manifest.InputSHA256["regional_origin_prefixes"],
		compactionHardName:     manifest.InputSHA256["blocked_exact_and_legacy"],
	}
	for name, want := range pins {
		got, err := replay.SHA256FileHex(filepath.Join(opts.Snapshot, name))
		if err != nil || got != want {
			return nil, fmt.Errorf("snapshot digest mismatch: %s", name)
		}
	}
	provPath := filepath.Join(opts.Restored, compactionProvenanceName)
	provSHA, err := replay.SHA256FileHex(provPath)
	if err != nil || provSHA != manifest.InputProvenanceSHA256 {
		return nil, fmt.Errorf("provenance does not match policy manifest")
	}
	archivePath := filepath.Join(opts.Restored, compactionArchiveName)
	archiveSHA, err := replay.SHA256FileHex(archivePath)
	if err != nil {
		return nil, err
	}
	provRows, err := readTSVRows(provPath)
	if err != nil {
		return nil, err
	}
	archiveVerified := false
	for _, row := range provRows {
		if row["artifact"] == compactionArchiveName || row["file"] == compactionArchiveName || strings.HasSuffix(row["path"], compactionArchiveName) {
			if row["sha256"] == archiveSHA {
				archiveVerified = true
				break
			}
		}
	}
	if !archiveVerified {
		return nil, fmt.Errorf("archive %s SHA-256 not verified by provenance", compactionArchiveName)
	}

	datRaw, err := os.ReadFile(filepath.Join(opts.Snapshot, compactionDATName))
	if err != nil {
		return nil, err
	}
	cats, err := emit.DecodeDAT(datRaw)
	if err != nil {
		return nil, err
	}
	before := cats["RU"].V4
	ruV6 := cats["RU"].V6
	priv := cats["PRIVATE"]

	regional, err := readDelegatedRegionalASNs(opts.Restored)
	if err != nil {
		return nil, err
	}
	company := make(map[uint32]bool)
	if rows, err := readTSVRows(filepath.Join(opts.DataDir, "geoip_RU_company_asns.tsv")); err == nil {
		for _, r := range rows {
			if asn, ok := parseASNField(r["asn"]); ok {
				company[asn] = true
			}
		}
	}
	policyASNs := make(map[uint32]bool)
	if rows, err := readTSVRows(filepath.Join(opts.DataDir, "geoip_RU_company_asn_policy.tsv")); err == nil {
		for _, r := range rows {
			if asn, ok := parseASNField(r["asn"]); ok {
				policyASNs[asn] = true
			}
		}
	}

	blocks := FragmentBlocks(before)
	windows := make(map[uint32][]netip.Prefix)
	for blk := range blocks {
		lo, _ := v4PrefixBounds(blk)
		windows[lo>>12] = append(windows[lo>>12], blk)
	}
	winKeys := make([]uint32, 0, len(windows))
	for k := range windows {
		winKeys = append(winKeys, k)
	}
	sort.Slice(winKeys, func(i, j int) bool { return winKeys[i] < winKeys[j] })

	byBlock := make(map[netip.Prefix][]CompactionObservation)
	byOrigin := make(map[uint32][]netip.Prefix)
	info := make(map[uint32]CompactionASNInfo)

	af, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer af.Close()
	gz, err := gzip.NewReader(af)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		m := compactionASNMemberRe.FindStringSubmatch(hdr.Name)
		if m == nil {
			continue
		}
		asn64, _ := strconv.ParseUint(m[1], 10, 32)
		asn := uint32(asn64)
		if hdr.Typeflag != tar.TypeReg || hdr.Size <= 0 || hdr.Size > 16*1024*1024 {
			return nil, fmt.Errorf("invalid ASN member: %s", hdr.Name)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		var obj struct {
			ASN      uint32         `json:"asn"`
			Metadata map[string]any `json:"metadata"`
			Prefixes struct {
				IPv4 []string `json:"ipv4"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &obj); err != nil {
			return nil, err
		}
		if obj.ASN != asn {
			return nil, fmt.Errorf("wrong ASN in %s", hdr.Name)
		}
		country := strings.ToUpper(fmt.Sprintf("%v", obj.Metadata["countryCode"]))
		if obj.Metadata["countryCode"] == nil {
			country = ""
		}
		if regional[asn] != nil || company[asn] || compactionCountries[country] {
			var rirC []string
			for c := range regional[asn] {
				rirC = append(rirC, c)
			}
			sort.Strings(rirC)
			if rirC == nil {
				rirC = []string{}
			}
			info[asn] = CompactionASNInfo{
				Country:      country,
				RIRCountries: rirC,
				Holder:       obj.Metadata["description"],
				Handle:       obj.Metadata["handle"],
			}
		}
		for _, val := range obj.Prefixes.IPv4 {
			p, err := netip.ParsePrefix(strings.TrimSpace(val))
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
				continue
			}
			p = p.Masked()
			if _, ok := info[asn]; ok {
				byOrigin[asn] = append(byOrigin[asn], p)
			}
			lo, hi := v4PrefixBounds(p)
			if p.Bits() >= 20 {
				for _, blk := range windows[lo>>12] {
					if blk.Overlaps(p) {
						byBlock[blk] = append(byBlock[blk], CompactionObservation{ASN: asn, Prefix: p})
					}
				}
			} else {
				loW, hiW := lo>>12, hi>>12
				idx := sort.Search(len(winKeys), func(i int) bool { return winKeys[i] >= loW })
				for idx < len(winKeys) && winKeys[idx] <= hiW {
					for _, blk := range windows[winKeys[idx]] {
						if blk.Overlaps(p) {
							byBlock[blk] = append(byBlock[blk], CompactionObservation{ASN: asn, Prefix: p})
						}
					}
					idx++
				}
			}
		}
	}

	telegram, err := readV4CIDRFile(filepath.Join(opts.Restored, "telegram-official-cidrs.txt"))
	if err != nil {
		return nil, err
	}
	hard, err := readV4CIDRFile(filepath.Join(opts.Snapshot, compactionHardName))
	if err != nil {
		return nil, err
	}
	unconditional := hard.Union(telegram)
	effective, err := readV4CIDRFile(filepath.Join(opts.Snapshot, compactionEffectiveName))
	if err != nil {
		return nil, err
	}
	if !unconditional.Subtract(effective).IsEmpty() || !before.Intersect(effective).IsEmpty() {
		return nil, fmt.Errorf("snapshot effective masks are inconsistent with hard masks or final RU")
	}
	soft := effective.Subtract(unconditional)
	subnetRaw, _ := readV4CIDRFile(filepath.Join(opts.Restored, "antifilter-subnet.lst"))
	subnet := hard.Intersect(subnetRaw)

	var rknPrefixes []netip.Prefix
	if rows, err := readTSVRows(filepath.Join(opts.DataDir, "v41-reviewed-rkn-ip-records.tsv")); err == nil {
		for _, r := range rows {
			if c := r["CIDR"]; c != "" && !strings.Contains(c, ":") {
				if p, err := netip.ParsePrefix(c); err == nil {
					rknPrefixes = append(rknPrefixes, p.Masked())
				}
			}
		}
	}
	rknRaw, _ := ipset.FromPrefixes32(rknPrefixes)
	rkn := hard.Intersect(rknRaw)
	namedHard := subnet.Union(rkn)

	var admPrefixes []netip.Prefix
	if rows, err := readTSVRows(filepath.Join(opts.DataDir, "v41-regional-admission-exclusions.tsv")); err == nil {
		for _, r := range rows {
			if p, err := netip.ParsePrefix(r["prefix"]); err == nil && p.Addr().Is4() {
				admPrefixes = append(admPrefixes, p.Masked())
			}
		}
	}
	admission, _ := ipset.FromPrefixes32(admPrefixes)

	var revPrefixes []netip.Prefix
	if rows, err := readTSVRows(filepath.Join(opts.DataDir, "v41-reviewed-unreachable.tsv")); err == nil {
		for _, r := range rows {
			if p, err := netip.ParsePrefix(r["cidr"]); err == nil && p.Addr().Is4() {
				revPrefixes = append(revPrefixes, p.Masked())
			}
		}
	}
	reviewed, _ := ipset.FromPrefixes32(revPrefixes)
	protected := priv.V4.Union(unconditional).Union(admission).Union(reviewed)

	resolverProvPath := filepath.Join(opts.Snapshot, compactionBlockedProv)
	witnessRaw, err := readResolverWitness(resolverProvPath)
	if err != nil {
		return nil, err
	}
	witnessed := soft.Subtract(protected).Intersect(witnessRaw)
	selected, err := readV4CIDRFile(filepath.Join(opts.Snapshot, compactionRegionalName))
	if err != nil {
		return nil, err
	}
	if !selected.Intersect(soft).IsEmpty() {
		return nil, fmt.Errorf("resolver-only effective mask unexpectedly cuts selected regional/company origins")
	}

	masks := map[string]ipset.Set32{
		"private":                   priv.V4,
		"telegram":                  telegram,
		"subnet":                    subnet,
		"reviewed_rkn":              rkn,
		"other_hard":                hard.Subtract(namedHard),
		"regional_admission":        admission,
		"reviewed_unreachable":      reviewed,
		"resolver_only":             soft,
		"resolver_preblock_witness": witnessed,
	}

	type fragRow struct {
		block netip.Prefix
		cidrs int
		data  map[string]any
		gaps  map[string][]string
		asn   uint32
	}
	var fragRows []fragRow
	for blk, parts := range blocks {
		direct, _ := ipset.FromPrefixes32(parts)
		asn, unobserved := SingleOrigin(blk, direct, byBlock[blk])
		asnInfo, ok := info[asn]
		if !ok {
			continue
		}
		blkSet, _ := ipset.FromPrefixes32([]netip.Prefix{blk})
		missing := blkSet.Subtract(direct)
		gaps := make(map[string][]string)
		for label, mask := range masks {
			hit := missing.Intersect(mask)
			if !hit.IsEmpty() {
				gaps[label] = set32ToCIDRStrings(hit)
			}
		}
		unexplained := missing.Subtract(protected.Union(soft))
		exactParent, anyCover := false, false
		for _, ob := range byBlock[blk] {
			if ob.ASN == asn {
				if ob.Prefix == blk {
					exactParent = true
				}
				if prefixSubnetOf(blk, ob.Prefix) {
					anyCover = true
				}
			}
		}
		row := map[string]any{
			"block":                   blk.String(),
			"asn":                     asn,
			"country":                 asnInfo.Country,
			"rir_countries":           asnInfo.RIRCountries,
			"holder":                  asnInfo.Holder,
			"handle":                  asnInfo.Handle,
			"cidrs":                   len(parts),
			"covered_ipv4":            set32CountU64(direct),
			"block_ipv4":              v4PrefixCount(blk),
			"gaps":                    gaps,
			"unexplained":             set32ToCIDRStrings(unexplained),
			"no_ipverse_origin":       set32ToCIDRStrings(unobserved),
			"exact_parent_origin":     exactParent,
			"any_covering_origin":     anyCover,
			"global_provider_overlap": map[string]uint64{},
		}
		fragRows = append(fragRows, fragRow{block: blk, cidrs: len(parts), data: row, gaps: gaps, asn: asn})
	}
	sort.Slice(fragRows, func(i, j int) bool {
		if fragRows[i].cidrs != fragRows[j].cidrs {
			return fragRows[i].cidrs > fragRows[j].cidrs
		}
		return fragRows[i].block.String() < fragRows[j].block.String()
	})

	baseline, err := compactionStats(before, ipset.Set32{}, ruV6, priv)
	if err != nil {
		return nil, err
	}
	if baseline["dat_sha256"] != manifest.OutputSHA256 {
		return nil, fmt.Errorf("canonical baseline DAT cannot be reproduced")
	}

	checked := map[string]int{}
	var findings, countryOnly, protectedExamples []map[string]any
	finalV4 := before.ToCIDRs()
	exampleASNs := make(map[uint32]bool)
	for i := 0; i < len(fragRows) && i < opts.Limit; i++ {
		if !policyASNs[fragRows[i].asn] {
			exampleASNs[fragRows[i].asn] = true
		}
	}

	originASNs := make([]uint32, 0, len(byOrigin))
	for asn := range byOrigin {
		originASNs = append(originASNs, asn)
	}
	sort.Slice(originASNs, func(i, j int) bool { return originASNs[i] < originASNs[j] })

	for _, asn := range originASNs {
		if policyASNs[asn] {
			continue
		}
		observed, _ := ipset.FromPrefixes32(byOrigin[asn])
		isReg := regional[asn] != nil
		if isReg {
			checked["RIR regional"]++
		} else {
			checked["ipverse country only"]++
		}
		dns := observed.Intersect(witnessed)
		asnInfo := info[asn]
		if isReg {
			if !observed.Subtract(selected).IsEmpty() || !dns.IsEmpty() {
				return nil, fmt.Errorf("regional origin AS%d is not covered by the current resolver protection", asn)
			}
			if exampleASNs[asn] {
				protectedExamples = append(protectedExamples, map[string]any{
					"asn":                            asn,
					"country":                        asnInfo.Country,
					"rir_countries":                  asnInfo.RIRCountries,
					"holder":                         asnInfo.Holder,
					"handle":                         asnInfo.Handle,
					"current_ipv4_cidrs_intersected": touchingCIDRCount(observed, finalV4),
					"hard_ipv4":                      set32CountU64(observed.Intersect(unconditional)),
				})
			}
			continue
		}
		obsRow := map[string]any{
			"asn":                            asn,
			"country":                        asnInfo.Country,
			"rir_countries":                  asnInfo.RIRCountries,
			"holder":                         asnInfo.Holder,
			"handle":                         asnInfo.Handle,
			"raw_ipv4_routes":                len(byOrigin[asn]),
			"current_ipv4_cidrs_intersected": touchingCIDRCount(observed, finalV4),
			"observed_ipv4":                  set32CountU64(observed),
			"effective_resolver_ipv4":        set32CountU64(observed.Intersect(soft)),
			"resolver_preblock_witness_ipv4": set32CountU64(dns),
		}
		countryOnly = append(countryOnly, obsRow)
		if dns.IsEmpty() {
			continue
		}
		add := observed.Subtract(protected).Subtract(before)
		if !dns.Subtract(add).IsEmpty() {
			return nil, fmt.Errorf("DNS witness is not a subset of the simulated addition")
		}
		fullStats, err := compactionStats(before, add, ruV6, priv)
		if err != nil {
			return nil, err
		}
		dnsStats, err := compactionStats(before, dns, ruV6, priv)
		if err != nil {
			return nil, err
		}
		fRow := make(map[string]any, len(obsRow)+5)
		for k, v := range obsRow {
			fRow[k] = v
		}
		fRow["dns_only"] = dnsStats
		fRow["full_ipv4_model"] = fullStats
		fRow["dns_cidrs"] = set32ToCIDRStrings(dns)
		fRow["other_added_addresses"] = set32CountU64(add.Subtract(dns))
		fRow["full_addition_global_provider_overlap"] = map[string]uint64{}
		findings = append(findings, fRow)
	}

	causeSets := make(map[string]int)
	for _, r := range fragRows {
		if len(r.gaps) == 0 {
			causeSets["no_mask"]++
		} else {
			keys := make([]string, 0, len(r.gaps))
			for k := range r.gaps {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			causeSets[strings.Join(keys, ",")]++
		}
	}
	lim := opts.Limit
	if lim > len(fragRows) {
		lim = len(fragRows)
	}
	topFrags := make([]map[string]any, lim)
	for i := 0; i < lim; i++ {
		topFrags[i] = fragRows[i].data
	}
	if findings == nil {
		findings = []map[string]any{}
	}
	if protectedExamples == nil {
		protectedExamples = []map[string]any{}
	}
	if countryOnly == nil {
		countryOnly = []map[string]any{}
	}

	digests := make(map[string]string)
	for _, name := range []string{compactionDATName, compactionPolicyName, compactionRegionalName, compactionHardName, compactionEffectiveName, compactionBlockedProv} {
		h, _ := replay.SHA256FileHex(filepath.Join(opts.Snapshot, name))
		digests[name] = h
	}

	report := map[string]any{
		"baseline":             baseline,
		"candidates":           findings,
		"examined_nonpolicy":   checked,
		"protected_examples":   protectedExamples,
		"ipverse_country_only": countryOnly,
		"company_policy_asns":  len(policyASNs),
		"raw_fragment_blocks":  len(blocks),
		"single_origin_blocks": len(fragRows),
		"fragment_cause_sets":  causeSets,
		"fragments":            topFrags,
		"providers":            map[string]any{},
		"digests":              digests,
	}
	outBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	outBytes = append(outBytes, '\n')
	if stdout != nil {
		_, _ = stdout.Write(outBytes)
	}
	return report, nil
}
