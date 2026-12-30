package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var (
	reportHex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reportUintRe        = regexp.MustCompile(`^[0-9]+$`)
	compactionCountries = map[string]bool{"RU": true, "BY": true, "KZ": true}
)

// Positive discovery is offline, read-only, and deliberately has no production,
// persistence, network, admission or HOLD entry point. Public JSON contains
// counts and ASN summaries. Exact observations remain transient.
type PositiveDiscoveryOptions struct {
	ReleaseDir, ReleaseManifestSHA256, DataDir    string
	RawDir, Provenance, ProvenanceSHA256          string
	ObservedAt                                    string
	RISDir, RISIPv4SHA256, RISIPv6SHA256          string
	RISObservedAt, EffectivePath, EffectiveSHA256 string
	ReviewEvidence, ReviewEvidenceSHA256          string

	GeoIPInputDir, GeoIPInputSHA256 string
	GeoIPPrivateReview              bool
}

type discoveryCounts struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

func discoveryCount(s ipset.Space) discoveryCounts {
	return discoveryCounts{s.V4.Count(), s.V6.Count()}
}

type discoverySourceMetrics struct {
	Availability          string                     `json:"availability"`
	Full                  *discoveryCounts           `json:"full,omitempty"`
	Existing              *discoveryCounts           `json:"existing,omitempty"`
	Missing               *discoveryCounts           `json:"missing,omitempty"`
	Private               *discoveryCounts           `json:"private_overlap,omitempty"`
	Hard                  *discoveryCounts           `json:"mandatory_overlap,omitempty"`
	Eligible              *discoveryCounts           `json:"eligible_discovery,omitempty"`
	Unique                *discoveryCounts           `json:"unique_missing,omitempty"`
	Overlaps              map[string]discoveryCounts `json:"eligible_overlap,omitempty"`
	Tier1                 *discoveryCounts           `json:"tier1,omitempty"`
	Tier3                 *discoveryCounts           `json:"tier3,omitempty"`
	PotentiallyAdmissible *discoveryCounts           `json:"potentially_admissible,omitempty"`
	Tier2                 *discoveryCounts           `json:"tier2,omitempty"`
	Unknown               *discoveryCounts           `json:"unknown,omitempty"`
	Rejected              *discoveryCounts           `json:"excluded_missing,omitempty"`
}

type PositiveDiscoveryReport struct {
	Schema                         string                            `json:"schema"`
	ReviewOnly                     bool                              `json:"review_only"`
	AutomaticAdmission             bool                              `json:"automatic_admission"`
	Complete                       bool                              `json:"source_set_complete"`
	AvailableSources               int                               `json:"available_sources"`
	Sources                        map[string]discoverySourceMetrics `json:"sources"`
	CombinedMissing                *discoveryCounts                  `json:"combined_eligible_missing"`
	ExcludedMissing                *discoveryCounts                  `json:"combined_excluded_missing"`
	Tier1                          *discoveryCounts                  `json:"tier1"`
	Tier3                          *discoveryCounts                  `json:"tier3"`
	AdmissionOverlap               *discoveryCounts                  `json:"admission_overlap"`
	EffectiveOverlap               *discoveryCounts                  `json:"effective_overlap"`
	PotentiallyAdmissible          *discoveryCounts                  `json:"potentially_admissible"`
	ReviewEvidenceStatus           string                            `json:"review_evidence_status"`
	GuardValue                     string                            `json:"guard_value"`
	MarginalProductionContribution string                            `json:"marginal_production_contribution"`
	ProductValue                   string                            `json:"product_value"`
	Tier2                          *discoveryCounts                  `json:"tier2"`
	Unknown                        *discoveryCounts                  `json:"unknown"`
	OriginAvailable4               bool                              `json:"ipv4_origin_available"`
	OriginAvailable6               bool                              `json:"ipv6_origin_available"`
	ConfirmedGain                  string                            `json:"confirmed_gain"`
	Tier1Status                    string                            `json:"tier1_status"`
	Tier3Status                    string                            `json:"tier3_status"`
	Cost                           string                            `json:"acquisition_cost"`

	AdditionalGeoIP *geoIPDiscoveryReport `json:"additional_geoip,omitempty"`
}

// DiscoveryObservation and DiscoveryCandidate are transient review data. The
// public report omits their exact intervals and provenance.
type DiscoveryObservation struct {
	Source, Revision, Digest, Lineage, Scope, Status string
	ObservedAt                                       time.Time
	NeedsReview                                      bool
	space                                            ipset.Space
}

type DiscoveryCandidate struct {
	Prefix, Route netip.Prefix
	Origins       []uint32
	Production    string
	Tier, Reason  string
	ROV           string
	NextReview    time.Time
	NeedsReview   bool
	// Exact intersection with each source, not a claim of independent support.
	Attribution map[string][]netip.Prefix
}

type PositiveDiscoveryResult struct {
	PrivateGeoIP *geoIPDiscoveryReport `json:"-"`
	PositiveDiscoveryReport
	Observations []DiscoveryObservation `json:"-"`
	Candidates   []DiscoveryCandidate   `json:"-"`
	ASNSummary   []DiscoveryASNSummary  `json:"asn_summary"`
}

type DiscoveryASNSummary struct {
	ASN        uint32          `json:"asn"`
	RIRCountry string          `json:"rir_country"`
	Uncovered  discoveryCounts `json:"uncovered"`
}

func summarizeDiscoveryASNs(rows []DiscoveryCandidate, countries map[uint32]map[string]bool) []DiscoveryASNSummary {
	spaces := map[uint32][]netip.Prefix{}
	for _, row := range rows {
		if len(row.Origins) == 1 && row.Origins[0] != 0 {
			spaces[row.Origins[0]] = append(spaces[row.Origins[0]], row.Prefix)
		}
	}
	type ranked struct {
		row   DiscoveryASNSummary
		count *big.Int
	}
	var rankedRows []ranked
	for asn, prefixes := range spaces {
		space, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			continue
		}
		country := "UNKNOWN"
		if len(countries[asn]) == 1 {
			for c := range countries[asn] {
				country = c
			}
		}
		v4, _ := new(big.Int).SetString(space.V4.Count(), 10)
		v6, _ := new(big.Int).SetString(space.V6.Count(), 10)
		rankedRows = append(rankedRows, ranked{DiscoveryASNSummary{asn, country, discoveryCount(space)}, new(big.Int).Add(v4, v6)})
	}
	sort.Slice(rankedRows, func(i, j int) bool {
		if cmp := rankedRows[i].count.Cmp(rankedRows[j].count); cmp != 0 {
			return cmp > 0
		}
		return rankedRows[i].row.ASN < rankedRows[j].row.ASN
	})
	out := make([]DiscoveryASNSummary, 0, len(rankedRows))
	for _, r := range rankedRows {
		out = append(out, r.row)
	}
	return out
}

func discoveryRIRCountries(rawDir, releaseDir string) map[uint32]map[string]bool {
	if countries, err := readDelegatedRegionalASNs(rawDir); err == nil {
		return countries
	}
	// The release also binds the RU ASN inventory. BY and KZ share an
	// inventory, so their individual country remains unknown without delegation data.
	raw, err := os.ReadFile(filepath.Join(releaseDir, "geoip_RU_v41_manifest.json"))
	if err != nil {
		return nil
	}
	var manifest struct {
		Shared struct {
			Inputs map[string]string `json:"input_sha256"`
		} `json:"shared_infra_admission"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return nil
	}
	path := filepath.Join(releaseDir, "geoip_RU_registered_asns.txt")
	asset, err := replay.DescribeAsset(path, replay.MaxAssetBytes)
	if err != nil || asset.SHA256 != manifest.Shared.Inputs["rir_ru_asns"] {
		return nil
	}
	asns, err := replay.ReadRIRASNFile(path, "RU", 0)
	if err != nil {
		return nil
	}
	countries := make(map[uint32]map[string]bool, len(asns))
	for asn := range asns {
		countries[asn] = map[string]bool{"RU": true}
	}
	return countries
}

var discoveryCommit = regexp.MustCompile("^[0-9a-f]{40}$")

// Never include caller paths, raw rows, URLs, or parser errors in public errors.
func discoveryPinnedBytes(path, digest string, cap int64) ([]byte, bool) {
	if !reportHex64Re.MatchString(digest) {
		return nil, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > cap {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || int64(len(raw)) != info.Size() || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return nil, false
	}
	return raw, true
}

type discoveryRoute struct {
	prefix  netip.Prefix
	origins []uint32
}

// Use the existing scoped BGP index TSV format. Missing or damaged family
// input is UNKNOWN; absence of a route is never evidence of foreign geography.
func readDiscoveryRoutes(path, sha string, family int) ([]discoveryRoute, bool) {
	data, ok := discoveryPinnedBytes(path, sha, replay.MaxAssetBytes)
	if !ok {
		return nil, false
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) == 0 || lines[0] != "cidr\tasn\tpeers" {
		return nil, false
	}
	byPrefix := map[netip.Prefix]map[uint32]bool{}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) != 3 || !reportUintRe.MatchString(f[2]) {
			return nil, false
		}
		p, err := bgpindex.ParseStrictPrefix(f[0])
		asn, aerr := strconv.ParseUint(f[1], 10, 32)
		if err != nil || aerr != nil || p.Bits() == 0 || p.Addr().BitLen() != family {
			return nil, false
		}
		if byPrefix[p] == nil {
			byPrefix[p] = map[uint32]bool{}
		}
		if strings.TrimLeft(f[2], "0") == "" {
			asn = 0 // zero peers cannot establish an observed origin
		}
		byPrefix[p][uint32(asn)] = true
	}
	routes := make([]discoveryRoute, 0, len(byPrefix))
	for p, origins := range byPrefix {
		row := discoveryRoute{prefix: p}
		for asn := range origins {
			row.origins = append(row.origins, asn)
		}
		sort.Slice(row.origins, func(i, j int) bool { return row.origins[i] < row.origins[j] })
		routes = append(routes, row)
	}
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i].prefix, routes[j].prefix
		if a.Bits() != b.Bits() {
			return a.Bits() > b.Bits()
		}
		return a.Addr().Compare(b.Addr()) < 0
	})
	return routes, true
}

// CIDR intersections are either containment or disjoint. Search the ordered,
// disjoint CIDRs rather than scanning the whole address set for every BGP row.
func discoveryClip(ordered []netip.Prefix, p netip.Prefix) []netip.Prefix {
	i := sort.Search(len(ordered), func(i int) bool { return ordered[i].Addr().Compare(p.Addr()) >= 0 })
	if i > 0 && ordered[i-1].Contains(p.Addr()) {
		return []netip.Prefix{p}
	}
	var out []netip.Prefix
	for ; i < len(ordered) && p.Contains(ordered[i].Addr()); i++ {
		q := ordered[i]
		if q.Bits() <= p.Bits() {
			return []netip.Prefix{p}
		}
		out = append(out, q)
	}
	return out
}

func discoveryCoverage(ru []netip.Prefix, p netip.Prefix) string {
	covered := discoveryClip(ru, p)
	if len(covered) == 0 {
		return "NONE"
	}
	if len(covered) == 1 && covered[0] == p {
		return "FULL"
	}
	return "PARTIAL"
}

// Partition by the most-specific observed route, never widen a clipped lead to
// its parent route or ASN. MOAS (including AS-SET/unknown origin 0) stays UNKNOWN.
// A BGP origin without independent locality evidence can only reach Tier 2.
func discoveryCandidates(eligible, ru ipset.Space, routes []discoveryRoute, bySource map[string]ipset.Space) ([]DiscoveryCandidate, ipset.Space) {
	var rows []DiscoveryCandidate
	var tier2Prefixes []netip.Prefix
	sourceCIDRs := map[string][]netip.Prefix{}
	for name, space := range bySource {
		sourceCIDRs[name] = space.ToCIDRs()
	}
	ruCIDRs := ru.ToCIDRs()
	add := func(p, route netip.Prefix, origins []uint32) {
		row := DiscoveryCandidate{Prefix: p, Route: route, Origins: origins, Production: "NONE", Tier: "UNKNOWN", Reason: "origin_not_observed", NeedsReview: true, Attribution: map[string][]netip.Prefix{}}
		if route.IsValid() {
			row.Production = discoveryCoverage(ruCIDRs, route)
			row.Reason = "ambiguous_origin"
			if len(origins) == 1 && origins[0] != 0 {
				row.Tier, row.Reason = "TIER_2", "independent_exact_locality_and_policy_review_required"
				tier2Prefixes = append(tier2Prefixes, p)
			}
		}
		for name, cidrs := range sourceCIDRs {
			if clipped := discoveryClip(cidrs, p); len(clipped) != 0 {
				row.Attribution[name] = clipped
			}
		}
		rows = append(rows, row)
	}
	remaining := eligible
	// Within a prefix length, canonical routes are disjoint. Remove matched
	// intervals once per depth so more-specific routes take precedence.
	for i := 0; i < len(routes) && !remaining.IsEmpty(); {
		j := i + 1
		for j < len(routes) && routes[j].prefix.Bits() == routes[i].prefix.Bits() {
			j++
		}
		cidrs := remaining.ToCIDRs()
		var matched []netip.Prefix
		for _, route := range routes[i:j] {
			for _, p := range discoveryClip(cidrs, route.prefix) {
				add(p, route.prefix, route.origins)
				matched = append(matched, p)
			}
		}
		space, _ := ipset.FromPrefixes(matched)
		remaining = remaining.Subtract(space)
		i = j
	}
	for _, p := range remaining.ToCIDRs() {
		add(p, netip.Prefix{}, nil)
	}
	tier2, _ := ipset.FromPrefixes(tier2Prefixes)
	return rows, tier2
}

func analyzePositiveDiscovery(obs []DiscoveryObservation, ru, private, hard ipset.Space, routes []discoveryRoute, available4, available6 bool, reviews ...discoveryReviewInputs) *PositiveDiscoveryResult {
	rep := &PositiveDiscoveryResult{
		PositiveDiscoveryReport: PositiveDiscoveryReport{
			Schema: "v42-positive-discovery-v1", ReviewOnly: true, Complete: len(obs) > 0,
			Sources: map[string]discoverySourceMetrics{}, OriginAvailable4: available4, OriginAvailable6: available6,
			ConfirmedGain: "NOT_MEASURED", Cost: "NOT_MEASURED", Tier1Status: "NOT_MEASURED", Tier3Status: "NOT_MEASURED",
			ReviewEvidenceStatus: "NOT_MEASURED", GuardValue: "NOT_MEASURED", MarginalProductionContribution: "NOT_MEASURED", ProductValue: "NOT_MEASURED",
		},
		Observations: obs,
	}
	var combined, excluded ipset.Space
	bySource := map[string]ipset.Space{}
	denied := private.Union(hard)
	ptr := func(s ipset.Space) *discoveryCounts {
		c := discoveryCount(s)
		return &c
	}
	for _, o := range obs {
		if o.Status != "AVAILABLE" {
			rep.Complete = false
			rep.Sources[o.Source] = discoverySourceMetrics{Availability: "UNKNOWN"}
			continue
		}
		rep.AvailableSources++
		missing := o.space.Subtract(ru)
		eligible := missing.Subtract(denied)
		rejected := missing.Intersect(denied)
		bySource[o.Source] = eligible
		combined = combined.Union(eligible)
		excluded = excluded.Union(rejected)
		rep.Sources[o.Source] = discoverySourceMetrics{
			Availability: "AVAILABLE", Full: ptr(o.space), Existing: ptr(o.space.Intersect(ru)),
			Missing: ptr(missing), Private: ptr(o.space.Intersect(private)), Hard: ptr(o.space.Intersect(hard)),
			Eligible: ptr(eligible), Rejected: ptr(rejected), Overlaps: map[string]discoveryCounts{},
		}
	}
	if rep.AvailableSources == 0 {
		return rep // no measured coverage, not a measured empty union
	}
	rep.CombinedMissing, rep.ExcludedMissing = ptr(combined), ptr(excluded)
	rows, tier2 := discoveryCandidates(combined, ru, routes, bySource)
	var tier1, tier3 ipset.Space
	var potential *ipset.Space
	if len(reviews) != 0 {
		review := reviews[0]
		rep.ReviewEvidenceStatus = review.status
		rep.AdmissionOverlap = ptr(combined.Intersect(review.admission))
		if review.effective != nil {
			rep.EffectiveOverlap = ptr(combined.Intersect(*review.effective))
			p := combined.Subtract(review.admission.Union(*review.effective))
			potential = &p
			rep.PotentiallyAdmissible = ptr(p)
		}
		rows = classifyDiscoveryRows(rows, review)
		tier2 = discoveryTierSpace(rows, "TIER_2")
		if review.status == "PARTIAL_REVIEW" {
			tier1, tier3 = discoveryTierSpace(rows, "TIER_1"), discoveryTierSpace(rows, "TIER_3")
			rep.Tier1, rep.Tier3 = ptr(tier1), ptr(tier3)
			rep.Tier1Status, rep.Tier3Status = review.status, review.status
		} else {
			rep.Tier1Status, rep.Tier3Status = review.status, review.status
		}
	}
	classified := tier1.Union(tier2).Union(tier3)
	rep.Candidates, rep.Tier2, rep.Unknown = rows, ptr(tier2), ptr(combined.Subtract(classified))
	for name, eligible := range bySource {
		metric := rep.Sources[name]
		var others ipset.Space
		for other, s := range bySource {
			if name == other {
				continue
			}
			others = others.Union(s)
			metric.Overlaps[other] = discoveryCount(eligible.Intersect(s))
		}
		metric.Unique = ptr(eligible.Subtract(others)) // incomplete when Complete=false
		metric.Tier2, metric.Unknown = ptr(eligible.Intersect(tier2)), ptr(eligible.Subtract(classified))
		if rep.Tier1 != nil {
			metric.Tier1, metric.Tier3 = ptr(eligible.Intersect(tier1)), ptr(eligible.Intersect(tier3))
		}
		if potential != nil {
			metric.PotentiallyAdmissible = ptr(eligible.Intersect(*potential))
		}
		rep.Sources[name] = metric
	}
	return rep
}

// BuildPositiveDiscovery requires independently pinned release and provenance
// hashes. Registry inputs must be restored from that same release; the existing
// production parsers verify their bindings. Only aggregate output is public.
func BuildPositiveDiscovery(opts PositiveDiscoveryOptions) (*PositiveDiscoveryResult, error) {
	if !reportHex64Re.MatchString(opts.ReleaseManifestSHA256) {
		return nil, fmt.Errorf("missing pinned release manifest digest")
	}
	observed, err := time.Parse(time.RFC3339, opts.ObservedAt)
	if err != nil || observed.IsZero() {
		return nil, fmt.Errorf("missing valid observation time")
	}
	prov, ok := discoveryPinnedBytes(opts.Provenance, opts.ProvenanceSHA256, 4<<20)
	if !ok {
		return nil, fmt.Errorf("invalid pinned Discovery provenance")
	}
	if !strings.HasPrefix(string(prov), "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n") {
		return nil, fmt.Errorf("invalid Discovery provenance schema")
	}
	manifest, err := replay.ParseAndValidateReleaseManifest(filepath.Join(opts.ReleaseDir, replay.ReleaseManifestName), opts.ReleaseManifestSHA256, false)
	if err != nil {
		return nil, fmt.Errorf("invalid pinned release manifest")
	}
	for _, name := range []string{"geoip_RU.dat", "geoip_RU_v41_manifest.json"} {
		want := manifest.Assets[name]
		got, err := replay.DescribeAsset(filepath.Join(opts.ReleaseDir, name), want.Bytes)
		if err != nil || want != got {
			return nil, fmt.Errorf("release asset binding failed")
		}
	}
	datSHA := manifest.Assets["geoip_RU.dat"].SHA256
	cats, sha, err := gate.ReadStrictDAT(filepath.Join(opts.ReleaseDir, "geoip_RU.dat"))
	if err != nil || sha != datSHA || cats["RU"].IsEmpty() || cats["PRIVATE"].IsEmpty() || !cats["RU"].Intersect(cats["PRIVATE"]).IsEmpty() {
		return nil, fmt.Errorf("invalid pinned RU/PRIVATE")
	}
	hard, admission, err := discoveryinput.ReadDiscoveryMasks(opts.ReleaseDir, opts.DataDir, datSHA)
	if err != nil || !cats["RU"].Intersect(hard).IsEmpty() {
		return nil, fmt.Errorf("invalid pinned mandatory masks")
	}
	// Core may omit the legacy hard sidecar. Use the same bounded
	// block evidence as ASN monitoring for discovery overlap accounting.
	var coreBlocks *ipset.Space
	if _, statErr := os.Stat(filepath.Join(opts.ReleaseDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt")); os.IsNotExist(statErr) {
		legacy := filepath.Join(opts.ReleaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt")
		blocks, err := discoveryinput.ReadDiscoveryBlockFeed(opts.ReleaseDir, opts.DataDir, legacy)
		if err != nil {
			return nil, fmt.Errorf("Core discovery blocks unavailable: %w", err)
		}
		if _, err := discoveryinput.DiscoveryBlockDigest(legacy, blocks); err != nil {
			return nil, err
		}
		coreBlocks = &blocks
		hard = hard.Union(blocks)
	} else if statErr != nil {
		return nil, statErr
	}
	var obs []DiscoveryObservation
	v4, ok4 := readDiscoveryRoutes(filepath.Join(opts.RISDir, "ris_routes_v4.tsv"), opts.RISIPv4SHA256, 32)
	v6, ok6 := readDiscoveryRoutes(filepath.Join(opts.RISDir, "ris_routes_v6.tsv"), opts.RISIPv6SHA256, 128)
	if !discoveryOriginFresh(opts.RISObservedAt, observed) {
		v4, v6, ok4, ok6 = nil, nil, false, false
	}
	routes := append(v4, v6...)
	sort.Slice(routes, func(i, j int) bool { return routes[i].prefix.Bits() > routes[j].prefix.Bits() })
	review := readDiscoveryReview(opts, observed.UTC(), admission)
	if coreBlocks != nil && opts.EffectivePath == "" && opts.ReviewEvidence == "" && opts.ReviewEvidenceSHA256 == "" {
		review.effective = coreBlocks
	}
	result := analyzePositiveDiscovery(obs, cats["RU"], cats["PRIVATE"], hard, routes, ok4, ok6, review)
	countries := discoveryRIRCountries(opts.RawDir, opts.ReleaseDir)
	result.ASNSummary = summarizeDiscoveryASNs(result.Candidates, countries)
	if opts.GeoIPInputDir != "" {
		now := time.Now().UTC()
		if !discoveryOriginFresh(opts.RISObservedAt, now) {
			routes, ok4, ok6 = nil, false, false
		}
		review := readDiscoveryReview(opts, now, admission)
		if coreBlocks != nil && opts.EffectivePath == "" && opts.ReviewEvidence == "" && opts.ReviewEvidenceSHA256 == "" {
			review.effective = coreBlocks
		}
		result.AdditionalGeoIP = analyzeGeoIPDiscovery(opts.GeoIPInputDir, opts.GeoIPInputSHA256, false, now, cats["RU"], cats["PRIVATE"], hard, routes, ok4, ok6, review)
		countryReport := result.AdditionalGeoIP
		if analysis := countryReport.Analysis; analysis != nil {
			result.PositiveDiscoveryReport = analysis.PositiveDiscoveryReport
			result.AdditionalGeoIP = countryReport
			result.Candidates = analysis.Candidates
		}
		result.Complete = result.AdditionalGeoIP.ComparisonComplete
		result.AvailableSources = 0
		for _, source := range result.AdditionalGeoIP.Inputs {
			if source.Availability == "AVAILABLE" {
				result.AvailableSources++
			}
		}
		result.Sources = result.AdditionalGeoIP.Countries
		result.CombinedMissing = result.AdditionalGeoIP.CombinedEligible
		result.ASNSummary = summarizeDiscoveryASNs(result.Candidates, countries)
		if opts.GeoIPPrivateReview {
			result.PrivateGeoIP = analyzeGeoIPDiscovery(opts.GeoIPInputDir, opts.GeoIPInputSHA256, true, now, cats["RU"], cats["PRIVATE"], hard, routes, ok4, ok6, review)
		}
	}
	return result, nil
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
