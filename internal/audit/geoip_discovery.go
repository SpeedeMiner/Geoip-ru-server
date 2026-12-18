package audit

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// Supplementary country observations are not production inputs. The offline
// manifest pins exact local files; a digest is not proof of upstream authenticity.
const geoIPCSVCap = 128 << 20
const geoIPBulkCSVCap = 512 << 20

var errGeoIPCSV = errors.New("invalid country database CSV")
var geoIPCountries = []string{"RU", "BY", "KZ"}
var geoIPSources = []string{"dbip", "iplocate", "ipinfo", "maxmind"}

type geoIPRange struct {
	start, end netip.Addr
	country    string
}

func geoIPCountry(code string) (string, bool) {
	switch code {
	case "", "-", "--", "ZZ", "XX":
		return "UNKNOWN", true
	}
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", false
	}
	return code, true
}

// Validate the entire input, not just target rows. Conflicting overlapping
// country assignments cannot silently become evidence; same-country duplicates
// are harmless. Addresses remain in their original family.
func geoIPSpaces(rows []geoIPRange) (map[string]ipset.Space, error) {
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].start.Compare(rows[j].start) < 0
	})
	v4 := map[string][]ipset.Range32{}
	v6 := map[string][]ipset.Range128{}
	var prev geoIPRange
	var seen4, seen6 bool
	for _, row := range rows {
		if prev.start.IsValid() && prev.start.BitLen() == row.start.BitLen() && row.start.Compare(prev.end) <= 0 {
			if prev.country != row.country {
				return nil, errGeoIPCSV
			}
			if row.end.Compare(prev.end) > 0 {
				prev.end = row.end
			}
		} else {
			prev = row
		}
		if row.start.Is4() {
			seen4 = true
		} else {
			seen6 = true
		}
		switch row.country {
		case "RU", "BY", "KZ", "UNKNOWN":
			if row.start.Is4() {
				a, _ := ipset.Uint32FromAddr(row.start)
				b, _ := ipset.Uint32FromAddr(row.end)
				v4[row.country] = append(v4[row.country], ipset.Range32{Start: a, End: b})
			} else {
				a, _ := ipset.Uint128FromAddr(row.start)
				b, _ := ipset.Uint128FromAddr(row.end)
				v6[row.country] = append(v6[row.country], ipset.Range128{Start: a, End: b})
			}
		}
	}
	if !seen4 || !seen6 {
		return nil, errGeoIPCSV
	}
	out := map[string]ipset.Space{}
	for _, country := range []string{"RU", "BY", "KZ", "UNKNOWN"} {
		a, err := ipset.FromRanges32(v4[country])
		if err != nil {
			return nil, errGeoIPCSV
		}
		b, err := ipset.FromRanges128(v6[country])
		if err != nil {
			return nil, errGeoIPCSV
		}
		out[country] = ipset.Space{V4: a, V6: b}
	}
	return out, nil
}

// DB-IP Country Lite RFC4180 CSV has no header: inclusive start,end,country.
func parseDBIPCountry(raw []byte) (map[string]ipset.Space, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = 3
	var rows []geoIPRange
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rows) >= 4000000 {
			return nil, errGeoIPCSV
		}
		a, e1 := netip.ParseAddr(rec[0])
		b, e2 := netip.ParseAddr(rec[1])
		c, ok := geoIPCountry(rec[2])
		if e1 != nil || e2 != nil || !ok || a.Zone() != "" || b.Zone() != "" || a.BitLen() != b.BitLen() || a.Compare(b) > 0 {
			return nil, errGeoIPCSV
		}
		rows = append(rows, geoIPRange{a, b, c})
	}
	return geoIPSpaces(rows)
}

func geoIPColumns(raw []byte, names ...string) (*csv.Reader, []int, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	header, err := r.Read()
	if err != nil {
		return nil, nil, errGeoIPCSV
	}
	cols := map[string]int{}
	for i, name := range header {
		name = strings.TrimPrefix(name, "\ufeff")
		if _, exists := cols[name]; exists {
			return nil, nil, errGeoIPCSV
		}
		cols[name] = i
	}
	var indexes []int
	for _, name := range names {
		i, ok := cols[name]
		if !ok {
			return nil, nil, errGeoIPCSV
		}
		indexes = append(indexes, i)
	}
	return r, indexes, nil
}

// Only geoname_id (located country) is used, never registered or represented.
func parseMaxMindCountry(locations, ipv4, ipv6 []byte) (map[string]ipset.Space, error) {
	r, c, err := geoIPColumns(locations, "geoname_id", "locale_code", "country_iso_code")
	if err != nil {
		return nil, err
	}
	countries := map[string]string{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(countries) >= 100000 || rec[c[1]] != "en" {
			return nil, errGeoIPCSV
		}
		id := rec[c[0]]
		n, err := strconv.ParseUint(id, 10, 32)
		country, ok := geoIPCountry(rec[c[2]])
		if err != nil || n == 0 || !ok {
			return nil, errGeoIPCSV
		}
		if old, exists := countries[id]; exists && old != country {
			return nil, errGeoIPCSV
		}
		countries[id] = country
	}
	if len(countries) == 0 {
		return nil, errGeoIPCSV
	}
	var rows []geoIPRange
	for i, raw := range [][]byte{ipv4, ipv6} {
		r, c, err := geoIPColumns(raw, "network", "geoname_id", "registered_country_geoname_id", "represented_country_geoname_id")
		if err != nil {
			return nil, err
		}
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(rows) >= 4000000 {
				return nil, errGeoIPCSV
			}
			p, err := netip.ParsePrefix(rec[c[0]])
			if err != nil || p != p.Masked() || p.Addr().Is4() != (i == 0) || p.Addr().Is4In6() {
				return nil, errGeoIPCSV
			}
			id := rec[c[1]]
			if id != "" {
				n, err := strconv.ParseUint(id, 10, 32)
				if err != nil || n == 0 {
					return nil, errGeoIPCSV
				}
			}
			country := countries[id]
			if country == "" {
				country = "UNKNOWN"
			}
			a := p.Addr()
			var end netip.Addr
			if a.Is4() {
				v, _ := ipset.Uint32FromAddr(a)
				end = ipset.AddrFromUint32(v | (^uint32(0) >> p.Bits()))
			} else {
				v, _ := ipset.Uint128FromAddr(a)
				end = ipset.AddrFromUint128(v.BlockEnd(128 - p.Bits()))
			}
			rows = append(rows, geoIPRange{a, end, country})
		}
	}
	return geoIPSpaces(rows)
}

// Both open-license providers expose network and country_code. Vendor ASN
// fields are deliberately ignored: only the pinned BGP index establishes origin.
func parseNetworkCountry(raw []byte) (map[string]ipset.Space, error) {
	r, c, err := geoIPColumns(raw, "network", "country_code")
	if err != nil {
		return nil, err
	}
	var rows []geoIPRange
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rows) >= 8000000 {
			return nil, errGeoIPCSV
		}
		p, err := netip.ParsePrefix(rec[c[0]])
		if err != nil {
			a, e := netip.ParseAddr(rec[c[0]])
			if e != nil || a.Zone() != "" {
				return nil, errGeoIPCSV
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		country, ok := geoIPCountry(rec[c[1]])
		if !ok || p != p.Masked() || p.Addr().Is4In6() {
			return nil, errGeoIPCSV
		}
		a := p.Addr()
		var end netip.Addr
		if a.Is4() {
			v, _ := ipset.Uint32FromAddr(a)
			end = ipset.AddrFromUint32(v | (^uint32(0) >> p.Bits()))
		} else {
			v, _ := ipset.Uint128FromAddr(a)
			end = ipset.AddrFromUint128(v.BlockEnd(128 - p.Bits()))
		}
		rows = append(rows, geoIPRange{a, end, country})
	}
	return geoIPSpaces(rows)
}

func geoIPGzip(raw []byte, cap int64) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errGeoIPCSV
	}
	defer z.Close()
	data, err := io.ReadAll(io.LimitReader(z, cap+1))
	if err != nil || int64(len(data)) > cap {
		return nil, errGeoIPCSV
	}
	return data, nil
}

func geoIPZip(raw []byte) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, errGeoIPCSV
	}
	var csvFile *zip.File
	for _, f := range z.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".csv") {
			continue
		}
		if csvFile != nil || f.UncompressedSize64 > geoIPBulkCSVCap {
			return nil, errGeoIPCSV
		}
		csvFile = f
	}
	if csvFile == nil || !csvFile.Mode().IsRegular() {
		return nil, errGeoIPCSV
	}
	f, err := csvFile.Open()
	if err != nil {
		return nil, errGeoIPCSV
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, geoIPBulkCSVCap+1))
	if err != nil || len(data) > geoIPBulkCSVCap {
		return nil, errGeoIPCSV
	}
	return data, nil
}

type geoIPPin struct {
	AsOf              string            `json:"as_of"`
	ObservedAt        string            `json:"observed_at"`
	Files             map[string]string `json:"files"`
	Revision          string            `json:"revision,omitempty"`
	AcquisitionMillis *int64            `json:"acquisition_millis,omitempty"`
}

type geoIPSourceReport struct {
	Availability      string            `json:"availability"`
	Attribution       string            `json:"attribution"`
	Lineage           string            `json:"lineage"`
	AsOf              string            `json:"as_of,omitempty"`
	ObservedAt        string            `json:"observed_at,omitempty"`
	InputBytes        int               `json:"pinned_input_bytes,omitempty"`
	Digests           map[string]string `json:"sha256,omitempty"`
	ParseMillis       *int64            `json:"parse_millis,omitempty"`
	UnknownGeo        *discoveryCounts  `json:"unknown_country,omitempty"`
	Revision          string            `json:"revision,omitempty"`
	AcquisitionMillis *int64            `json:"acquisition_millis,omitempty"`
}

type geoIPDiscoveryReport struct {
	ReviewOnly           bool                              `json:"review_only"`
	ComparisonComplete   bool                              `json:"comparison_complete"`
	LegacyComplete       bool                              `json:"legacy_complete"`
	Inputs               map[string]geoIPSourceReport      `json:"inputs"`
	Countries            map[string]discoverySourceMetrics `json:"countries"`
	MarginalVsLegacy     map[string]discoveryCounts        `json:"marginal_vs_eight_legacy_slots"`
	CombinedEligible     *discoveryCounts                  `json:"combined_eligible_missing"`
	AcquisitionCost      string                            `json:"acquisition_cost"`
	LegacyObservedAt     string                            `json:"legacy_observed_at,omitempty"`
	ConfirmedGain        string                            `json:"confirmed_gain"`
	SnapshotAlignment    string                            `json:"snapshot_alignment"`
	LocalCandidateGroups map[string][]DiscoveryCandidate   `json:"local_candidate_groups,omitempty"`
	OriginAvailable4     bool                              `json:"ipv4_origin_available"`
	OriginAvailable6     bool                              `json:"ipv6_origin_available"`
	AdmissionOverlap     *discoveryCounts                  `json:"admission_overlap,omitempty"`
	EffectiveOverlap     *discoveryCounts                  `json:"effective_overlap,omitempty"`
	AvailableUnique      map[string]discoveryCounts        `json:"unique_vs_available_sources_only,omitempty"`
	KnownMaskResidual    map[string]discoveryCounts        `json:"residual_after_known_masks,omitempty"`
}

func loadGeoIPCountry(dir, name string, pin geoIPPin, now time.Time, private bool) (geoIPSourceReport, []DiscoveryObservation) {
	meta := geoIPSourceReport{Availability: "UNAVAILABLE"}
	files := []string{"dbip-country-lite.csv.gz"}
	if name == "maxmind" {
		meta.Attribution = "GeoLite Data by MaxMind (https://www.maxmind.com)"
		meta.Lineage = "UNRESOLVED_COMMERCIAL_LINEAGE"
		if !private {
			meta.Availability = "NOT_MEASURED"
			return meta, nil
		}
		files = []string{"GeoLite2-Country-Locations-en.csv", "GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-Blocks-IPv6.csv"}
	} else if name == "iplocate" {
		meta.Attribution = "IP address data powered by IPLocate.io (https://iplocate.io), CC BY-SA 4.0; country gap aggregates adapted from the source under CC BY-SA 4.0"
		meta.Lineage = "UNRESOLVED_COMMERCIAL_LINEAGE"
		files = []string{"ip-to-country.csv.zip"}
	} else if name == "ipinfo" {
		meta.Attribution = "IP address data powered by IPinfo (https://ipinfo.io), CC BY-SA 4.0; country gap aggregates adapted from the source under CC BY-SA 4.0"
		meta.Lineage = "UNRESOLVED_COMMERCIAL_LINEAGE"
		files = []string{"ipinfo_lite.csv.gz"}
	} else {
		meta.Attribution = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
		meta.Lineage = "DBIP_FAMILY_V2FLY_RELATION_UNRESOLVED_FOR_PIN"
	}
	if pin.Files == nil {
		return meta, nil
	}
	date, e1 := time.Parse("2006-01-02", pin.AsOf)
	observed, e2 := time.Parse(time.RFC3339, pin.ObservedAt)
	meta.Availability = "CORRUPT"
	if e1 != nil || e2 != nil || date.After(observed) || observed.After(now) || len(pin.Files) != len(files) {
		return meta, nil
	}
	if pin.AcquisitionMillis != nil && *pin.AcquisitionMillis < 0 || (name == "iplocate" && !discoveryCommit.MatchString(pin.Revision)) {
		return meta, nil
	}
	if ((name == "maxmind" || name == "iplocate" || name == "ipinfo") && now.Sub(date) > 30*24*time.Hour) ||
		(name == "dbip" && (date.Day() != 1 || now.Sub(date) > 45*24*time.Hour)) {
		meta.Availability = "STALE"
		return meta, nil
	}
	var raws [][]byte
	start := time.Now()
	for _, file := range files {
		raw, ok := discoveryPinnedBytes(filepath.Join(dir, file), pin.Files[file], geoIPCSVCap)
		if !ok {
			return meta, nil
		}
		meta.InputBytes += len(raw)
		raws = append(raws, raw)
	}
	var spaces map[string]ipset.Space
	var err error
	switch name {
	case "dbip", "ipinfo":
		var cap int64 = geoIPCSVCap
		if name == "ipinfo" {
			cap = geoIPBulkCSVCap
		}
		raw, e := geoIPGzip(raws[0], cap)
		if e != nil {
			return meta, nil
		}
		if name == "dbip" {
			spaces, err = parseDBIPCountry(raw)
		} else {
			spaces, err = parseNetworkCountry(raw)
		}
	case "iplocate":
		raw, e := geoIPZip(raws[0])
		if e != nil {
			return meta, nil
		}
		spaces, err = parseNetworkCountry(raw)
	case "maxmind":
		spaces, err = parseMaxMindCountry(raws[0], raws[1], raws[2])
	}
	if err != nil {
		return meta, nil
	}
	ms := time.Since(start).Milliseconds()
	unknown := discoveryCount(spaces["UNKNOWN"])
	meta.Digests = pin.Files
	if name == "iplocate" {
		meta.Revision = pin.Revision
	} else if name == "dbip" {
		meta.Revision = pin.AsOf[:7]
	}
	meta.AcquisitionMillis = pin.AcquisitionMillis
	meta.Availability, meta.AsOf, meta.ObservedAt, meta.ParseMillis, meta.UnknownGeo = "AVAILABLE", pin.AsOf, observed.UTC().Format(time.RFC3339), &ms, &unknown
	var obs []DiscoveryObservation
	for _, country := range geoIPCountries {
		obs = append(obs, DiscoveryObservation{Source: name + "-" + country, Scope: country, Revision: pin.AsOf, Lineage: meta.Lineage, Status: "AVAILABLE", ObservedAt: observed, NeedsReview: true, space: spaces[country]})
	}
	return meta, obs
}

func analyzeGeoIPDiscovery(dir, digest string, private bool, now time.Time, legacy []DiscoveryObservation, ru, privateSpace, hard ipset.Space, routes []discoveryRoute, available4, available6 bool, review discoveryReviewInputs) *geoIPDiscoveryReport {
	out := &geoIPDiscoveryReport{ReviewOnly: true, LegacyComplete: len(legacy) == len(positiveDiscoverySources), ComparisonComplete: true,
		Inputs: map[string]geoIPSourceReport{}, Countries: map[string]discoverySourceMetrics{}, MarginalVsLegacy: map[string]discoveryCounts{}, AcquisitionCost: "NOT_MEASURED", ConfirmedGain: "NOT_MEASURED", SnapshotAlignment: "NOT_ESTABLISHED"}
	var pins map[string]geoIPPin
	raw, ok := discoveryPinnedBytes(filepath.Join(dir, "geoip-inputs.json"), digest, 64<<10)
	valid := ok && json.Unmarshal(raw, &pins) == nil && pins != nil
	if !valid {
		pins = nil
	}
	var obs []DiscoveryObservation
	for _, name := range geoIPSources {
		meta, rows := loadGeoIPCountry(dir, name, pins[name], now, private)
		if !valid && (name != "maxmind" || private) {
			meta.Availability = "CORRUPT"
		}
		out.Inputs[name] = meta
		if meta.AcquisitionMillis != nil {
			out.AcquisitionCost = "PARTIAL_PER_SOURCE"
		}
		if meta.Availability != "AVAILABLE" {
			out.ComparisonComplete = false
			for _, c := range geoIPCountries {
				out.Countries[name+"-"+c] = discoverySourceMetrics{Availability: meta.Availability}
			}
		}
		obs = append(obs, rows...)
	}
	denied := ru.Union(privateSpace).Union(hard)
	var legacyUnion ipset.Space
	legacyEligible := map[string]ipset.Space{}
	for _, o := range legacy {
		if !o.ObservedAt.IsZero() {
			out.LegacyObservedAt = o.ObservedAt.UTC().Format(time.RFC3339)
		}
		if o.Status != "AVAILABLE" {
			out.LegacyComplete = false
			continue
		}
		s := o.space.Subtract(denied)
		legacyEligible[o.Source] = s
		legacyUnion = legacyUnion.Union(s)
	}
	out.ComparisonComplete = out.ComparisonComplete && out.LegacyComplete
	if len(obs) == 0 {
		return out
	}
	res := analyzePositiveDiscovery(obs, ru, privateSpace, hard, routes, available4, available6, review)
	out.CombinedEligible = res.CombinedMissing
	out.OriginAvailable4, out.OriginAvailable6 = available4, available6
	out.AdmissionOverlap, out.EffectiveOverlap = res.AdmissionOverlap, res.EffectiveOverlap
	knownMasks := review.admission
	if review.effective != nil {
		knownMasks = knownMasks.Union(*review.effective)
	}
	out.KnownMaskResidual = map[string]discoveryCounts{}
	out.AvailableUnique = map[string]discoveryCounts{}
	// Exact rows are local-only. Group by source-country, AF, observed origin
	// (MOAS and absent origin remain UNKNOWN); keep source-specific clipped scope.
	if private {
		out.LocalCandidateGroups = map[string][]DiscoveryCandidate{}
		for _, row := range res.Candidates {
			origin := "UNKNOWN"
			if len(row.Origins) == 1 && row.Origins[0] != 0 {
				origin = "AS" + strconv.FormatUint(uint64(row.Origins[0]), 10)
			}
			af := "IPv6"
			if row.Prefix.Addr().Is4() {
				af = "IPv4"
			}
			for source, prefixes := range row.Attribution {
				key := source + "/" + af + "/" + origin
				space, _ := ipset.FromPrefixes(prefixes)
				for _, prefix := range space.Subtract(knownMasks).ToCIDRs() {
					clipped := row
					clipped.Prefix = prefix
					clipped.Attribution = nil
					out.LocalCandidateGroups[key] = append(out.LocalCandidateGroups[key], clipped)
				}
			}
		}
	}
	for _, o := range obs {
		m := res.Sources[o.Source]
		eligible := o.space.Subtract(denied)
		for name, s := range legacyEligible {
			m.Overlaps[name] = discoveryCount(eligible.Intersect(s))
		}
		if out.LegacyComplete {
			out.MarginalVsLegacy[o.Source] = discoveryCount(eligible.Subtract(legacyUnion))
		}
		// Subset-only unique is an upper bound, never a complete comparison.
		out.KnownMaskResidual[o.Source] = discoveryCount(eligible.Subtract(knownMasks))
		others := legacyUnion
		for _, other := range obs {
			if other.Source != o.Source {
				others = others.Union(other.space.Subtract(denied))
			}
		}
		n := discoveryCount(eligible.Subtract(others))
		out.AvailableUnique[o.Source] = n
		m.Unique = nil
		if out.ComparisonComplete {
			m.Unique = &n
		}
		out.Countries[o.Source] = m
	}
	return out
}
