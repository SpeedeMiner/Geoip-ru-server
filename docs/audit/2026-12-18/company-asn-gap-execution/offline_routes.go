// Offline audit of the #221 cohort using release-bound RIS, RIR and DAT bytes.
// This program never updates research state or production files.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
func require(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func digest(raw []byte) string                  { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func space(prefixes []netip.Prefix) ipset.Space { return must(ipset.FromPrefixes(prefixes)) }
func counts(s ipset.Space) map[string]string {
	return map[string]string{"ipv4": s.V4.Count(), "ipv6": s.V6.Count()}
}
func keys(m map[uint32]bool) []uint32 {
	out := make([]uint32, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
func unpack(raw []byte) map[string][]byte {
	z := must(gzip.NewReader(bytes.NewReader(raw)))
	defer z.Close()
	t := tar.NewReader(z)
	out := map[string][]byte{}
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		require(h.Typeflag == tar.TypeReg && h.Size >= 0 && h.Size <= 32<<20 && out[h.Name] == nil, "unexpected archive member")
		out[h.Name] = must(io.ReadAll(io.LimitReader(t, h.Size+1)))
		require(int64(len(out[h.Name])) == h.Size, "truncated archive")
	}
	return out
}
func scanRIS(raw []byte, visit func(string, netip.Prefix, int)) int {
	z := must(gzip.NewReader(bytes.NewReader(raw)))
	defer z.Close()
	s := bufio.NewScanner(io.LimitReader(z, bgpindex.RISMaxExpandedBytes+1))
	s.Buffer(make([]byte, 65536), 1<<20)
	rows := 0
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "%") {
			continue
		}
		f := strings.Fields(line)
		require(len(f) == 3, "malformed RIS row")
		p := must(bgpindex.ParseStrictPrefix(f[1]))
		n := must(strconv.Atoi(f[2]))
		rows++
		require(rows <= bgpindex.RISMaxRecords && n >= 0, "RIS budget/count")
		if p.Bits() != 0 && !p.Addr().Is4In6() {
			visit(strings.TrimPrefix(f[0], "AS"), p, n)
		}
	}
	if s.Err() != nil {
		panic(s.Err())
	}
	return rows
}
func main() {
	release := flag.String("release-dir", "", "release inputs and archives")
	data := flag.String("data-dir", ".github/data", "release-bound policy snapshot")
	input := flag.String("candidates", "docs/audit/2026-12-18/company-asn-gap-candidates.tsv", "candidate inventory")
	statePath := flag.String("state", "", "research state checkpoint")
	previousDir := flag.String("previous-release-dir", "", "previous release manifest and RIS archive")
	rpkiSHA := flag.String("rpki-sha256", "", "expected public VRP export digest")
	out := flag.String("out", "", "output directory")
	asOfRaw := flag.String("as-of", "2026-12-18T11:01:32Z", "VRP observation time")
	flag.Parse()
	require(*release != "" && *out != "" && len(*rpkiSHA) == 64, "release-dir, out and rpki-sha256 required")
	asOf := must(time.Parse(time.RFC3339, *asOfRaw))
	require(os.MkdirAll(*out, 0755) == nil, "output directory")
	manifest := must(replay.ParseAndValidateReleaseManifest(filepath.Join(*release, replay.ReleaseManifestName), "", false))
	asset := func(name string) []byte {
		raw := must(os.ReadFile(filepath.Join(*release, name)))
		want := manifest.Assets[name]
		require(int64(len(raw)) == want.Bytes && digest(raw) == want.SHA256, "release asset hash/size mismatch: "+name)
		return raw
	}
	_ = asset("geoip_RU.dat")
	cats, datSHA, err := gate.ReadStrictDAT(filepath.Join(*release, "geoip_RU.dat"))
	if err != nil {
		panic(err)
	}
	require(datSHA == manifest.Assets["geoip_RU.dat"].SHA256, "DAT not bound")
	_ = asset("geoip_RU_v41_manifest.json")
	mandatory, admission, err := gate.ReadASNResearchMasks(filepath.Join(*release, "geoip_RU_v41_manifest.json"), datSHA, filepath.Join(*release, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"), filepath.Join(*data, "v41-telegram-official-cidrs.txt"), filepath.Join(*data, "v41-regional-admission-exclusions.tsv"), filepath.Join(*data, "v41-reviewed-ipv6-admission-exclusions.tsv"))
	if err != nil {
		panic(err)
	}
	effectiveFile := filepath.Join(*release, "geoip_RU_v41_blocked_ip_exclusions.txt")
	effectiveRaw := must(os.ReadFile(effectiveFile))
	check := strings.Fields(string(must(os.ReadFile(effectiveFile + ".sha256sum"))))
	require(len(check) == 2 && check[0] == digest(effectiveRaw), "effective exclusion digest mismatch")
	eff, _, invalid, err := replay.ReadBlockedFeed(effectiveFile)
	if err != nil {
		panic(err)
	}
	require(invalid == 0 && len(eff) > 0, "bad effective exclusions")
	effective := space(eff)
	guard := must(replay.LoadGlobalGuardASNs(filepath.Join(*data, "v41-global-infrastructure-asns.tsv")))
	registry := must(replay.ReadCompanyASNRegistry(filepath.Join(*data, "geoip_RU_company_asns.tsv"), nil, 1))
	priorityMonitor := map[uint32]bool{}
	for _, line := range strings.Split(string(must(os.ReadFile(filepath.Join(*data, "v41-priority-asns.txt")))), "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(fields) == 0 {
			continue
		}
		require(len(fields) == 1, "priority registry row")
		priorityMonitor[must(bgpindex.ParseASNToken(fields[0]))] = true
	}
	reader := csv.NewReader(bytes.NewReader(must(os.ReadFile(*input))))
	reader.Comma = '\t'
	records := must(reader.ReadAll())
	require(strings.Join(records[0], "\t") == "ASN\tCOUNTRY\tPROPOSED_CLASS\tLOCAL_CLOUD_CANDIDATE\tREVIEW_STATUS", "candidate header")
	cohort := map[uint32]bool{}
	for _, r := range records[1:] {
		asn := must(bgpindex.ParseASNToken(r[0]))
		require(!cohort[asn], "duplicate candidate")
		cohort[asn] = true
	}
	require(len(cohort) == 260, "unexpected cohort size")
	routes := map[uint32]map[netip.Prefix]int{}
	live := map[uint32]map[netip.Prefix]bool{}
	exact := map[netip.Prefix]map[string]int{}
	var corpPrefixes, guardPrefixes []netip.Prefix
	ris := unpack(asset("v41-riswhois-inputs.tar.gz"))
	type risArchiveManifest struct {
		Sources map[string]struct {
			SHA256    string `json:"sha256"`
			Bytes     int    `json:"bytes"`
			FetchedAt string `json:"fetched_at"`
			Counts    struct {
				Rows int `json:"rows"`
			} `json:"counts"`
		} `json:"sources"`
	}
	var risManifest risArchiveManifest
	require(json.Unmarshal(ris["riswhois-manifest.json"], &risManifest) == nil, "RIS manifest")
	for _, family := range []string{"4", "6"} {
		raw := ris["riswhoisdump.IPv"+family+".gz"]
		meta := risManifest.Sources[family]
		require(len(raw) == meta.Bytes && digest(raw) == meta.SHA256, "RIS member unbound")
		n := scanRIS(raw, func(origin string, p netip.Prefix, peers int) {
			a, err := strconv.ParseUint(origin, 10, 32)
			if err != nil {
				return
			}
			asn := uint32(a)
			if _, ok := registry[asn]; ok {
				corpPrefixes = append(corpPrefixes, p)
			}
			if guard[asn] {
				guardPrefixes = append(guardPrefixes, p)
			}
			if !cohort[asn] {
				return
			}
			if routes[asn] == nil {
				routes[asn] = map[netip.Prefix]int{}
			}
			if previous, ok := routes[asn][p]; !ok || peers > previous {
				routes[asn][p] = peers
			}
			exact[p] = nil
		})
		require(n == meta.Counts.Rows, "RIS row count mismatch")
	}
	priorRoutes := map[uint32]map[netip.Prefix]bool{}
	previousRISDigest := ""
	if *previousDir != "" {
		pm := must(replay.ParseAndValidateReleaseManifest(filepath.Join(*previousDir, replay.ReleaseManifestName), "", false))
		raw := must(os.ReadFile(filepath.Join(*previousDir, "v41-riswhois-inputs.tar.gz")))
		previousRISDigest = pm.Assets["v41-riswhois-inputs.tar.gz"].SHA256
		require(digest(raw) == previousRISDigest && int64(len(raw)) == pm.Assets["v41-riswhois-inputs.tar.gz"].Bytes, "previous RIS archive not bound")
		archive := unpack(raw)
		var previousMeta risArchiveManifest
		require(json.Unmarshal(archive["riswhois-manifest.json"], &previousMeta) == nil, "previous RIS manifest")
		for _, family := range []string{"4", "6"} {
			member := archive["riswhoisdump.IPv"+family+".gz"]
			meta := previousMeta.Sources[family]
			require(len(member) == meta.Bytes && digest(member) == meta.SHA256, "previous RIS member not bound")
			n := scanRIS(member, func(origin string, p netip.Prefix, peers int) {
				a, err := strconv.ParseUint(origin, 10, 32)
				if err != nil || !cohort[uint32(a)] {
					return
				}
				asn := uint32(a)
				if priorRoutes[asn] == nil {
					priorRoutes[asn] = map[netip.Prefix]bool{}
				}
				priorRoutes[asn][p] = true
			})
			require(n == meta.Counts.Rows, "previous RIS rows mismatch")
		}
	}
	var stateRaw []byte
	if *statePath != "" {
		stateRaw = must(os.ReadFile(*statePath))
		var state struct {
			Candidates map[string]struct {
				Evidence json.RawMessage `json:"research_evidence"`
			} `json:"candidates"`
		}
		require(json.Unmarshal(stateRaw, &state) == nil, "invalid state JSON")
		for asn := range cohort {
			var evidence struct {
				IPv4    []string `json:"ipv4_prefixes"`
				IPv6    []string `json:"ipv6_prefixes"`
				Sources []string `json:"sources"`
			}
			raw := state.Candidates[fmt.Sprint(asn)].Evidence
			if len(raw) == 0 || string(raw) == "null" {
				continue
			}
			require(json.Unmarshal(raw, &evidence) == nil, "invalid candidate evidence")
			observed := false
			for _, source := range evidence.Sources {
				observed = observed || source == "ripestat:announced-prefixes"
			}
			if !observed {
				continue
			}
			live[asn] = map[netip.Prefix]bool{}
			for _, prefix := range append(evidence.IPv4, evidence.IPv6...) {
				p := must(bgpindex.ParseStrictPrefix(prefix))
				live[asn][p] = true
				exact[p] = nil
			}
		}
	}
	for _, family := range []string{"4", "6"} {
		scanRIS(ris["riswhoisdump.IPv"+family+".gz"], func(origin string, p netip.Prefix, peers int) {
			origins, ok := exact[p]
			if !ok {
				return
			}
			if origins == nil {
				origins = map[string]int{}
				exact[p] = origins
			}
			if previous, ok := origins[origin]; !ok || peers > previous {
				origins[origin] = peers
			}
		})
	}
	ancestors := map[netip.Prefix]bool{}
	for p := range exact {
		for i := 0; i <= p.Bits(); i++ {
			ancestors[netip.PrefixFrom(p.Addr(), i).Masked()] = true
		}
	}
	rpkiRaw := must(os.ReadFile(filepath.Join(*release, "rpki.json")))
	require(digest(rpkiRaw) == *rpkiSHA, "VRP digest mismatch")
	var export struct {
		Metadata struct {
			Buildtime        string `json:"buildtime"`
			UniqueVRPs       int    `json:"uniquevrps"`
			NonfunctionalCAs int    `json:"nonfunctionalcas"`
			FailedROAs       int    `json:"failedroas"`
			FailedManifests  int    `json:"failedmanifests"`
		} `json:"metadata"`
		ROAs []struct {
			Prefix    netip.Prefix `json:"prefix"`
			ASN       uint32       `json:"asn"`
			MaxLength int          `json:"maxLength"`
			Expires   int64        `json:"expires"`
		} `json:"roas"`
	}
	require(json.Unmarshal(rpkiRaw, &export) == nil, "invalid VRP export")
	built := must(time.Parse(time.RFC3339, export.Metadata.Buildtime))
	require(!built.After(asOf) && asOf.Sub(built) <= 24*time.Hour && len(export.ROAs) == export.Metadata.UniqueVRPs, "stale or incomplete VRP export")
	vrp := map[netip.Prefix][]maint.DiscoveryVRP{}
	for _, r := range export.ROAs {
		require(r.Prefix.IsValid() && r.Prefix == r.Prefix.Masked() && r.MaxLength >= r.Prefix.Bits() && r.MaxLength <= r.Prefix.Addr().BitLen(), "invalid VRP")
		if ancestors[r.Prefix] && r.Expires > asOf.Unix() {
			vrp[r.Prefix] = append(vrp[r.Prefix], maint.DiscoveryVRP{Prefix: r.Prefix, ASN: r.ASN, MaxLength: r.MaxLength})
		}
	}
	covering := func(p netip.Prefix) []maint.DiscoveryVRP {
		v := []maint.DiscoveryVRP{}
		for i := 0; i <= p.Bits(); i++ {
			v = append(v, vrp[netip.PrefixFrom(p.Addr(), i).Masked()]...)
		}
		return v
	}
	// Delegated country data measures registered assignment, not service locality.
	rir := unpack(asset("v41-registry-inputs.tar.gz"))
	var regManifest struct {
		Files map[string]struct {
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
		} `json:"files"`
	}
	require(json.Unmarshal(rir["registry-inputs.json"], &regManifest) == nil, "RIR manifest")
	registration := map[uint32][]map[string]string{}
	countryV4 := map[string][]ipset.Range32{}
	countryV6 := map[string][]netip.Prefix{}
	names := make([]string, 0, len(regManifest.Files))
	for name := range regManifest.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		meta := regManifest.Files[name]
		raw := rir[name]
		require(len(raw) == meta.Size && digest(raw) == meta.SHA256, "RIR source unbound")
		if !strings.HasPrefix(name, "delegated-") {
			continue
		}
		s := bufio.NewScanner(bytes.NewReader(raw))
		for s.Scan() {
			f := strings.Split(s.Text(), "|")
			if len(f) < 7 || len(f[1]) != 2 || (f[6] != "allocated" && f[6] != "assigned") {
				continue
			}
			if f[2] == "asn" {
				start := must(strconv.ParseUint(f[3], 10, 32))
				size := must(strconv.ParseUint(f[4], 10, 64))
				for asn := range cohort {
					if uint64(asn) >= start && uint64(asn)-start < size {
						registration[asn] = append(registration[asn], map[string]string{"rir": f[0], "country": f[1], "date": f[5], "status": f[6]})
					}
				}
			} else if f[2] == "ipv4" {
				a := must(netip.ParseAddr(f[3])).As4()
				start := binary.BigEndian.Uint32(a[:])
				size := must(strconv.ParseUint(f[4], 10, 64))
				require(size > 0 && uint64(start)+size-1 <= 0xffffffff, "invalid RIR range")
				countryV4[f[1]] = append(countryV4[f[1]], ipset.Range32{Start: start, End: uint32(uint64(start) + size - 1)})
			} else if f[2] == "ipv6" {
				p := must(bgpindex.ParseStrictPrefix(f[3] + "/" + f[4]))
				countryV6[f[1]] = append(countryV6[f[1]], p)
			}
		}
		if s.Err() != nil {
			panic(s.Err())
		}
	}
	countries := map[string]ipset.Space{}
	for k, v := range countryV4 {
		countries[k] = ipset.Space{V4: must(ipset.FromRanges32(v))}
	}
	for k, v := range countryV6 {
		c := countries[k]
		c.V6 = space(v).V6
		countries[k] = c
	}
	transfers := map[uint32][]map[string]string{}
	transferDigests := map[string]string{}
	for _, name := range []string{"ripe-asn-transfers.json", "ripe-asn-incoming.json", "ripe-asn-outgoing.json"} {
		raw := must(os.ReadFile(filepath.Join(*release, name)))
		transferDigests[name] = digest(raw)
		var table struct {
			Transfers []map[string]string `json:"transfers"`
		}
		require(json.Unmarshal(raw, &table) == nil && len(table.Transfers) > 0, "invalid RIPE transfer list")
		for _, record := range table.Transfers {
			asn, err := bgpindex.ParseASNToken(record["asn"])
			if err == nil && cohort[asn] {
				record["source_file"] = name
				transfers[asn] = append(transfers[asn], record)
			}
		}
	}
	corp, guardSpace := space(corpPrefixes), space(guardPrefixes)
	protected := cats["PRIVATE"].Union(mandatory).Union(admission).Union(effective).Union(guardSpace)
	candidateSpaces := map[uint32]ipset.Space{}
	for asn := range cohort {
		ps := []netip.Prefix{}
		for p := range routes[asn] {
			ps = append(ps, p)
		}
		for p := range live[asn] {
			ps = append(ps, p)
		}
		candidateSpaces[asn] = space(ps)
	}
	routeFile := must(os.Create(filepath.Join(*out, "route-observations.tsv")))
	writer := csv.NewWriter(routeFile)
	writer.Comma = '\t'
	require(writer.Write([]string{"asn", "prefix", "live_ripestat", "ris_peers", "ris_exact_origins_peers_json", "covering_vrps_json", "rov_in_public_export", "registered_countries_json"}) == nil, "route header")
	rows := []map[string]any{}
	var gapUnion, potentialUnion, livePotentialUnion, risStrongPotentialUnion ipset.Space
	for _, asn := range keys(cohort) {
		pSet := map[netip.Prefix]bool{}
		for p := range routes[asn] {
			pSet[p] = true
		}
		for p := range live[asn] {
			pSet[p] = true
		}
		ps := make([]netip.Prefix, 0, len(pSet))
		for p := range pSet {
			ps = append(ps, p)
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
		countryCounts := map[string]map[string]string{}
		announced := candidateSpaces[asn]
		for c, mask := range countries {
			overlap := announced.Intersect(mask)
			if !overlap.IsEmpty() {
				countryCounts[c] = counts(overlap)
			}
		}
		moas, weak, liveOnly, risOnly := 0, 0, 0, 0
		var risPrefixes, risStrongPrefixes, livePrefixes, addedRoutes, removedRoutes []netip.Prefix
		for p, peers := range routes[asn] {
			risPrefixes = append(risPrefixes, p)
			if peers >= 5 {
				risStrongPrefixes = append(risStrongPrefixes, p)
			}
			if *previousDir != "" && !priorRoutes[asn][p] {
				addedRoutes = append(addedRoutes, p)
			}
		}
		for p := range priorRoutes[asn] {
			if _, seen := routes[asn][p]; !seen {
				removedRoutes = append(removedRoutes, p)
			}
		}
		for p := range live[asn] {
			livePrefixes = append(livePrefixes, p)
		}
		risSpace, liveSpace, risStrongSpace := space(risPrefixes), space(livePrefixes), space(risStrongPrefixes)
		sort.Slice(addedRoutes, func(i, j int) bool { return addedRoutes[i].String() < addedRoutes[j].String() })
		sort.Slice(removedRoutes, func(i, j int) bool { return removedRoutes[i].String() < removedRoutes[j].String() })
		rovCounts := map[string]int{}
		for _, p := range ps {
			origins := exact[p]
			peer, seen := routes[asn][p]
			if seen && peer < 5 {
				weak++
			}
			if !seen && live[asn][p] {
				liveOnly++
			}
			if seen && !live[asn][p] {
				risOnly++
			}
			if len(origins) > 1 {
				moas++
			}
			v := covering(p)
			rov := maint.DiscoveryROVStatus(p, asn, maint.DiscoveryPrefixROV{Status: "AVAILABLE", ObservedAt: built.Format(time.RFC3339), Digest: *rpkiSHA, Export: "PUBLIC", Complete: true, Route: p, Origin: asn, VRPs: v}, asOf)
			rovCounts[rov]++
			registered := map[string]map[string]string{}
			one := space([]netip.Prefix{p})
			for c := range countryCounts {
				if overlap := one.Intersect(countries[c]); !overlap.IsEmpty() {
					registered[c] = counts(overlap)
				}
			}
			require(writer.Write([]string{fmt.Sprint(asn), p.String(), fmt.Sprint(live[asn][p]), strconv.Itoa(peer), string(must(json.Marshal(origins))), string(must(json.Marshal(v))), rov, string(must(json.Marshal(registered)))}) == nil, "route output")
		}
		missing := announced.Subtract(cats["RU"])
		potential := missing.Subtract(protected)
		livePotential := liveSpace.Subtract(cats["RU"]).Subtract(protected)
		risStrongPotential := risStrongSpace.Subtract(cats["RU"]).Subtract(protected)
		livePotentialUnion = livePotentialUnion.Union(livePotential)
		risStrongPotentialUnion = risStrongPotentialUnion.Union(risStrongPotential)
		potentialCountries := map[string]map[string]string{}
		for c := range countryCounts {
			if overlap := potential.Intersect(countries[c]); !overlap.IsEmpty() {
				potentialCountries[c] = counts(overlap)
			}
		}
		others := ipset.Space{}
		for other, s := range candidateSpaces {
			if other != asn {
				others = others.Union(announced.Intersect(s))
			}
		}
		gapUnion = gapUnion.Union(missing)
		potentialUnion = potentialUnion.Union(potential)
		rows = append(rows, map[string]any{
			"asn":                                asn,
			"ris_routes":                         len(routes[asn]),
			"ripestat_routes":                    len(live[asn]),
			"ripestat_available":                 live[asn] != nil,
			"ris_only_routes":                    risOnly,
			"ripestat_only_routes":               liveOnly,
			"ris_prior_routes":                   len(priorRoutes[asn]),
			"ris_added_since_prior":              addedRoutes,
			"ris_removed_since_prior":            removedRoutes,
			"ris_exact_multiple_origin_routes":   moas,
			"ris_low_visibility_routes":          weak,
			"rov_export_counts":                  rovCounts,
			"rir_asn_registration_records":       registration[asn],
			"ripe_published_transfers":           transfers[asn],
			"rir_registered_countries":           countryCounts,
			"announced":                          counts(announced),
			"ris_announced":                      counts(risSpace),
			"ris_strong_announced":               counts(risStrongSpace),
			"ris_strong_uncovered_after_masks":   counts(risStrongPotential),
			"ripestat_uncovered_after_masks":     counts(livePotential),
			"ris_uncovered":                      counts(risSpace.Subtract(cats["RU"])),
			"ripestat_announced":                 counts(liveSpace),
			"ripestat_uncovered":                 counts(liveSpace.Subtract(cats["RU"])),
			"direct_covered":                     counts(announced.Intersect(cats["RU"])),
			"uncovered":                          counts(missing),
			"uncovered_cidrs":                    missing.ToCIDRs(),
			"private_overlap":                    counts(announced.Intersect(cats["PRIVATE"])),
			"mandatory_overlap":                  counts(announced.Intersect(mandatory)),
			"effective_overlap":                  counts(announced.Intersect(effective)),
			"admission_overlap":                  counts(announced.Intersect(admission)),
			"guard_asn":                          guard[asn],
			"existing_priority_monitor":          priorityMonitor[asn],
			"guard_route_overlap":                counts(announced.Intersect(guardSpace)),
			"production_corporate_route_overlap": counts(announced.Intersect(corp)),
			"other_candidate_overlap":            counts(others),
			"potential_after_masks":              counts(potential),
			"potential_after_masks_cidrs":        potential.ToCIDRs(),
			"potential_unique_to_asn":            counts(potential.Subtract(others)),
			"potential_registered_countries":     potentialCountries,
		})
	}
	writer.Flush()
	if writer.Error() != nil {
		panic(writer.Error())
	}
	if routeFile.Close() != nil {
		panic("close route report")
	}
	result := map[string]any{
		"schema":                              "company-asn-gap-offline-review-v1",
		"release_dat_sha256":                  datSHA,
		"ris_archive_sha256":                  manifest.Assets["v41-riswhois-inputs.tar.gz"].SHA256,
		"previous_ris_archive_sha256":         previousRISDigest,
		"rir_archive_sha256":                  manifest.Assets["v41-registry-inputs.tar.gz"].SHA256,
		"transfer_source_sha256":              transferDigests,
		"rpki_sha256":                         *rpkiSHA,
		"rpki_metadata":                       export.Metadata,
		"as_of":                               asOfRaw,
		"cohort_size":                         len(cohort),
		"candidate_announced_uncovered_union": counts(gapUnion),
		"candidate_ripestat_uncovered_after_masks_union":   counts(livePotentialUnion),
		"candidate_ris_strong_uncovered_after_masks_union": counts(risStrongPotentialUnion),
		"candidate_uncovered_after_masks_union":            counts(potentialUnion),
		"candidates":                                       rows,
	}
	writeCandidateSummary(*out, stateRaw, *input, records, rows)
	b := must(json.MarshalIndent(result, "", "  "))
	require(os.WriteFile(filepath.Join(*out, "snapshot-coverage.json"), append(b, '\n'), 0644) == nil, "coverage output")
}
