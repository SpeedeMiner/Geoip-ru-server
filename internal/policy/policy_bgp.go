package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

type policyBGP struct {
	providers    []netip.Prefix
	risProviders []netip.Prefix
	conflicts    []risKey
	ris          map[risKey]risPeerCount
	ipverseIPv6  policySpace
	risIPv6      policySpace
	observations map[uint32][]netip.Prefix
	targets      map[uint32]bool
	global       map[uint32]bool
}

func policyCIDR(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix != prefix.Masked() {
		return netip.Prefix{}, errors.New("invalid or noncanonical CIDR in snapshot")
	}
	return prefix, nil
}

func policyPrefixFile(snapshot policySnapshot, name string, family int) (policySpace, error) {
	var space policySpace
	err := snapshot.scan(name, func(line string) error {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		prefix, err := policyCIDR(line)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().BitLen() != family {
			return errors.New("invalid indexed guard CIDR")
		}
		space = addPolicyPrefix(space, prefix)
		return nil
	})
	return normalizePolicySpace(space), err
}

func readPolicyBGP(snapshot policySnapshot) (policyBGP, error) {
	var index policyBGP
	index.ris = make(map[risKey]risPeerCount)
	index.observations = make(map[uint32][]netip.Prefix)
	index.targets = make(map[uint32]bool)
	index.global = make(map[uint32]bool)
	data, err := snapshot.readSmall("index-manifest.json", 1<<20)
	if err != nil {
		return index, err
	}
	var manifest bgpIndexManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return index, err
	}
	if manifest.Schema != bgpIndexSchemaVersion || manifest.HasScope || manifest.MinPeers != bgpindex.RISMinPeers ||
		manifest.MinRISIPv6PrefixLen != bgpindex.RISMinIPv6PrefixLen || manifest.IPverse.ShadowError != "" ||
		manifest.IPverse.IPv6GuardError != "" || manifest.IPverse.NonObjectJSON != 0 ||
		manifest.IPverse.MalformedJSON != 0 || manifest.IPverse.UniqueGlobalPrefixes < 10000 ||
		manifest.IPverse.SHA256 != snapshot.Files["ipverse"].SHA256 {
		return index, errors.New("incompatible policy BGP index")
	}
	for _, entry := range []struct {
		name  string
		count int
		asns  map[uint32]bool
	}{
		{"target_asns.txt", manifest.TargetASNsCount, index.targets},
		{"global_asns.txt", manifest.GlobalASNsCount, index.global},
	} {
		if err := snapshot.scan(entry.name, func(line string) error {
			asn, err := bgpindex.ParseASNToken(line)
			if err != nil || entry.asns[asn] {
				return errors.New("invalid or duplicate ASN in index")
			}
			entry.asns[asn] = true
			return nil
		}); err != nil {
			return index, err
		}
		if len(entry.asns) != entry.count {
			return index, errors.New("ASN index count mismatch")
		}
	}
	if err := snapshot.scan("global_asn_ipverse.jsonl", func(line string) error {
		var row globalASNIPverseRecord
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return err
		}
		if !index.global[row.ASN] {
			return errors.New("unexpected global provider in BGP index")
		}
		prefixes, err := indexedPolicyPrefixes(row.IPv4, row.IPv6)
		index.providers = append(index.providers, prefixes...)
		return err
	}); err != nil {
		return index, err
	}
	if err := snapshot.scan("regional_asn_observations.jsonl", func(line string) error {
		var row regionalASNObservation
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return err
		}
		if !index.targets[row.ASN] {
			return errors.New("unexpected regional ASN in BGP index")
		}
		prefixes, err := indexedPolicyPrefixes(row.IPv4, row.IPv6)
		index.observations[row.ASN] = append(index.observations[row.ASN], prefixes...)
		return err
	}); err != nil {
		return index, err
	}

	for _, family := range []int{4, 6} {
		familyID := strconv.Itoa(family)
		stats, ok := manifest.RIS[familyID]
		if !ok {
			return index, errors.New("RIS status missing from index")
		}
		if !stats.Present {
			if _, ok := snapshot.Files["ris"+familyID]; ok {
				return index, errors.New("RIS index omits a retained feed")
			}
			continue
		}
		minimum := 10000
		if family == 4 {
			minimum = 100000
		}
		if stats.Counts.Rows < minimum || stats.DistinctPrefixes == 0 ||
			stats.SHA256 != snapshot.Files["ris"+familyID].SHA256 {
			return index, errors.New("incompatible RIS source binding")
		}
		count := 0
		if err := snapshot.scan("ris_routes_v"+familyID+".tsv", func(line string) error {
			if count == 0 && line == "cidr\tasn\tpeers" {
				count++
				return nil
			}
			count++
			row := strings.Split(line, "\t")
			if len(row) != 3 {
				return errors.New("invalid RIS row")
			}
			prefix, err := policyCIDR(row[0])
			asn, aerr := parsePolicyRISOrigin(row[1])
			peers, perr := parseRISPeerCount(row[2])
			if err != nil || aerr != nil || perr != nil || peers.small < 0 || prefix.Addr().Is4() != (family == 4) {
				return errors.New("invalid indexed RIS observation")
			}
			if index.global[asn] {
				if peers.small >= bgpindex.RISMinPeers {
					index.risProviders = append(index.risProviders, prefix)
				}
			} else {
				index.ris[risKey{prefix, asn}] = peers
			}
			return nil
		}); err != nil {
			return index, err
		}
		if count != stats.RetainedRows+1 {
			return index, errors.New("indexed RIS row count mismatch")
		}
	}

	// Provider coverage can only shrink when RIS is omitted.
	allProviders := policySpaceFromPrefixes(index.providers).union(policySpaceFromPrefixes(index.risProviders))
	err = snapshot.scan("ipverse_conflicts.tsv", func(line string) error {
		if line == "family\tcidr\tasn" {
			return nil
		}
		row := strings.Split(line, "\t")
		if len(row) != 3 {
			return errors.New("invalid ipverse conflict row")
		}
		prefix, err := policyCIDR(row[1])
		asn, aerr := bgpindex.ParseASNToken(row[2])
		if err != nil || aerr != nil || index.global[asn] ||
			((row[0] == "4") != prefix.Addr().Is4()) {
			return errors.New("invalid indexed ipverse conflict")
		}
		if allProviders.overlaps(prefix) {
			index.conflicts = append(index.conflicts, risKey{prefix, asn})
		}
		return nil
	})
	if err != nil {
		return index, err
	}
	index.ipverseIPv6, err = policyPrefixFile(snapshot, "ipv6_guard_ipverse_prefixes.txt", 128)
	if err != nil {
		return index, err
	}
	if manifest.RIS["6"].Present {
		strong, err := policyPrefixFile(snapshot, "ipv6_guard_ris_strong_prefixes.txt", 128)
		if err != nil {
			return index, err
		}
		weak, err := policyPrefixFile(snapshot, "ipv6_guard_ris_weak_prefixes.txt", 128)
		if err != nil {
			return index, err
		}
		index.risIPv6 = strong.union(weak)
	}
	return index, nil
}

// The existing index writes 0 for an AS_SET without a single origin.
// Its visibility still contributes to the reference global guard.
func parsePolicyRISOrigin(value string) (uint32, error) {
	asn, err := strconv.ParseUint(value, 10, 32)
	if err != nil || strconv.FormatUint(asn, 10) != value {
		return 0, errors.New("invalid RIS index origin")
	}
	return uint32(asn), nil
}

func indexedPolicyPrefixes(v4, v6 []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(v4)+len(v6))
	for family, values := range [2][]string{v4, v6} {
		for _, value := range values {
			prefix, err := policyCIDR(value)
			if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4() != (family == 0) {
				return nil, errors.New("invalid observation prefix")
			}
			out = append(out, prefix)
		}
	}
	return out, nil
}

func policySpaceFromPrefixes(prefixes []netip.Prefix) policySpace {
	var space policySpace
	for _, prefix := range prefixes {
		space = addPolicyPrefix(space, prefix)
	}
	return normalizePolicySpace(space)
}

func (space policySpace) overlaps(prefix netip.Prefix) bool {
	family := 1
	if prefix.Addr().Is4() {
		family = 0
	}
	bounds := prefixInterval(prefix)
	set := space[family]
	position, _ := slices.BinarySearchFunc(set, bounds.first, func(interval addressInterval, address address128) int {
		if interval.last.Less(address) {
			return -1
		}
		if address.Less(interval.first) {
			return 1
		}
		return 0
	})
	return position < len(set) && !bounds.last.Less(set[position].first)
}

func (index policyBGP) guardInputs(includeRIS bool) (policySpace, policySpace) {
	providers := index.providers
	if includeRIS {
		providers = append(slices.Clone(providers), index.risProviders...)
	}
	exact := make(map[netip.Prefix]bool, len(providers))
	var providerByLength [2][129]intervalSet
	for _, prefix := range providers {
		if exact[prefix] {
			continue
		}
		exact[prefix] = true
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		providerByLength[family][prefix.Bits()] = append(providerByLength[family][prefix.Bits()], prefixInterval(prefix))
	}
	var moreSpecific [2][129]intervalSet
	var all policySpace
	for family := range providerByLength {
		for length := 128; length >= 0; length-- {
			moreSpecific[family][length] = all[family]
			all[family] = unionPolicyIntervals(all[family], mergeIntervals(providerByLength[family][length]))
		}
	}

	var protected policySpace
	visit := func(prefix netip.Prefix) {
		if !all.overlaps(prefix) {
			return
		}
		found := false
		for length := prefix.Bits(); length >= 0; length-- {
			if exact[netip.PrefixFrom(prefix.Addr(), length).Masked()] {
				found = true
				break
			}
		}
		if !found {
			return
		}
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		interval := prefixInterval(prefix)
		cuts := moreSpecific[family][prefix.Bits()]
		first, _ := slices.BinarySearchFunc(cuts, interval.first, func(part addressInterval, address address128) int {
			if part.last.Less(address) {
				return -1
			}
			if address.Less(part.first) {
				return 1
			}
			return 0
		})
		protected[family] = append(protected[family], intervalSet{interval}.subtract(cuts[first:])...)
	}
	for _, key := range index.conflicts {
		peers, seen := index.ris[key]
		if key.asn != 0 && (!includeRIS || (seen && peers.small >= bgpindex.RISMinPeers)) {
			visit(key.prefix)
		}
	}
	if includeRIS {
		for key, peers := range index.ris {
			if key.asn != 0 && peers.small >= bgpindex.RISMinPeers {
				visit(key.prefix)
			}
		}
	}
	return all, normalizePolicySpace(protected)
}

func (index policyBGP) serviceInputs(snapshot policySnapshot) (policySpace, policySpace, bool, error) {
	exclude := make(map[uint32]policySpace)
	err := snapshot.table("service-registry", '\t', []string{"asn", "service", "country", "reason", "reviewed_at", "source_evidence", "excluded_prefixes"}, func(row []string) error {
		asn, err := bgpindex.ParseASNToken(row[0])
		if err != nil || fmt.Sprintf("AS%d", asn) != row[0] || index.global[asn] || !index.targets[asn] {
			return errors.New("unexpected service ASN")
		}
		if _, ok := exclude[asn]; ok {
			return errors.New("duplicate service ASN")
		}
		if _, err := time.Parse(time.DateOnly, row[4]); err != nil || row[4] > snapshot.AsOf ||
			!cleanPolicyField(row[1]) || !policyCountry.MatchString(row[2]) || policyRegionalCountry(row[2]) ||
			!cleanPolicyField(row[3]) || !policyEvidenceURL(row[5]) {
			return errors.New("invalid reviewed service registry evidence")
		}
		var set policySpace
		seen := make(map[netip.Prefix]bool)
		if row[6] != "-" {
			for _, token := range strings.Split(row[6], ",") {
				prefix, err := policyCIDR(strings.TrimSpace(token))
				if err != nil || !validPolicyServiceRoute(prefix) || seen[prefix] {
					return errors.New("invalid reviewed service exclusion")
				}
				seen[prefix] = true
				set = addPolicyPrefix(set, prefix)
			}
		}
		exclude[asn] = normalizePolicySpace(set)
		return nil
	})
	if err != nil || len(exclude) == 0 {
		return policySpace{}, policySpace{}, false, fmt.Errorf("service registry unavailable: %v", err)
	}
	ris := make(map[uint32]policySpace)
	for key, peers := range index.ris {
		if _, ok := exclude[key.asn]; !ok || peers.small < bgpindex.RISMinPeers ||
			(key.prefix.Addr().Is6() && key.prefix.Bits() < bgpindex.RISMinIPv6PrefixLen) {
			continue
		}
		if validPolicyServiceRoute(key.prefix) {
			ris[key.asn] = addPolicyPrefix(ris[key.asn], key.prefix)
		}
	}
	var withRIS, withoutRIS policySpace
	missing := false
	for asn, mask := range exclude {
		for _, prefix := range index.observations[asn] {
			if !validPolicyServiceRoute(prefix) {
				return policySpace{}, policySpace{}, false, errors.New("invalid indexed service origin")
			}
		}
		raw := policySpaceFromPrefixes(index.observations[asn])
		base := raw.union(normalizePolicySpace(ris[asn])).subtract(mask)
		without := raw.subtract(mask)
		if base.empty() {
			return policySpace{}, policySpace{}, false, errors.New("service ASN has no observed BGP prefixes")
		}
		missing = missing || without.empty()
		withRIS = withRIS.union(base)
		withoutRIS = withoutRIS.union(without)
	}
	return withRIS, withoutRIS, missing, nil
}

func validPolicyServiceRoute(prefix netip.Prefix) bool {
	minimum := 24
	if prefix.Addr().Is4() {
		minimum = 8
	}
	return prefix.Bits() >= minimum && policyGlobalPrefix(prefix)
}
