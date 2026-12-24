package policy

import (
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var policyIANANotes = regexp.MustCompile(`(?:\s*\[[0-9]+\])+\s*$`)

func readPolicyIANA(snapshot policySnapshot, family int) (policySpace, policySpace, error) {
	name := "iana-v4"
	minPrivate, minPublic := 15, 4
	if family == 128 {
		name, minPrivate, minPublic = "iana-v6", 10, 6
	}
	private, public := make(map[netip.Prefix]bool), make(map[netip.Prefix]bool)
	strip := func(value string) string { return strings.TrimSpace(policyIANANotes.ReplaceAllString(value, "")) }
	err := snapshot.table(name, ',', []string{"Address Block", "Globally Reachable"}, func(row []string) error {
		status := strings.ToLower(strip(row[1]))
		if status != "" && status != "n/a" && status != "true" && status != "false" {
			return errors.New("invalid IANA reachability")
		}
		for _, token := range strings.Split(row[0], ",") {
			prefix, err := policyCIDR(strip(token))
			if err != nil || prefix.Bits() == 0 || prefix.Addr().BitLen() != family {
				return errors.New("invalid IANA registry prefix")
			}
			if status == "true" {
				public[prefix] = true
			} else if status == "false" {
				private[prefix] = true
			}
		}
		return nil
	})
	if err != nil {
		return policySpace{}, policySpace{}, err
	}
	if len(private) < minPrivate || len(public) < minPublic {
		return policySpace{}, policySpace{}, errors.New("incomplete IANA registry")
	}
	var deny, allow policySpace
	for prefix := range private {
		if public[prefix] {
			return deny, allow, errors.New("conflicting IANA reachability")
		}
		deny = addPolicyPrefix(deny, prefix)
	}
	for prefix := range public {
		allow = addPolicyPrefix(allow, prefix)
	}
	return normalizePolicySpace(deny), normalizePolicySpace(allow), nil
}

func readPolicyPrivate(snapshot policySnapshot) (policySpace, map[string]policyCounterfactual, error) {
	v4, except4, err := readPolicyIANA(snapshot, 32)
	if err != nil {
		return policySpace{}, nil, err
	}
	v6, except6, err := readPolicyIANA(snapshot, 128)
	if err != nil {
		return policySpace{}, nil, err
	}
	return composePolicyPrivate(v4, except4, v6, except6)
}

func composePolicyPrivate(v4, except4, v6, except6 policySpace) (policySpace, map[string]policyCounterfactual, error) {
	var prefixes []netip.Prefix
	for _, value := range bgpindex.BuiltInPrivatePrefixes() {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	static := policySpaceFromPrefixes(prefixes)
	counterfactuals := map[string]policyCounterfactual{
		"iana-v4": {status: "measured", replace: policyInputs{"private": static.union(v6).subtract(except6)}},
		"iana-v6": {status: "measured", replace: policyInputs{"private": static.union(v4).subtract(except4)}},
	}
	return static.union(v4, v6).subtract(except4, except6), counterfactuals, nil
}

func policyRegionalCountry(value string) bool {
	return value == "RU" || value == "BY" || value == "KZ"
}

var policyCountry = regexp.MustCompile(`^[A-Z]{2}$`)

func readPolicyRegistries(snapshot policySnapshot, inputs policyInputs) error {
	today, _ := time.Parse(time.DateOnly, snapshot.AsOf)
	isoDate := func(value string) bool {
		d, err := time.Parse(time.DateOnly, value)
		return err == nil && d.Format(time.DateOnly) == value
	}
	parse := func(key, name string, columns []string, validate func(netip.Prefix, []string) bool, rejectOverlap bool) error {
		seen := make(map[netip.Prefix]bool)
		var set policySpace
		err := snapshot.table(name, '\t', columns, func(row []string) error {
			var prefix netip.Prefix
			if name == "cdn" {
				addr, err := netip.ParseAddr(row[0])
				if err != nil || addr.Zone() != "" || addr.String() != row[0] {
					return errors.New("invalid reviewed address")
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				var err error
				prefix, err = policyCIDR(row[0])
				if err != nil || prefix.String() != row[0] {
					return errors.New("invalid reviewed prefix")
				}
			}
			if prefix.Bits() == 0 || seen[prefix] || !validate(prefix, row) {
				return errors.New("invalid or repeated reviewed registry row")
			}
			if rejectOverlap {
				for other := range seen {
					if prefix.Overlaps(other) {
						return errors.New("overlapping reviewed registry rows")
					}
				}
			}
			seen[prefix] = true
			set = addPolicyPrefix(set, prefix)
			return nil
		})
		if err != nil {
			return err
		}
		if name == "operators" && len(seen) == 0 {
			return errors.New("missing operator registry")
		}
		inputs[key] = normalizePolicySpace(set)
		return nil
	}
	canonicalASN := func(value string) bool {
		asn, err := bgpindex.ParseASNToken(value)
		return err == nil && fmt.Sprintf("AS%d", asn) == value
	}
	if err := parse("reviewed-operator", "operators", []string{"prefix", "country", "origin_asn"},
		func(prefix netip.Prefix, row []string) bool {
			if len(row) == 6 {
				checked, after, evidence := row[3], row[4], row[5]
				if checked != "" && !isoDate(checked) || after != "" && !isoDate(after) ||
					checked != "" && after != "" && after < checked ||
					evidence != "" && !policyEvidenceURL(evidence) {
					return false
				}
			}
			return validPolicyServiceRoute(prefix) &&
				policyRegionalCountry(row[1]) && canonicalASN(row[2])
		}, true); err != nil {
		return err
	}
	if err := parse("corporate-byoip", "byoip", []string{"prefix", "company", "evidence_url", "checked_on", "review_after"},
		func(_ netip.Prefix, row []string) bool {
			ref, err := url.Parse(row[2])
			return cleanPolicyField(row[1]) && err == nil && ref.Scheme == "https" && ref.Hostname() != "" &&
				ref.User == nil && ref.Fragment == "" && isoDate(row[3]) && isoDate(row[4]) && row[4] >= row[3]
		}, false); err != nil {
		return err
	}
	if err := parse("reviewed-cdn", "cdn", []string{"address", "provider", "provider_evidence", "ru_asn", "ru_measurement", "verified_on", "review_after"},
		func(prefix netip.Prefix, row []string) bool {
			verified, verr := time.Parse(time.DateOnly, row[5])
			after, aerr := time.Parse(time.DateOnly, row[6])
			return validPolicyServiceRoute(prefix) && !policyReservedPrefix(prefix) && cleanPolicyField(row[1]) && canonicalASN(row[3]) &&
				policyEvidenceURL(row[2]) && policyEvidenceURL(row[4]) && row[2] != row[4] &&
				verr == nil && aerr == nil && !today.Before(verified) && !after.Before(today)
		}, false); err != nil {
		return err
	}
	if err := parse("regional-exclusions", "regional-exclusions", []string{"prefix", "delegated_country", "assignment_country", "origin_asn", "checked_on"},
		func(prefix netip.Prefix, row []string) bool {
			return prefix.Addr().Is4() && prefix.Bits() >= 16 && validPolicyServiceRoute(prefix) &&
				policyRegionalCountry(row[1]) && policyCountry.MatchString(row[2]) && !policyRegionalCountry(row[2]) &&
				canonicalASN(row[3]) && isoDate(row[4])
		}, true); err != nil {
		return err
	}
	return parse("ipv6-exclusions", "ipv6-exclusions", []string{"prefix", "assignment_country", "origin_asn", "basis", "checked_on", "rdap_url", "geofeed_url"},
		func(prefix netip.Prefix, row []string) bool {
			return prefix.Addr().Is6() && prefix.Bits() == 48 && validPolicyServiceRoute(prefix) && !policyReservedPrefix(prefix) &&
				!policyWithin(netip.MustParsePrefix("fec0::/10"), prefix) &&
				policyCountry.MatchString(row[1]) && !policyRegionalCountry(row[1]) && canonicalASN(row[2]) &&
				row[3] == "selected_origin_ASN" && isoDate(row[4]) &&
				row[5] == "https://rdap.db.ripe.net/ip/"+row[0] && policyEvidenceURL(row[6])
		}, false)
}

func readPolicyBlocks(snapshot policySnapshot) (policyInputs, error) {
	out := make(policyInputs)
	err := snapshot.scan("telegram", func(line string) error {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		prefix, err := policyCIDR(line)
		if err != nil || prefix.Bits() == 0 {
			return errors.New("invalid Telegram prefix")
		}
		out["telegram"] = addPolicyPrefix(out["telegram"], prefix)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = snapshot.scan("hard-blocks", func(line string) error {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		cidr, comment, ok := strings.Cut(line, "#")
		prefix, err := policyCIDR(strings.TrimSpace(cidr))
		tags, valid := strings.CutPrefix(strings.TrimSpace(comment), "sources=")
		if err != nil || !ok || !valid || prefix.Bits() == 0 {
			return errors.New("invalid exact hard-block provenance")
		}
		for _, tag := range strings.Split(tags, ",") {
			source := tag
			switch tag {
			case "runetfreedom-static-telegram":
				source = "telegram"
			case "reviewed-rkn-ip-record":
				source = "reviewed-rkn"
			case "antifilter-subnet.lst":
				source = "antifilter-subnet"
			default:
				return errors.New("unknown exact hard-block provenance")
			}
			out[source] = addPolicyPrefix(out[source], prefix)
		}
		return nil
	})
	for key, value := range out {
		out[key] = normalizePolicySpace(value)
	}
	return out, err
}

func readPolicyGolden(snapshot policySnapshot) (policySpace, error) {
	var set policySpace
	err := snapshot.table("golden", '\t', []string{"address", "evidence_type"}, func(row []string) error {
		if row[1] == "SNAPSHOT_POLICY" {
			return nil
		}
		prefix, err := policyCIDR(row[0])
		if err != nil && !strings.Contains(row[0], "/") {
			addr, parseErr := netip.ParseAddr(row[0])
			if parseErr == nil && addr.Zone() == "" {
				prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
			}
		}
		if err != nil {
			return err
		}
		if prefix.Addr().Is6() {
			set = addPolicyPrefix(set, prefix)
		}
		return nil
	})
	return normalizePolicySpace(set), err
}

func preparePolicySnapshot(snapshot policySnapshot) (policyInputs, map[string]policyCounterfactual, error) {
	return preparePolicySnapshotProfile(snapshot, false)
}

func preparePolicySnapshotProfile(snapshot policySnapshot, coreBlocks bool) (policyInputs, map[string]policyCounterfactual, error) {
	return preparePolicySnapshotWithReplay(snapshot, coreBlocks, nil)
}

func preparePolicySnapshotWithReplay(snapshot policySnapshot, coreBlocks bool, prepared *ReplayPreparation) (policyInputs, map[string]policyCounterfactual, error) {
	inputs := make(policyInputs)
	var err error
	inputs["verified-hold"], err = loadPolicyHOLD(snapshot)
	if err != nil {
		return nil, nil, err
	}
	unreachable, err := readPolicyReviewedUnreachable(snapshot)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(inputs, unreachable)
	blocks, err := readPolicyBlocks(snapshot)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(inputs, blocks)
	if err := readPolicyRegistries(snapshot, inputs); err != nil {
		return nil, nil, err
	}
	var private policySpace
	var variants map[string]policyCounterfactual
	if prepared == nil {
		private, variants, err = readPolicyPrivate(snapshot)
	} else {
		private, variants, err = composePolicyPrivate(prepared.iana[0][0], prepared.iana[0][1], prepared.iana[1][0], prepared.iana[1][1])
	}
	if err != nil {
		return nil, nil, err
	}
	inputs["private"] = private
	var registries []policyRIR
	for _, name := range policyRIRNames {
		if prepared != nil {
			registries = append(registries, prepared.registries[name])
			continue
		}
		rir, err := readPolicyRIR(snapshot, name)
		if err != nil {
			return nil, nil, err
		}
		registries = append(registries, rir)
	}
	origins, err := readPolicyOrigins(snapshot)
	if err != nil {
		return nil, nil, err
	}
	// The native guard is computed across all provider coverage. No result of a
	// Python routing decision is needed to scope its evidence.
	index, err := readPolicyBGP(snapshot)
	if err != nil {
		return nil, nil, err
	}
	base, status, err := deriveRIRPolicyInputs(index, origins, registries, -1)
	if err != nil || status != "measured" {
		return nil, nil, fmt.Errorf("baseline RIR readiness %s: %v", status, err)
	}
	maps.Copy(inputs, base)
	for i, name := range policyRIRNames {
		replacement, status, err := deriveRIRPolicyInputs(index, origins, registries, i)
		if err != nil {
			return nil, nil, err
		}
		variants["raw:"+name] = policyCounterfactual{replace: replacement, status: status, skipIPv6: true}
	}
	observed, withoutRIS, missing, err := index.serviceInputs(snapshot)
	if err != nil {
		return nil, nil, err
	}
	inputs["service-overlay"] = observed
	inputs["global-providers"], inputs["global-origin-exceptions"] = index.guardInputs(true)
	inputs["ipv6-ris"], inputs["ipv6-ipverse"] = index.risIPv6, index.ipverseIPv6
	inputs["ipv6-golden"], err = readPolicyGolden(snapshot)
	if err != nil {
		return nil, nil, err
	}
	if index.ipverseIPv6.empty() || inputs["ipv6-rir"].empty() {
		return nil, nil, errors.New("baseline IPv6 evidence unavailable")
	}
	if missing {
		variants["ris-raw"] = policyCounterfactual{status: "requires_builder_hook"}
	} else {
		providers, exceptions := index.guardInputs(false)
		variants["ris-raw"] = policyCounterfactual{status: "measured", skipIPv6: true, replace: policyInputs{
			"service-overlay": withoutRIS, "global-providers": providers,
			"global-origin-exceptions": exceptions, "ipv6-ris": {},
		}}
	}
	_ = coreBlocks
	return inputs, variants, nil
}
