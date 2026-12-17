package policy

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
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
	var private policySpace
	data, err := readSmallPolicyFile(snapshot.Files["loyalsoldier-private"], maxPolicyInputBytes)
	if err != nil {
		return private, nil, err
	}
	var geo router.GeoIPList
	if err := proto.Unmarshal(data, &geo); err != nil {
		return private, nil, err
	}
	builtin := newIPTrie()
	insertBuiltInPrivate(builtin)
	base := policySpaceFromPrefixes(builtin.toPrefixes())
	found := false
	for _, entry := range geo.Entry {
		if normalizeName(entry.CountryCode) != "private" {
			continue
		}
		if entry.InverseMatch {
			return private, nil, errors.New("inverse Loyalsoldier PRIVATE is unsupported")
		}
		for _, cidr := range entry.Cidr {
			prefix, ok := cidrPrefix(cidr)
			if !ok {
				return private, nil, errors.New("invalid Loyalsoldier PRIVATE")
			}
			found = true
			private = addPolicyPrefix(private, prefix)
		}
	}
	if !found {
		return private, nil, errors.New("missing Loyalsoldier PRIVATE")
	}
	static := base.union(normalizePolicySpace(private))
	v4, except4, err := readPolicyIANA(snapshot, 32)
	if err != nil {
		return private, nil, err
	}
	v6, except6, err := readPolicyIANA(snapshot, 128)
	if err != nil {
		return private, nil, err
	}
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
		if name == "operators" && (len(seen) == 0 || len(seen) > 213) {
			return errors.New("missing or oversized operator registry")
		}
		inputs[key] = normalizePolicySpace(set)
		return nil
	}
	canonicalASN := func(value string) bool {
		asn, err := parseASNToken(value)
		return err == nil && fmt.Sprintf("AS%d", asn) == value
	}
	if err := parse("reviewed-operator", "operators", []string{"prefix", "country", "origin_asn"},
		func(prefix netip.Prefix, row []string) bool {
			minimum := 64
			if prefix.Addr().Is4() {
				minimum = 23
				// Exact wider Tier 1 assignments reviewed in #208/#209, #211 and #213; no wider
				// admission for other prefixes or origins.
				if row[1] == "RU" {
					switch row[0] + " " + row[2] {
					case "81.162.64.0/20 AS198293",
						"91.205.216.0/22 AS48004",
						"193.107.112.0/22 AS48004",
						"195.18.16.0/22 AS48004",
						"192.162.160.0/22 AS56587",
						"91.222.48.0/22 AS51917",
						"185.114.136.0/22 AS204108",
						"31.131.128.0/21 AS48595",
						"178.158.128.0/18 AS50780",
						"91.219.196.0/22 AS51725",
						"91.225.220.0/22 AS51725",
						"176.111.80.0/20 AS51725",
						"176.100.56.0/21 AS57460",
						"95.215.164.0/22 AS197002",
						"178.212.232.0/21 AS197002",
						"46.19.184.0/21 AS42065",
						"77.239.224.0/19 AS42065",
						"83.243.64.0/22 AS42065",
						"91.108.0.0/22 AS42065",
						"91.108.24.0/21 AS42065",
						"92.62.48.0/20 AS42065",
						"94.124.176.0/22 AS42065",
						"94.229.96.0/20 AS42065",
						"95.161.0.0/18 AS42065",
						"95.161.88.0/22 AS42065",
						"185.51.60.0/22 AS42065",
						"188.65.64.0/21 AS42065",
						"193.218.140.0/22 AS42065",
						"212.232.64.0/20 AS42065",
						"213.21.0.0/19 AS42065",
						"213.21.48.0/20 AS42065",
						"31.185.0.0/21 AS48573",
						"185.43.8.0/22 AS48573":
						minimum = prefix.Bits()
					}
				}
			}
			return prefix.Bits() >= minimum && validPolicyServiceRoute(prefix) &&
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

func validatePolicyFallback(snapshot policySnapshot, name string, minimum int, hostOnly bool) error {
	seen := make(map[netip.Prefix]bool)
	total, invalid := 0, 0
	err := snapshot.scan(name, func(line string) error {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		total++
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		for _, marker := range []string{"IP-CIDR6,", "IP-CIDR,", "CIDR,"} {
			if strings.HasPrefix(strings.ToUpper(line), marker) {
				line = strings.TrimSpace(line[len(marker):])
				break
			}
		}
		tokens := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
		if len(tokens) == 0 {
			return nil
		}
		token := strings.Trim(tokens[0], "[](){}\\\"'")
		var prefix netip.Prefix
		var err error
		if strings.Contains(token, "/") {
			prefix, err = policyCIDR(token)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(token)
			if err == nil && addr.Zone() == "" {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil || !prefix.IsValid() {
			invalid++
			return nil
		}
		if name == "historical-baseline" && !isApprovedBlockedPrefix(prefix) {
			return errors.New("unapproved broad prefix in fallback")
		}
		if !hostOnly || prefix.Bits() == prefix.Addr().BitLen() {
			seen[prefix] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	allowed := max(10, total/1000)
	if strings.HasPrefix(name, "historical-") {
		allowed = max(50, total/200)
	}
	if total == 0 || len(seen) < minimum || invalid > allowed {
		return fmt.Errorf("unusable bound fallback input %s", name)
	}
	return nil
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
	inputs := make(policyInputs)
	var err error
	inputs["verified-hold"], err = loadPolicyHOLD(snapshot)
	if err != nil {
		return nil, nil, err
	}
	inputs["reviewed-unreachable"], err = readPolicyReviewedUnreachable(snapshot)
	if err != nil {
		return nil, nil, err
	}
	blocks, err := readPolicyBlocks(snapshot)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(inputs, blocks)
	if err := readPolicyRegistries(snapshot, inputs); err != nil {
		return nil, nil, err
	}
	private, variants, err := readPolicyPrivate(snapshot)
	if err != nil {
		return nil, nil, err
	}
	inputs["private"] = private
	var registries []policyRIR
	for _, name := range policyRIRNames {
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
	if !coreBlocks {
		for _, file := range []struct {
			name    string
			minimum int
			hosts   bool
		}{
			{"historical-baseline", 1000, false}, {"historical-dns", 1000, true},
			{"historical-resolver", 1000, true}, {"historical-subnet", 1, false},
			{"current-dns", 1000, true},
		} {
			if err := validatePolicyFallback(snapshot, file.name, file.minimum, file.hosts); err != nil {
				return nil, nil, err
			}
		}
		// Historical replay retains the fallback evidence and LOO contract.
		variants["antifilter-ipresolve-raw"] = policyCounterfactual{status: "measured"}
	}
	return inputs, variants, nil
}
