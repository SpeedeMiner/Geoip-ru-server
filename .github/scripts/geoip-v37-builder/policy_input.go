package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"strings"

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

func policyColumnSpace(snapshot policySnapshot, name, column string, host bool) (policySpace, error) {
	var set policySpace
	err := snapshot.table(name, '\t', []string{column}, func(row []string) error {
		var prefix netip.Prefix
		var err error
		if host {
			addr, aerr := netip.ParseAddr(row[0])
			if aerr != nil {
				return aerr
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			prefix, err = policyCIDR(row[0])
		}
		if err != nil || prefix.Bits() == 0 {
			return errors.New("invalid registry prefix")
		}
		set = addPolicyPrefix(set, prefix)
		return nil
	})
	return normalizePolicySpace(set), err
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
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			total++
		}
		prefix, present, err := textRecord(line, name)
		if err != nil {
			invalid++
			return nil
		}
		if present && (!hostOnly || prefix.Bits() == prefix.Addr().BitLen()) {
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
	inputs := make(policyInputs)
	// Offline LOO is isolated from live HOLD state. With no trusted context,
	// both the shadow and the reference deny every HOLD admission.
	data, err := readSmallPolicyFile(snapshot.Files["hold-policy"], 1<<20)
	if err != nil {
		return nil, nil, err
	}
	var hold struct {
		Schema  int                        `json:"schema"`
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &hold); err != nil || hold.Schema != 1 || hold.Entries == nil {
		return nil, nil, errors.New("invalid HOLD policy")
	}
	if err := snapshot.table("reviewed-unreachable", '\t',
		[]string{"cidr", "kind", "evidence", "verified_on", "review_after"}, func(_ []string) error {
			return errors.New("active unreachable evidence requires native review validation")
		}); err != nil {
		return nil, nil, err
	}
	blocks, err := readPolicyBlocks(snapshot)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(inputs, blocks)
	for _, registry := range []struct {
		key, file, column string
		host              bool
	}{
		{"reviewed-operator", "operators", "prefix", false},
		{"corporate-byoip", "byoip", "prefix", false},
		{"reviewed-cdn", "cdn", "address", true},
		{"regional-exclusions", "regional-exclusions", "prefix", false},
		{"ipv6-exclusions", "ipv6-exclusions", "prefix", false},
	} {
		set, err := policyColumnSpace(snapshot, registry.file, registry.column, registry.host)
		if err != nil {
			return nil, nil, err
		}
		inputs[registry.key] = set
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
	if index.risIPv6.empty() || index.ipverseIPv6.empty() || inputs["ipv6-rir"].empty() {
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
	// Empty current ipresolve selects the retained v38 evidence. Both feeds
	// are advisory in Authoritative Core, so neither changes the active masks.
	variants["antifilter-ipresolve-raw"] = policyCounterfactual{status: "measured"}
	return inputs, variants, nil
}
