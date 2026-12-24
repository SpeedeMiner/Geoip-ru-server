package policy

import (
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var policyRIRNames = [...]string{
	"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
	"delegated-lacnic-latest", "delegated-ripencc-latest",
}

var policyRIRCountries = [...]string{"RU", "BY", "KZ"}

type policyRIR struct {
	resources [3]policySpace
	asns      [3]map[uint32]bool
	guard     policySpace
}

type policyRIRReader struct {
	out                               policyRIR
	registry                          string
	asOf                              time.Time
	headerCount, records, ipv6Records int64
	totals, summaries                 map[string]int64
}

func newPolicyRIRReader(name string, asOf time.Time) *policyRIRReader {
	r := &policyRIRReader{registry: strings.Split(name, "-")[1], asOf: asOf, headerCount: -1,
		totals: make(map[string]int64), summaries: make(map[string]int64)}
	for i := range r.out.asns {
		r.out.asns[i] = make(map[uint32]bool)
	}
	return r
}

// addFields consumes a delegated row whose fields have already been split and trimmed.
func (r *policyRIRReader) addFields(fields []string) error {
	out := &r.out
	registry, asOf := r.registry, r.asOf
	kind := fields[0]
	if len(fields) >= 7 && (kind == "2" || strings.HasPrefix(kind, "2.")) &&
		strings.EqualFold(fields[1], registry) {
		date, err := time.Parse("20060102", fields[5])
		count, cerr := strconv.ParseInt(fields[3], 10, 64)
		age := asOf.Sub(date) / (24 * time.Hour)
		if err != nil || cerr != nil || count < 0 || r.headerCount >= 0 || age < -1 || age > 14 {
			return errors.New("invalid or stale delegated snapshot header")
		}
		r.headerCount = count
		return nil
	}
	if !strings.EqualFold(fields[0], registry) || len(fields) < 6 {
		return errors.New("invalid delegated registry row")
	}
	kind = strings.ToLower(fields[2])
	switch kind {
	case "asn", "ipv4", "ipv6":
	default:
		return errors.New("unknown delegated resource type")
	}
	if len(fields) == 6 && strings.EqualFold(fields[5], "summary") {
		count, err := strconv.ParseInt(fields[4], 10, 64)
		if _, duplicate := r.summaries[kind]; duplicate || err != nil || count < 0 {
			return errors.New("invalid delegated summary")
		}
		r.summaries[kind] = count
		return nil
	}
	if len(fields) < 7 {
		return errors.New("incomplete delegated resource row")
	}
	r.records++
	r.totals[kind]++
	country := -1
	for i, candidate := range policyRIRCountries {
		if strings.EqualFold(fields[1], candidate) {
			country = i
			break
		}
	}
	status := strings.ToLower(fields[6])
	eligible := status == "allocated" || status == "assigned" || status == "legacy"
	if kind == "ipv6" {
		if !eligible && status != "available" && status != "reserved" {
			return errors.New("unknown delegated IPv6 status")
		}
		net, err := policyCIDR(fields[3] + "/" + fields[4])
		if err != nil || !net.Addr().Is6() || net.Bits() == 0 {
			return errors.New("invalid IPv6 delegated guard row")
		}
		r.ipv6Records++
		if country >= 0 {
			out.guard = addPolicyPrefix(out.guard, net)
			if eligible {
				out.resources[country] = addPolicyPrefix(out.resources[country], net)
			}
		}
		return nil
	}
	if country < 0 || !eligible {
		return nil
	}
	value, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || value == 0 || value > 1<<32 {
		return nil // Legacy and regional inventories both ignore malformed IPv4/ASN resources.
	}
	if kind == "asn" {
		first, err := strconv.ParseUint(fields[3], 10, 32)
		if err != nil || first == 0 || first+value > 1<<32 {
			return nil
		}
		if value > 100000 {
			return errors.New("oversized regional ASN inventory")
		}
		for asn := first; asn < first+value; asn++ {
			out.asns[country][uint32(asn)] = true
		}
		return nil
	}
	addr, err := netip.ParseAddr(fields[3])
	if err != nil || !addr.Is4() {
		return nil
	}
	first := addressValue(addr)
	if first.Lo+value > 1<<32 || value == 1<<32 {
		return nil
	}
	out.resources[country][0] = append(out.resources[country][0], addressInterval{first, address128{Lo: first.Lo + value - 1}})
	return nil
}

func (r *policyRIRReader) finish() (policyRIR, error) {
	if r.records != r.headerCount || r.ipv6Records == 0 || len(r.summaries) != 3 ||
		r.summaries["asn"] != r.totals["asn"] || r.summaries["ipv4"] != r.totals["ipv4"] || r.summaries["ipv6"] != r.totals["ipv6"] {
		return r.out, errors.New("incomplete delegated inventory")
	}
	for i, space := range r.out.resources {
		r.out.resources[i] = normalizePolicySpace(space)
	}
	r.out.guard = normalizePolicySpace(r.out.guard)
	return r.out, nil
}

func readPolicyRIR(snapshot policySnapshot, name string) (policyRIR, error) {
	asOf, _ := time.Parse(time.DateOnly, snapshot.AsOf)
	r := newPolicyRIRReader(name, asOf)
	err := snapshot.scan(name, func(line string) error {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		fields := strings.Split(line, "|")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		return r.addFields(fields)
	})
	if err != nil {
		return r.out, err
	}
	return r.finish()
}

type policyOrigins struct {
	company map[uint32]string
	static  map[netip.Prefix]uint32
}

func readPolicyOrigins(snapshot policySnapshot) (policyOrigins, error) {
	origins := policyOrigins{make(map[uint32]string), make(map[netip.Prefix]uint32)}
	err := snapshot.table("company-policy", '\t', []string{"ASN", "EXCEPTION_CLASS", "POLICY_NOTE"}, func(row []string) error {
		asn, err := bgpindex.ParseASNToken(row[0])
		if err != nil || origins.company[asn] != "" {
			return errors.New("invalid company policy ASN")
		}
		switch row[1] {
		case "CORE_CORPORATE":
			origins.company[asn] = "core"
		case "SHARED_INFRA":
			origins.company[asn] = "shared"
			for _, note := range strings.Split(row[2], "; ") {
				if note == "LOCAL_CLOUD" {
					origins.company[asn] = "cloud"
				}
			}
		default:
			return errors.New("invalid company policy class")
		}
		return nil
	})
	if err != nil {
		return origins, err
	}
	err = snapshot.table("static-registry", '\t', []string{"cidr", "asn"}, func(row []string) error {
		prefix, err := policyCIDR(row[0])
		asn, aerr := bgpindex.ParseASNToken(row[1])
		if err != nil || aerr != nil || prefix.Bits() == 0 || origins.static[prefix] != 0 {
			return errors.New("invalid static origin")
		}
		origins.static[prefix] = asn
		return nil
	})
	return origins, err
}

// AS197695 is admitted only through its registered regional origin.
const regionalOnlyPolicyASN = 197695

func deriveRIRPolicyInputs(index policyBGP, origins policyOrigins, snapshots []policyRIR, omit int) (policyInputs, string, error) {
	var resources [3]policySpace
	regional := [3]map[uint32]bool{{}, {}, {}}
	var guard policySpace
	for i, rir := range snapshots {
		if i == omit {
			continue
		}
		for region, asns := range rir.asns {
			maps.Copy(regional[region], asns)
			resources[region] = resources[region].union(rir.resources[region])
		}
		guard = guard.union(rir.guard)
	}
	bykz := maps.Clone(regional[1])
	maps.Copy(bykz, regional[2])
	if len(regional[0]) < 25 || len(regional[0]) > 100000 || len(regional[1]) < 10 ||
		len(regional[2]) < 10 || len(bykz) < 25 || len(bykz) > 100000 || resources[0].empty() {
		return nil, "requires_builder_hook", nil
	}
	if resources[1].empty() || resources[2].empty() {
		return nil, "error", errors.New("regional resource inventory has missing countries")
	}
	ru := regional[0]
	region := maps.Clone(ru)
	maps.Copy(region, bykz)
	for asn := range region {
		if !index.targets[asn] {
			return nil, "error", errors.New("BGP index misses retained RIR ASNs")
		}
	}
	for asn := range origins.company {
		if !index.targets[asn] || index.global[asn] {
			return nil, "error", errors.New("BGP index has incompatible corporate ASN inventory")
		}
	}
	out := make(policyInputs)
	var active, activeByKZ int
	add := func(asn uint32, prefix netip.Prefix) {
		if region[asn] {
			out["selected-regional"] = addPolicyPrefix(out["selected-regional"], prefix)
		}
		switch origins.company[asn] {
		case "core":
			out["selected-core"] = addPolicyPrefix(out["selected-core"], prefix)
		case "cloud":
			out["selected-cloud"] = addPolicyPrefix(out["selected-cloud"], prefix)
		}
	}
	observations := make(map[uint32][]netip.Prefix, len(index.observations))
	for asn, prefixes := range index.observations {
		observations[asn] = append([]netip.Prefix(nil), prefixes...)
	}
	for key, peers := range index.ris {
		if key.asn != 0 && peers.small >= bgpindex.RISMinPeers && region[key.asn] {
			observations[key.asn] = append(observations[key.asn], key.prefix)
		}
	}
	for asn, prefixes := range observations {
		class := origins.company[asn]
		if (region[asn] || (asn != regionalOnlyPolicyASN && (class == "core" || class == "cloud"))) && len(prefixes) != 0 {
			active++
			if bykz[asn] {
				activeByKZ++
			}
		}
	}
	if active < 25 || activeByKZ < 5 {
		return nil, "requires_builder_hook", nil
	}
	// Keep the pre-overlay selected inputs bound to the original inventory.
	// RIS supplements the regional origin protection at the next stage.
	for asn, prefixes := range index.observations {
		if region[asn] || (asn != regionalOnlyPolicyASN && (origins.company[asn] == "core" || origins.company[asn] == "cloud")) {
			for _, prefix := range prefixes {
				add(asn, prefix)
			}
		}
	}
	for prefix, asn := range origins.static {
		if !region[asn] && (asn == regionalOnlyPolicyASN || origins.company[asn] == "") {
			return nil, "error", fmt.Errorf("static origin ASN %d is unselected", asn)
		}
		add(asn, prefix)
		out["selected-static"] = addPolicyPrefix(out["selected-static"], prefix)
	}
	for _, name := range []string{"selected-regional", "selected-core", "selected-cloud", "selected-static"} {
		out[name] = normalizePolicySpace(out[name])
	}
	out["regional-origins"] = out["selected-regional"]
	var regionalRIS policySpace
	for key, peers := range index.ris {
		if key.asn != 0 && peers.small >= bgpindex.RISMinPeers && region[key.asn] &&
			(key.prefix.Addr().Is4() && key.prefix.Bits() >= bgpindex.RISMinIPv4PrefixLen || key.prefix.Addr().Is6() && key.prefix.Bits() >= bgpindex.RISMinIPv6PrefixLen) {
			regionalRIS = addPolicyPrefix(regionalRIS, key.prefix)
		}
	}
	out["regional-origins"] = out["regional-origins"].union(normalizePolicySpace(regionalRIS))
	out["core-company"] = out["selected-core"]
	out["local-cloud"] = out["selected-cloud"]
	out["static-override"] = out["selected-static"]
	out["regional-resources"] = resources[0].union(resources[1], resources[2])
	out["ipv6-rir"] = guard
	return out, "measured", nil
}
