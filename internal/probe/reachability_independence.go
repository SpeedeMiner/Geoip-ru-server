package probe

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

const (
	LineageGlobalping       = "GLOBALPING"
	LineageVPNGateVolunteer = "VPN_GATE_VOLUNTEER"
	LineageOONIProbe        = "OONI_PROBE"
	LineageCheburcheck      = "CHEBURCHECK_AGGREGATED_LISTS"
	LineageRKNTest          = "RKN_TEST_SINGLE_OPERATOR"
)

var (
	measurementIDRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	allowedLineagesP6 = map[string]bool{
		LineageGlobalping:       true,
		LineageVPNGateVolunteer: true,
		LineageOONIProbe:        true,
	}
)

// CanonicalLineage maps an adapter source and optional catalog/upstream label to
// its canonical P6 lineage family. Volunteer VPN catalogs (vpnobratno, vpngate)
// share the single VPN_GATE_VOLUNTEER lineage and cannot form independent quorum.
func CanonicalLineage(source, upstream string) (lineage string, auxiliary bool, supported bool) {
	src := strings.ToUpper(strings.TrimSpace(source))
	up := strings.ToUpper(strings.TrimSpace(upstream))

	switch src {
	case "GLOBALPING":
		if up != "" && up != "GLOBALPING" {
			return "", false, false
		}
		return LineageGlobalping, false, true
	case "VPN_GATE_VOLUNTEER", "VPN_EXACT_PROBE", "VPNGATE", "VPNOBRATNO":
		switch up {
		case "", "VPN_GATE_VOLUNTEER", "VPNGATE", "VPNOBRATNO":
			return LineageVPNGateVolunteer, false, true
		default:
			return "", false, false
		}
	case "OONI", "OONI_API", "OONI_PROBE":
		switch up {
		case "", "OONI", "OONI_API", "OONI_PROBE":
			return LineageOONIProbe, false, true
		default:
			return "", false, false
		}
	case "CHEBURCHECK":
		if up != "" && up != LineageCheburcheck && up != "CHEBURCHECK" {
			return "", true, false
		}
		return LineageCheburcheck, true, true
	case "RKN_TEST":
		if up != "" && up != LineageRKNTest && up != "RKN_TEST" {
			return "", true, false
		}
		return LineageRKNTest, true, true
	default:
		return "", false, false
	}
}

// IsValidPublicASN rejects zero, reserved, private-use (64512-65534, 4200000000-4294967294),
// AS_TRANS (23456), and 16-bit/32-bit max reserved ASNs.
func IsValidPublicASN(asn int) bool {
	if asn <= 0 || asn >= 0xffffffff {
		return false
	}
	if asn == 23456 || asn == 65535 {
		return false
	}
	if asn >= 64512 && asn <= 65534 {
		return false
	}
	if asn >= 4200000000 && asn <= 4294967294 {
		return false
	}
	return true
}

// IsValidCountryCode checks two-letter ISO country codes excluding XX/ZZ placeholders.
func IsValidCountryCode(cc string) bool {
	if !countryCodeRe.MatchString(cc) {
		return false
	}
	return cc != "XX" && cc != "ZZ"
}

// CanonicalNetworkIdentity normalizes a reported network name for equivalence comparison.
func CanonicalNetworkIdentity(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 160 {
		return ""
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	fields := strings.Fields(trimmed)
	return strings.ToLower(strings.Join(fields, " "))
}

// EgressSubnet returns the conservative egress grouping prefix (/24 for IPv4, /48 for IPv6)
// for a valid global unicast IP, or empty string if invalid/non-public.
func EgressSubnet(ipStr string) string {
	trimmed := strings.TrimSpace(ipStr)
	if trimmed == "" {
		return ""
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || addr.String() != trimmed || addr.Zone() != "" || addr.Is4In6() {
		return ""
	}
	if addr.Is4() {
		if _, err := ParsePublicIPv4(trimmed); err != nil {
			return ""
		}
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	if !publicReportedAddress(trimmed) {
		return ""
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}

// CollapsedObservation records why an observation was collapsed into an existing
// dependency equivalence class instead of counting as independent.
type CollapsedObservation struct {
	ObservationIndex int    `json:"observation_index"`
	CollapsedReason  string `json:"collapsed_reason"`
}

// NetworkComponents computes transitive equivalence classes across observations
// that share reported ASN, egress subnet (/24 or /48), or canonical network identity.
func NetworkComponents(rows []CorrelatedObservation) ([]int, []CollapsedObservation) {
	n := len(rows)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(i, j int) {
		ri, rj := root(i), root(j)
		if ri < rj {
			parent[rj] = ri
		} else if rj < ri {
			parent[ri] = rj
		}
	}

	type depKey struct {
		reason string
		value  string
	}
	seen := make(map[depKey]int)
	collapsed := make([]CollapsedObservation, 0)

	for i, row := range rows {
		keys := make([]depKey, 0, 3)
		if IsValidPublicASN(row.ReportedASN) {
			keys = append(keys, depKey{reason: "SAME_REPORTED_ASN", value: intToDecimal(row.ReportedASN)})
		}
		if sub := EgressSubnet(row.ExitIP); sub != "" {
			keys = append(keys, depKey{reason: "SAME_EGRESS_SUBNET", value: sub})
		}
		if netID := CanonicalNetworkIdentity(row.NetworkIdentity); netID != "" {
			keys = append(keys, depKey{reason: "SHARED_UPSTREAM_NETWORK", value: netID})
		}
		for _, k := range keys {
			if prev, exists := seen[k]; exists {
				union(i, prev)
				collapsed = append(collapsed, CollapsedObservation{
					ObservationIndex: i,
					CollapsedReason:  k.reason,
				})
			} else {
				seen[k] = i
			}
		}
	}

	classes := make([]int, n)
	for i := range rows {
		classes[i] = root(i)
	}
	return classes, collapsed
}

// DisjointMechanisms checks whether two groups of observations come from genuinely
// disjoint measurement mechanisms: distinct upstream lineage, no shared measurement ID,
// no shared artifact digest, no shared exit IP, and no shared egress subnet.
func DisjointMechanisms(left, right []CorrelatedObservation) bool {
	leftLineages := make(map[string]struct{})
	leftMIDs := make(map[string]struct{})
	leftDigests := make(map[string]struct{})
	leftExits := make(map[string]struct{})
	leftSubnets := make(map[string]struct{})

	for _, r := range left {
		if r.UpstreamSource != "" {
			leftLineages[r.UpstreamSource] = struct{}{}
		}
		if r.MeasurementID != "" {
			leftMIDs[r.MeasurementID] = struct{}{}
		}
		if r.ArtifactDigest != "" {
			leftDigests[r.ArtifactDigest] = struct{}{}
		}
		if r.ExitIP != "" {
			leftExits[r.ExitIP] = struct{}{}
		}
		if sub := EgressSubnet(r.ExitIP); sub != "" {
			leftSubnets[sub] = struct{}{}
		}
	}

	for _, r := range right {
		if _, dup := leftLineages[r.UpstreamSource]; r.UpstreamSource != "" && dup {
			return false
		}
		if _, dup := leftMIDs[r.MeasurementID]; r.MeasurementID != "" && dup {
			return false
		}
		if _, dup := leftDigests[r.ArtifactDigest]; r.ArtifactDigest != "" && dup {
			return false
		}
		if _, dup := leftExits[r.ExitIP]; r.ExitIP != "" && dup {
			return false
		}
		if sub := EgressSubnet(r.ExitIP); sub != "" {
			if _, dup := leftSubnets[sub]; dup {
				return false
			}
		}
	}
	return true
}

func intToDecimal(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
