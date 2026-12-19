package policy

import (
	"errors"
	"math/bits"
	"net/netip"
)

// policySpace keeps IPv4 and IPv6 separate, including IPv4-mapped IPv6.
type policySpace [2]intervalSet

func policyUnion(a, b policySpace) policySpace {
	return policySpace{unionPolicyIntervals(a[0], b[0]), unionPolicyIntervals(a[1], b[1])}
}

func unionPolicyIntervals(a, b intervalSet) intervalSet {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	merged := make(intervalSet, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		if b[0].first.Less(a[0].first) {
			merged = appendPolicyInterval(merged, b[0])
			b = b[1:]
		} else {
			merged = appendPolicyInterval(merged, a[0])
			a = a[1:]
		}
	}
	for _, tail := range []intervalSet{a, b} {
		for _, value := range tail {
			merged = appendPolicyInterval(merged, value)
		}
	}
	return merged
}

func appendPolicyInterval(set intervalSet, value addressInterval) intervalSet {
	if len(set) != 0 {
		last := &set[len(set)-1]
		next, ok := last.last.AddOne()
		if !last.last.Less(value.first) || (ok && next == value.first) {
			if last.last.Less(value.last) {
				last.last = value.last
			}
			return set
		}
	}
	return append(set, value)
}

func (space policySpace) union(others ...policySpace) policySpace {
	for _, other := range others {
		space = policyUnion(space, other)
	}
	return space
}

func (space policySpace) subtract(others ...policySpace) policySpace {
	for _, other := range others {
		for family := range space {
			if len(other[family]) != 0 {
				space[family] = space[family].subtract(other[family])
			}
		}
	}
	return space
}

func (space policySpace) intersect(other policySpace) policySpace {
	return policySpace{space[0].intersect(other[0]), space[1].intersect(other[1])}
}

func (space policySpace) empty() bool {
	return len(space[0]) == 0 && len(space[1]) == 0
}

type policyOperand struct {
	name   string
	source string
}

// The materialized input boundary is intentionally explicit. Separate
// operands retain the attribution needed to omit a source shared by masks.
var policyOperands = [...]policyOperand{
	{"private", "private-normalized"},
	{"selected-regional", "regional-origin"},
	{"selected-core", "core-origin"},
	{"selected-cloud", "local-cloud"},
	{"selected-static", "static-origin"},
	{"regional-origins", "regional-origin"},
	{"regional-resources", "rir-decision"},
	{"core-company", "core-origin"},
	{"local-cloud", "local-cloud"},
	{"static-override", "static-origin"},
	{"reviewed-operator", "reviewed-operator"},
	{"corporate-byoip", "corporate-byoip"},
	{"service-overlay", "verified-service-overlay"},
	{"reviewed-cdn", "reviewed-cdn"},
	{"verified-hold", "retention"},
	{"telegram", "telegram"},
	{"reviewed-rkn", "reviewed-rkn"},
	{"antifilter-subnet", "antifilter-subnet"},
	{"regional-exclusions", "regional-exclusions"},
	{"ipv6-exclusions", "ipv6-exclusions"},
	{"reviewed-unreachable", "reviewed-unreachable"},
	{"verified-ip-layer", "reviewed-unreachable"},
	{"global-providers", ""},
	{"global-origin-exceptions", ""},
	{"ipv6-rir", ""},
	{"ipv6-ipverse", ""},
	{"ipv6-ris", ""},
	{"ipv6-golden", ""},
}

type policyInputs map[string]policySpace

type policyResult struct {
	stages map[string]policySpace
}

var policyStageNames = [...]string{
	"P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10", "P11", "P12",
	"mandatory",
}

func computeAuthoritativePolicy(inputs policyInputs, disabled map[string]bool) (policyResult, error) {
	materialized := make(policyInputs, len(policyOperands))
	for _, operand := range policyOperands {
		if !disabled[operand.source] {
			materialized[operand.name] = inputs[operand.name]
		}
	}
	private := materialized["private"]
	selected := materialized["selected-regional"].union(materialized["selected-core"],
		materialized["selected-cloud"], materialized["selected-static"])
	// Authoritative Core has no trusted geographic DAT or legacy quorum.
	base := selected.subtract(private)

	core, cloud := materialized["core-company"], materialized["local-cloud"]
	byoip, overlay := materialized["corporate-byoip"], materialized["service-overlay"]
	operator, cdn := materialized["reviewed-operator"], materialized["reviewed-cdn"]
	regional := materialized["regional-origins"].union(materialized["regional-resources"])
	corporate := core.union(byoip)
	protectedCore := regional.union(corporate, cloud, operator, overlay)
	independent := protectedCore.union(cdn, materialized["static-override"])
	guardProtected := materialized["regional-origins"].union(corporate, cloud, operator, overlay)
	guardIndependent := guardProtected.union(cdn, materialized["static-override"])
	additions := protectedCore.union(cdn, materialized["verified-hold"])

	mandatory := materialized["telegram"].union(materialized["reviewed-rkn"])
	hard := mandatory.union(materialized["antifilter-subnet"].subtract(corporate, cloud))
	geography := materialized["regional-exclusions"].union(materialized["ipv6-exclusions"]).
		subtract(cdn, corporate)
	unreachable := materialized["reviewed-unreachable"].subtract(protectedCore).union(materialized["verified-ip-layer"])
	admission := geography.union(unreachable)
	final := base.union(additions).subtract(private, hard, admission)

	var globalMask, ipv6Mask policySpace
	if !disabled["global-guard"] {
		globalMask = final.intersect(materialized["global-providers"]).
			subtract(guardIndependent, materialized["global-origin-exceptions"])
		final = final.subtract(globalMask)
	}
	if !disabled["unobserved-ipv6-guard"] {
		positive := materialized["ipv6-rir"].union(materialized["ipv6-ipverse"],
			materialized["ipv6-ris"], materialized["ipv6-golden"], independent)
		ipv6Mask[1] = unobservedPolicyIPv6(final[1], positive[1])
		final = final.subtract(ipv6Mask)
	}

	// Check protected class-aware coverage after exactly the same exclusions.
	protected := guardProtected.subtract(private, hard, admission)
	if !protected.subtract(final).empty() {
		return policyResult{}, errors.New("protected coverage lost")
	}
	if !final.intersect(private).empty() || !final.intersect(mandatory).empty() {
		return policyResult{}, errors.New("PRIVATE or mandatory exclusion precedence violated")
	}
	return policyResult{stages: map[string]policySpace{
		"P01": private, "P02": {}, "P03": {}, "P04": selected, "P05": base, "P06": base,
		"P07": additions, "P08": hard, "P09": admission, "P10": globalMask, "P11": ipv6Mask, "P12": final,
		"mandatory": mandatory,
	}}, nil
}

// The IPv6 guard works on whole, canonical CIDRs. Even one positive address
// preserves the entire CIDR. Subtracting positive intervals would split it.
func unobservedPolicyIPv6(routes, positive intervalSet) intervalSet {
	var mask intervalSet
	for _, route := range routes {
		for first := route.first; ; {
			host := bits.TrailingZeros64(first.Lo)
			if host == 64 {
				host += bits.TrailingZeros64(first.Hi)
			}
			last := policyIPv6BlockEnd(first, host)
			for route.last.Less(last) {
				host--
				last = policyIPv6BlockEnd(first, host)
			}
			for len(positive) > 0 && positive[0].last.Less(first) {
				positive = positive[1:]
			}
			if len(positive) == 0 || last.Less(positive[0].first) {
				mask = appendPolicyInterval(mask, addressInterval{first, last})
			}
			if last == route.last {
				break
			}
			nextAddr, ok := last.AddOne()
			if !ok {
				break
			}
			first = nextAddr
		}
	}
	return mask
}

func policyIPv6BlockEnd(first address128, host int) address128 {
	return first.BlockEnd(host)
}

func addPolicyPrefix(space policySpace, prefix netip.Prefix) policySpace {
	family := 1
	if prefix.Addr().Is4() {
		family = 0
	}
	space[family] = append(space[family], prefixInterval(prefix))
	return space
}

func normalizePolicySpace(space policySpace) policySpace {
	for family := range space {
		space[family] = mergeIntervals(space[family])
	}
	return space
}
