package cleanup

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func parseCanonicalPrefix(raw string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, fmt.Errorf("empty prefix")
	}
	p, err := netip.ParsePrefix(trimmed)
	if err != nil {
		if addr, addrErr := netip.ParseAddr(trimmed); addrErr == nil && !addr.Is4In6() {
			return netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q: %w", raw, err)
	}
	if !p.IsValid() || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("non-canonical prefix %q", raw)
	}
	return p, nil
}

func parseCanonicalPrefixes(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		p, err := parseCanonicalPrefix(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func prefixesToStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

// SubtractPrefix subtracts disallowed IPv4/IPv6 subranges from a single prefix
// and returns the minimal canonical CIDR decomposition of the allowed remainder.
func SubtractPrefix(prefix string, disallowed []string) (SplitResult, error) {
	return SubtractPrefixes([]string{prefix}, disallowed)
}

// SubtractPrefixes performs exact IPv4 and IPv6 CIDR subtraction (allowed \ disallowed)
// using internal/ipset and verifies exact partition and zero disallowed leak.
func SubtractPrefixes(allowed, disallowed []string) (SplitResult, error) {
	if len(allowed) == 0 {
		return SplitResult{}, fmt.Errorf("at least one allowed prefix is required")
	}
	allowedParsed, err := parseCanonicalPrefixes(allowed)
	if err != nil {
		return SplitResult{}, fmt.Errorf("allowed prefix: %w", err)
	}
	disallowedParsed, err := parseCanonicalPrefixes(disallowed)
	if err != nil {
		return SplitResult{}, fmt.Errorf("disallowed prefix: %w", err)
	}
	allowedSpace, err := ipset.FromPrefixes(allowedParsed)
	if err != nil {
		return SplitResult{}, err
	}
	disallowedSpace, err := ipset.FromPrefixes(disallowedParsed)
	if err != nil {
		return SplitResult{}, err
	}

	overlap := allowedSpace.Intersect(disallowedSpace)
	remainder := allowedSpace.Subtract(disallowedSpace)

	kind := OverlapNone
	switch {
	case overlap.IsEmpty():
		kind = OverlapNone
	case remainder.IsEmpty():
		kind = OverlapFull
	default:
		kind = OverlapPartial
	}

	partitionExact := remainder.Union(overlap).Equal(allowedSpace)
	disallowedLeak := !remainder.Intersect(disallowedSpace).IsEmpty()
	if !partitionExact || disallowedLeak {
		return SplitResult{}, fmt.Errorf("CIDR subtraction invariant violation: partition_exact=%t disallowed_leak=%t", partitionExact, disallowedLeak)
	}

	origCIDRs := prefixesToStrings(allowedSpace.ToCIDRs())
	disCIDRs := prefixesToStrings(disallowedSpace.ToCIDRs())
	retCIDRs := prefixesToStrings(remainder.ToCIDRs())
	remCIDRs := prefixesToStrings(overlap.ToCIDRs())

	return SplitResult{
		OriginalCIDRs:   origCIDRs,
		DisallowedCIDRs: disCIDRs,
		OverlapKind:     kind,
		RetainedCIDRs:   retCIDRs,
		RemovedCIDRs:    remCIDRs,
		RetainedV4IPs:   remainder.V4.Count(),
		RetainedV6IPs:   remainder.V6.Count(),
		RemovedV4IPs:    overlap.V4.Count(),
		RemovedV6IPs:    overlap.V6.Count(),
		PartitionExact:  partitionExact,
		DisallowedLeak:  disallowedLeak,
	}, nil
}

// CheckPrefixSubsumption reports whether candidatePrefix is an exact match
// (exact=true, subsumed=false) or strictly subsumed (exact=false, subsumed=true)
// by coveringPrefix within the same IP address family.
func CheckPrefixSubsumption(candidatePrefix, coveringPrefix string) (exact bool, subsumed bool, err error) {
	cand, err := parseCanonicalPrefix(candidatePrefix)
	if err != nil {
		return false, false, err
	}
	cover, err := parseCanonicalPrefix(coveringPrefix)
	if err != nil {
		return false, false, err
	}
	if cand.Addr().Is4() != cover.Addr().Is4() {
		return false, false, nil
	}
	if cand == cover {
		return true, false, nil
	}
	candSpace, err := ipset.FromPrefixes([]netip.Prefix{cand})
	if err != nil {
		return false, false, err
	}
	coverSpace, err := ipset.FromPrefixes([]netip.Prefix{cover})
	if err != nil {
		return false, false, err
	}
	return false, candSpace.Subtract(coverSpace).IsEmpty(), nil
}

// BuildSplitReplacementRecords expands an original registry record into one
// canonical replacement record per retained CIDR after partial-overlap subtraction.
func BuildSplitReplacementRecords(targetFile string, orig map[string]any, retainedCIDRs []string) []map[string]any {
	col := prefixColumnForFile(targetFile)
	out := make([]map[string]any, 0, len(retainedCIDRs))
	sorted := append([]string{}, retainedCIDRs...)
	sort.Strings(sorted)
	for _, cidr := range sorted {
		rec := make(map[string]any, len(orig)+1)
		for k, v := range orig {
			rec[k] = v
		}
		rec[col] = cidr
		out = append(out, rec)
	}
	return out
}

func prefixColumnForFile(targetFile string) string {
	switch targetFile {
	case "v41-static-overrides.tsv", "v41-reviewed-unreachable.tsv":
		return "cidr"
	case "v41-reviewed-reachable-cdn.tsv", "v41-routing-fixtures.tsv":
		return "address"
	case "v41-reviewed-rkn-ip-records.tsv":
		return "CIDR"
	default:
		return "prefix"
	}
}
