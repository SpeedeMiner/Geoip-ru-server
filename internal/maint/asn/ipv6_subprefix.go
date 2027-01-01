package asn

import (
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	// DefaultMinPreservedIPv6PrefixLen forbids admitting unconfirmed broad IPv6 blocks (< /29).
	DefaultMinPreservedIPv6PrefixLen = 29
	// DefaultMaxPreservedIPv6Slash48Units matches the single-ASN admission volume cap (/32 = 65536 /48s).
	DefaultMaxPreservedIPv6Slash48Units = 65_536
)

// ConfirmedIPv6Subprefix describes a candidate confirmed subrange located inside
// a larger IPv6 block (e.g., /24, /28, /29, or /32).
type ConfirmedIPv6Subprefix struct {
	Prefix              string   `json:"prefix"`
	OriginASN           uint32   `json:"origin_asn"`
	Country             string   `json:"country"`
	EvidenceSources     []string `json:"evidence_sources"`
	IndependentFamilies []string `json:"independent_families"`
	MoreSpecificBGP     bool     `json:"more_specific_bgp,omitempty"`
}

// RejectedIPv6Subprefix records why a candidate subprefix was not preserved.
type RejectedIPv6Subprefix struct {
	Prefix string `json:"prefix"`
	Reason string `json:"reason"`
}

// IPv6SubprefixPreservationInput configures PreserveConfirmedIPv6Subprefixes.
type IPv6SubprefixPreservationInput struct {
	ParentPrefixes              []string
	Confirmed                   []ConfirmedIPv6Subprefix
	ExpectedASN                 uint32
	Guards                      map[uint32]bool
	ForeignOrGuardMoreSpecifics []string
	GlobalGuardPrefixes         *ipset.Space
	Masks                       ResearchCoverageMasks
	MinPrefixLen                int
	MaxSlash48Units             uint64
}

// IPv6SubprefixPreservationResult captures the exact, fail-closed subprefixes
// safely preserved inside one or more broad IPv6 parent blocks.
type IPv6SubprefixPreservationResult struct {
	Status                   string                  `json:"status"` // PRESERVED_SUBPREFIXES, NO_CONFIRMED_SUBPREFIXES, REJECTED_VOLUME_BUDGET, INVALID_INPUT
	ParentCIDRs              []string                `json:"parent_cidrs"`
	PreservedCIDRs           []string                `json:"preserved_cidrs"`
	RejectedSubprefixes      []RejectedIPv6Subprefix `json:"rejected_subprefixes"`
	PreservedV6IPs           string                  `json:"preserved_v6_ips"`
	UnconfirmedExcludedV6IPs string                  `json:"unconfirmed_excluded_v6_ips"`
	DeniedExcludedV6IPs      string                  `json:"denied_excluded_v6_ips"`
	NetNewV6IPs              string                  `json:"net_new_v6_ips,omitempty"`
	PreservedSlash48Units    uint64                  `json:"preserved_slash48_units"`
	ExpandedBeyondConfirmed  bool                    `json:"expanded_beyond_confirmed"`
	ParentAdmitted           bool                    `json:"parent_admitted"`
	Reason                   string                  `json:"reason,omitempty"`
}

func countIPv6Slash48Units(space ipset.Space) uint64 {
	var total uint64
	for _, r := range space.V6.Ranges() {
		_, borrow := bits.Sub64(r.End.Lo, r.Start.Lo, 0)
		hi, _ := bits.Sub64(r.End.Hi, r.Start.Hi, borrow)
		units := (hi >> 16) + 1
		if ^uint64(0)-total < units {
			return ^uint64(0)
		}
		total += units
	}
	return total
}

func canonicalIPv6Subprefix(raw string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	p, err := netip.ParsePrefix(trimmed)
	if err != nil || !p.IsValid() || p != p.Masked() || p.String() != trimmed || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("invalid canonical IPv6 prefix %q", raw)
	}
	return p, nil
}

func hasConfirmedSubprefixEvidence(c ConfirmedIPv6Subprefix) bool {
	families := map[string]bool{}
	for _, fam := range c.IndependentFamilies {
		if f := strings.TrimSpace(fam); f != "" {
			families[f] = true
		}
	}
	for _, src := range c.EvidenceSources {
		if _, _, fam, _, _ := researchSourceSpec(strings.TrimSpace(src)); fam != "" {
			families[fam] = true
		}
	}
	if len(families) >= 2 {
		return true
	}
	if c.MoreSpecificBGP && len(families) >= 1 {
		for fam := range families {
			if fam != "BGP_ROUTING" {
				return true
			}
		}
	}
	return false
}

// PreserveConfirmedIPv6Subprefixes safely extracts ONLY confirmed regional IPv6
// subprefixes contained within large IPv6 parent blocks, subtracting PRIVATE,
// mandatory hard exclusions, effective/admission exclusions, Global Guard, and
// foreign-origin more-specifics. It never opens unconfirmed sibling space inside
// the parent block and fails closed when no subprefix passes validation.
func PreserveConfirmedIPv6Subprefixes(in IPv6SubprefixPreservationInput) IPv6SubprefixPreservationResult {
	res := IPv6SubprefixPreservationResult{
		Status:                   "INVALID_INPUT",
		ParentCIDRs:              []string{},
		PreservedCIDRs:           []string{},
		RejectedSubprefixes:      []RejectedIPv6Subprefix{},
		PreservedV6IPs:           "0",
		UnconfirmedExcludedV6IPs: "0",
		DeniedExcludedV6IPs:      "0",
		ExpandedBeyondConfirmed:  false,
		ParentAdmitted:           false,
	}
	if len(in.ParentPrefixes) == 0 {
		res.Reason = "missing_parent_ipv6_prefixes"
		return res
	}
	if in.ExpectedASN > 0 && in.Guards[in.ExpectedASN] {
		res.Status = "NO_CONFIRMED_SUBPREFIXES"
		res.Reason = "expected_asn_global_guard"
		return res
	}

	minLen := in.MinPrefixLen
	if minLen <= 0 {
		minLen = DefaultMinPreservedIPv6PrefixLen
	}
	if minLen < DefaultMinPreservedIPv6PrefixLen {
		minLen = DefaultMinPreservedIPv6PrefixLen
	}
	maxUnits := in.MaxSlash48Units
	if maxUnits == 0 {
		maxUnits = DefaultMaxPreservedIPv6Slash48Units
	}

	parentParsed := make([]netip.Prefix, 0, len(in.ParentPrefixes))
	for _, raw := range in.ParentPrefixes {
		p, err := canonicalIPv6Subprefix(raw)
		if err != nil {
			res.Reason = err.Error()
			return res
		}
		parentParsed = append(parentParsed, p)
	}
	parentSpace, err := ipset.FromPrefixes(parentParsed)
	if err != nil || parentSpace.V6.IsEmpty() {
		res.Reason = "invalid_parent_ipv6_space"
		return res
	}
	for _, p := range parentSpace.V6.ToCIDRs() {
		res.ParentCIDRs = append(res.ParentCIDRs, p.String())
	}

	// Build the complete denied space: PRIVATE, mandatory/effective/admission exclusions,
	// Global Guard prefixes, and any foreign-origin more-specific IPv6 routes.
	var denied ipset.Space
	for _, mask := range []*ipset.Space{in.Masks.Private, in.Masks.Mandatory, in.Masks.Effective, in.Masks.Admission, in.GlobalGuardPrefixes} {
		if mask != nil {
			denied = denied.Union(*mask)
		}
	}
	if len(in.ForeignOrGuardMoreSpecifics) > 0 {
		var foreignParsed []netip.Prefix
		for _, raw := range in.ForeignOrGuardMoreSpecifics {
			p, err := canonicalIPv6Subprefix(raw)
			if err != nil {
				res.Reason = "invalid_foreign_more_specific:" + raw
				return res
			}
			foreignParsed = append(foreignParsed, p)
		}
		foreignSpace, err := ipset.FromPrefixes(foreignParsed)
		if err != nil {
			res.Reason = "invalid_foreign_more_specific_space"
			return res
		}
		denied = denied.Union(foreignSpace)
	}

	var accepted []netip.Prefix
	for _, cand := range in.Confirmed {
		p, err := canonicalIPv6Subprefix(cand.Prefix)
		if err != nil {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: cand.Prefix, Reason: "invalid_ipv6_prefix"})
			continue
		}
		if p.Bits() < minLen {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: fmt.Sprintf("subprefix_too_broad_/%d", p.Bits())})
			continue
		}
		if cand.OriginASN == 0 || in.Guards[cand.OriginASN] {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: "invalid_or_global_guard_origin"})
			continue
		}
		if in.ExpectedASN > 0 && cand.OriginASN != in.ExpectedASN {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: "origin_asn_mismatch"})
			continue
		}
		if !geofeedRegional(researchCountry(cand.Country)) {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: "nonregional_country"})
			continue
		}
		if !hasConfirmedSubprefixEvidence(cand) {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: "unconfirmed_evidence"})
			continue
		}
		one, err := ipset.FromPrefixes([]netip.Prefix{p})
		if err != nil || !one.Subtract(parentSpace).IsEmpty() {
			res.RejectedSubprefixes = append(res.RejectedSubprefixes, RejectedIPv6Subprefix{Prefix: p.String(), Reason: "outside_parent_prefix"})
			continue
		}
		accepted = append(accepted, p)
	}

	sort.Slice(res.RejectedSubprefixes, func(i, j int) bool {
		if res.RejectedSubprefixes[i].Prefix != res.RejectedSubprefixes[j].Prefix {
			return res.RejectedSubprefixes[i].Prefix < res.RejectedSubprefixes[j].Prefix
		}
		return res.RejectedSubprefixes[i].Reason < res.RejectedSubprefixes[j].Reason
	})

	if len(accepted) == 0 {
		res.Status = "NO_CONFIRMED_SUBPREFIXES"
		res.UnconfirmedExcludedV6IPs = parentSpace.V6.Count()
		res.Reason = "no_confirmed_regional_subprefixes"
		return res
	}

	confirmedSpace, err := ipset.FromPrefixes(accepted)
	if err != nil {
		res.Reason = "invalid_confirmed_space"
		return res
	}
	unconfirmed := parentSpace.Subtract(confirmedSpace)
	deniedOverlap := confirmedSpace.Intersect(denied)
	preserved := confirmedSpace.Subtract(denied)

	res.UnconfirmedExcludedV6IPs = unconfirmed.V6.Count()
	res.DeniedExcludedV6IPs = deniedOverlap.V6.Count()

	if preserved.V6.IsEmpty() {
		res.Status = "NO_CONFIRMED_SUBPREFIXES"
		res.Reason = "all_confirmed_subprefixes_excluded"
		return res
	}

	// Hard post-condition invariants: NEVER expand beyond confirmed space or parent,
	// and NEVER leak denied ranges (PRIVATE, mandatory, Global Guard, foreign more-specifics).
	if !preserved.Subtract(parentSpace).IsEmpty() || !preserved.Subtract(confirmedSpace).IsEmpty() || !preserved.Intersect(denied).IsEmpty() {
		res.Status = "INVALID_INPUT"
		res.ExpandedBeyondConfirmed = !preserved.Subtract(confirmedSpace).IsEmpty()
		res.Reason = "subprefix_preservation_invariant_failed"
		return res
	}

	units := countIPv6Slash48Units(preserved)
	if units > maxUnits {
		res.Status = "REJECTED_VOLUME_BUDGET"
		res.PreservedSlash48Units = units
		res.Reason = fmt.Sprintf("exceeds_subprefix_volume_budget_%d", units)
		return res
	}

	for _, p := range preserved.V6.ToCIDRs() {
		res.PreservedCIDRs = append(res.PreservedCIDRs, p.String())
	}
	res.Status = "PRESERVED_SUBPREFIXES"
	res.PreservedV6IPs = preserved.V6.Count()
	res.PreservedSlash48Units = units
	if in.Masks.RU != nil {
		res.NetNewV6IPs = preserved.Subtract(*in.Masks.RU).V6.Count()
	}
	return res
}
