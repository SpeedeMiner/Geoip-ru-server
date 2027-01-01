package asn

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// IPv6MoreSpecificRoute represents a single BGP more-specific announcement
// observed inside a covering IPv6 prefix.
type IPv6MoreSpecificRoute struct {
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
}

// IPv6MoreSpecificsReport summarizes BGP more-specific IPv6 announcements
// within a parent IPv6 prefix without fabricating negative claims on outage.
type IPv6MoreSpecificsReport struct {
	ParentPrefix            string                  `json:"parent_prefix"`
	ExpectedASN             uint32                  `json:"expected_asn,omitempty"`
	SourceStatus            string                  `json:"source_status"` // AVAILABLE, SOURCE_UNAVAILABLE, INVALID_RESPONSE
	MoreSpecifics           []IPv6MoreSpecificRoute `json:"more_specifics"`
	SameOriginPrefixes      []string                `json:"same_origin_prefixes"`
	ForeignOriginRoutes     []IPv6MoreSpecificRoute `json:"foreign_origin_routes"`
	GlobalGuardRoutes       []IPv6MoreSpecificRoute `json:"global_guard_routes"`
	CoversFullParent        bool                    `json:"covers_full_parent"`
	HasOriginConflict       bool                    `json:"has_origin_conflict"`
	HasGlobalGuardSubprefix bool                    `json:"has_global_guard_subprefix"`
}

// FetchIPv6MoreSpecifics queries RIPEstat routing-status for an IPv6 prefix and
// analyzes all strictly more-specific IPv6 announcements inside it.
// Outages or malformed responses fail closed as SOURCE_UNAVAILABLE / INVALID_RESPONSE.
func FetchIPv6MoreSpecifics(fetch JSONFetcher, parent netip.Prefix, expectedASN uint32, guards map[uint32]bool) IPv6MoreSpecificsReport {
	parent = parent.Masked()
	report := IPv6MoreSpecificsReport{
		ParentPrefix:        parent.String(),
		ExpectedASN:         expectedASN,
		SourceStatus:        "SOURCE_UNAVAILABLE",
		MoreSpecifics:       []IPv6MoreSpecificRoute{},
		SameOriginPrefixes:  []string{},
		ForeignOriginRoutes: []IPv6MoreSpecificRoute{},
		GlobalGuardRoutes:   []IPv6MoreSpecificRoute{},
	}
	if !parent.IsValid() || !parent.Addr().Is6() || parent.Addr().Is4In6() || parent.Bits() == 0 || fetch == nil {
		report.SourceStatus = "INVALID_RESPONSE"
		return report
	}
	endpoint := "https://stat.ripe.net/data/routing-status/data.json?resource=" + url.QueryEscape(parent.String())
	doc, err := fetch(endpoint)
	if err != nil || doc == nil {
		return report
	}
	if doc["status"] != "ok" {
		report.SourceStatus = "INVALID_RESPONSE"
		return report
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		report.SourceStatus = "INVALID_RESPONSE"
		return report
	}
	if resource, hasResource := data["resource"].(string); hasResource {
		respPrefix, err := netip.ParsePrefix(strings.TrimSpace(resource))
		if err != nil || !respPrefix.Addr().Is6() || respPrefix.Masked() != parent {
			report.SourceStatus = "INVALID_RESPONSE"
			return report
		}
	}
	rawMore, present := data["more_specifics"]
	var rows []any
	if present && rawMore != nil {
		var ok bool
		rows, ok = rawMore.([]any)
		if !ok {
			report.SourceStatus = "INVALID_RESPONSE"
			return report
		}
	}
	routes := make([]IPv6MoreSpecificRoute, 0, len(rows))
	for _, raw := range rows {
		item, ok := raw.(map[string]any)
		if !ok {
			report.SourceStatus = "INVALID_RESPONSE"
			return report
		}
		prefixRaw, okP := item["prefix"].(string)
		originVal, okO := parseMoreSpecificASN(item["origin"])
		if !okP || !okO || originVal == 0 {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(prefixRaw))
		if err != nil || p != p.Masked() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() <= parent.Bits() || !parent.Contains(p.Addr()) {
			continue
		}
		routes = append(routes, IPv6MoreSpecificRoute{
			Prefix:    p.String(),
			OriginASN: originVal,
		})
	}
	return AnalyzeIPv6MoreSpecifics(parent, expectedASN, routes, guards)
}

func parseMoreSpecificASN(v any) (uint32, bool) {
	if n, ok := auditInt(v); ok && n > 0 && n <= 4294967295 {
		return uint32(n), true
	}
	return planningASN(v)
}

// AnalyzeIPv6MoreSpecifics deterministically classifies observed IPv6
// more-specific routes within parent against expectedASN and Global Guard.
func AnalyzeIPv6MoreSpecifics(parent netip.Prefix, expectedASN uint32, routes []IPv6MoreSpecificRoute, guards map[uint32]bool) IPv6MoreSpecificsReport {
	parent = parent.Masked()
	report := IPv6MoreSpecificsReport{
		ParentPrefix:        parent.String(),
		ExpectedASN:         expectedASN,
		SourceStatus:        "AVAILABLE",
		MoreSpecifics:       []IPv6MoreSpecificRoute{},
		SameOriginPrefixes:  []string{},
		ForeignOriginRoutes: []IPv6MoreSpecificRoute{},
		GlobalGuardRoutes:   []IPv6MoreSpecificRoute{},
	}
	if !parent.IsValid() || !parent.Addr().Is6() || parent.Addr().Is4In6() || parent.Bits() == 0 {
		report.SourceStatus = "INVALID_RESPONSE"
		return report
	}

	seen := map[IPv6MoreSpecificRoute]bool{}
	sameSet := map[string]bool{}
	var sameParsed []netip.Prefix

	for _, r := range routes {
		if r.OriginASN == 0 {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Prefix))
		if err != nil || p != p.Masked() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() <= parent.Bits() || !parent.Contains(p.Addr()) {
			continue
		}
		norm := IPv6MoreSpecificRoute{Prefix: p.String(), OriginASN: r.OriginASN}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		report.MoreSpecifics = append(report.MoreSpecifics, norm)
		if guards[norm.OriginASN] {
			report.GlobalGuardRoutes = append(report.GlobalGuardRoutes, norm)
			report.HasGlobalGuardSubprefix = true
		}
		if expectedASN > 0 {
			if norm.OriginASN == expectedASN {
				if !sameSet[norm.Prefix] {
					sameSet[norm.Prefix] = true
					sameParsed = append(sameParsed, p)
				}
			} else {
				report.ForeignOriginRoutes = append(report.ForeignOriginRoutes, norm)
				report.HasOriginConflict = true
			}
		} else if guards[norm.OriginASN] {
			report.ForeignOriginRoutes = append(report.ForeignOriginRoutes, norm)
			report.HasOriginConflict = true
		}
	}

	sortRoutes := func(items []IPv6MoreSpecificRoute) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Prefix != items[j].Prefix {
				return items[i].Prefix < items[j].Prefix
			}
			return items[i].OriginASN < items[j].OriginASN
		})
	}
	sortRoutes(report.MoreSpecifics)
	sortRoutes(report.ForeignOriginRoutes)
	sortRoutes(report.GlobalGuardRoutes)
	report.SameOriginPrefixes = sortedKeys(sameSet)

	if len(sameParsed) > 0 {
		parentSpace, err1 := ipset.FromPrefixes([]netip.Prefix{parent})
		sameSpace, err2 := ipset.FromPrefixes(sameParsed)
		if err1 == nil && err2 == nil && parentSpace.Subtract(sameSpace).IsEmpty() {
			report.CoversFullParent = true
		}
	}
	return report
}

// FindMostSpecificIPv6Route performs longest-prefix match over observed IPv6
// more-specifics for addr, returning the matched prefix and all sorted origins
// announcing that exact longest prefix (preserving MOAS visibility).
func FindMostSpecificIPv6Route(routes []IPv6MoreSpecificRoute, addr netip.Addr) (netip.Prefix, []uint32, bool) {
	if !addr.IsValid() || !addr.Is6() || addr.Is4In6() {
		return netip.Prefix{}, nil, false
	}
	var best netip.Prefix
	bestBits := -1
	originsByPrefix := map[netip.Prefix]map[uint32]bool{}
	for _, r := range routes {
		if r.OriginASN == 0 {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Prefix))
		if err != nil || p != p.Masked() || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Contains(addr) {
			continue
		}
		if originsByPrefix[p] == nil {
			originsByPrefix[p] = map[uint32]bool{}
		}
		originsByPrefix[p][r.OriginASN] = true
		if p.Bits() > bestBits || (p.Bits() == bestBits && p.String() < best.String()) {
			best = p
			bestBits = p.Bits()
		}
	}
	if bestBits < 0 {
		return netip.Prefix{}, nil, false
	}
	origins := make([]uint32, 0, len(originsByPrefix[best]))
	for asn := range originsByPrefix[best] {
		origins = append(origins, asn)
	}
	sort.Slice(origins, func(i, j int) bool { return origins[i] < origins[j] })
	return best, origins, true
}

// FormatOriginASNs formats sorted uint32 ASNs as canonical "AS<num>" tokens.
func FormatOriginASNs(asns []uint32) []string {
	out := make([]string, 0, len(asns))
	for _, a := range normalizeSortedOrigins(asns) {
		out = append(out, fmt.Sprintf("AS%d", a))
	}
	return out
}
