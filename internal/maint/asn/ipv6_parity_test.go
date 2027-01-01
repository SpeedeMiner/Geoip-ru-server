package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestIPv6MoreSpecificsFullCoverageAndConflicts(t *testing.T) {
	parent := netip.MustParsePrefix("2001:db8:100::/40")
	guards := map[uint32]bool{13335: true}

	t.Run("same-origin more-specifics fully cover parent", func(t *testing.T) {
		fetch := func(endpoint string) (map[string]any, error) {
			u, err := url.Parse(endpoint)
			if err != nil {
				t.Fatal(err)
			}
			if u.Query().Get("resource") != parent.String() {
				t.Fatalf("unexpected resource %q", u.Query().Get("resource"))
			}
			return map[string]any{
				"status": "ok",
				"data": map[string]any{
					"resource": parent.String(),
					"more_specifics": []any{
						map[string]any{"prefix": "2001:db8:100::/41", "origin": json.Number("64512")},
						map[string]any{"prefix": "2001:db8:180::/41", "origin": json.Number("64512")},
					},
				},
			}, nil
		}
		rep := FetchIPv6MoreSpecifics(fetch, parent, 64512, guards)
		if rep.SourceStatus != "AVAILABLE" || !rep.CoversFullParent || rep.HasOriginConflict || rep.HasGlobalGuardSubprefix {
			t.Fatalf("unexpected full coverage report: %+v", rep)
		}
		if len(rep.SameOriginPrefixes) != 2 {
			t.Fatalf("expected 2 same-origin prefixes, got %+v", rep.SameOriginPrefixes)
		}
	})

	t.Run("detects foreign and Global Guard more-specifics and longest-prefix match", func(t *testing.T) {
		fetch := func(string) (map[string]any, error) {
			return map[string]any{
				"status": "ok",
				"data": map[string]any{
					"resource": parent.String(),
					"more_specifics": []any{
						map[string]any{"prefix": "2001:db8:100::/44", "origin": json.Number("64512")},
						map[string]any{"prefix": "2001:db8:101::/48", "origin": json.Number("64599")},
						map[string]any{"prefix": "2001:db8:101::/48", "origin": json.Number("64600")},
						map[string]any{"prefix": "2001:db8:102::/48", "origin": json.Number("13335")},
					},
				},
			}, nil
		}
		rep := FetchIPv6MoreSpecifics(fetch, parent, 64512, guards)
		if rep.SourceStatus != "AVAILABLE" || rep.CoversFullParent || !rep.HasOriginConflict || !rep.HasGlobalGuardSubprefix {
			t.Fatalf("expected conflict and global guard subprefix, got %+v", rep)
		}
		if len(rep.GlobalGuardRoutes) != 1 || rep.GlobalGuardRoutes[0].OriginASN != 13335 {
			t.Fatalf("expected AS13335 global guard route, got %+v", rep.GlobalGuardRoutes)
		}
		// Longest-prefix match for an IP inside 2001:db8:101::/48 returns MOAS origins [64599, 64600].
		pfx, origins, found := FindMostSpecificIPv6Route(rep.MoreSpecifics, netip.MustParseAddr("2001:db8:101::42"))
		if !found || pfx.String() != "2001:db8:101::/48" || !slices.Equal(origins, []uint32{64599, 64600}) {
			t.Fatalf("unexpected longest-prefix match: found=%v pfx=%s origins=%v", found, pfx, origins)
		}
		// IP outside /48 but inside /44 matches 2001:db8:100::/44 -> AS64512.
		pfx2, origins2, found2 := FindMostSpecificIPv6Route(rep.MoreSpecifics, netip.MustParseAddr("2001:db8:105::1"))
		if !found2 || pfx2.String() != "2001:db8:100::/44" || !slices.Equal(origins2, []uint32{64512}) {
			t.Fatalf("unexpected /44 match: found=%v pfx=%s origins=%v", found2, pfx2, origins2)
		}
	})

	t.Run("fails closed on source outage or mismatched response", func(t *testing.T) {
		outage := FetchIPv6MoreSpecifics(func(string) (map[string]any, error) {
			return nil, fmt.Errorf("offline")
		}, parent, 64512, guards)
		if outage.SourceStatus != "SOURCE_UNAVAILABLE" || outage.HasOriginConflict || outage.CoversFullParent {
			t.Fatalf("outage must fail closed: %+v", outage)
		}
		mismatch := FetchIPv6MoreSpecifics(func(string) (map[string]any, error) {
			return map[string]any{"status": "ok", "data": map[string]any{"resource": "2001:db9::/32"}}, nil
		}, parent, 64512, guards)
		if mismatch.SourceStatus != "INVALID_RESPONSE" {
			t.Fatalf("resource mismatch must be INVALID_RESPONSE: %+v", mismatch)
		}
	})
}

func TestPreserveConfirmedIPv6SubprefixesNoUnconfirmedExpansion(t *testing.T) {
	mustSpace := func(cidrs ...string) *ipset.Space {
		t.Helper()
		pfxs := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			pfxs = append(pfxs, netip.MustParsePrefix(c))
		}
		sp, err := ipset.FromPrefixes(pfxs)
		if err != nil {
			t.Fatal(err)
		}
		return &sp
	}

	parent := "2001:db0::/28" // Broad block that must NEVER be opened as a whole.
	ru := mustSpace("2001:db8:10::/48")
	priv := mustSpace("fc00::/7")
	mandatory := mustSpace("2001:db8:20:ff00::/56")
	effective := mustSpace("2001:db8:99::/48")
	admission := mustSpace("2001:db8:30::/48")
	globalGuard := mustSpace("2001:db8:40::/48")

	res := PreserveConfirmedIPv6Subprefixes(IPv6SubprefixPreservationInput{
		ParentPrefixes: []string{parent},
		ExpectedASN:    64512,
		Guards:         map[uint32]bool{13335: true},
		ForeignOrGuardMoreSpecifics: []string{
			"2001:db8:20:fe00::/56",
		},
		GlobalGuardPrefixes: globalGuard,
		Masks: ResearchCoverageMasks{
			RU:        ru,
			Private:   priv,
			Mandatory: mandatory,
			Effective: effective,
			Admission: admission,
		},
		Confirmed: []ConfirmedIPv6Subprefix{
			{
				// Confirmed regional /48 with partial mandatory & foreign-more-specific cuts inside it.
				Prefix:              "2001:db8:20::/48",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING"},
				MoreSpecificBGP:     true,
			},
			{
				// Confirmed regional /48 completely clean.
				Prefix:          "2001:db8:21::/48",
				OriginASN:       64512,
				Country:         "RU",
				EvidenceSources: []string{"ripestat:whois", "peeringdb:website"},
				MoreSpecificBGP: true,
			},
			{
				// Unconfirmed subprefix (only 1 family, no corroboration) -> MUST be rejected!
				Prefix:              "2001:db8:22::/48",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"BGP_ROUTING"},
			},
			{
				// Non-regional country -> MUST be rejected!
				Prefix:              "2001:db8:23::/48",
				OriginASN:           64512,
				Country:             "NL",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
			{
				// Wrong origin ASN -> MUST be rejected!
				Prefix:              "2001:db8:24::/48",
				OriginASN:           64599,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
			{
				// Outside parent -> MUST be rejected!
				Prefix:              "2001:dc0:1::/48",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
			{
				// Too broad (< /29) -> MUST be rejected!
				Prefix:              "2001:db0::/28",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
			{
				// Covered by admission exclusion -> excluded by denied masks.
				Prefix:              "2001:db8:30::/48",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
			{
				// Covered by Global Guard -> excluded by denied masks.
				Prefix:              "2001:db8:40::/48",
				OriginASN:           64512,
				Country:             "RU",
				IndependentFamilies: []string{"RIR_REGISTRATION", "OPERATOR_GEOFEED"},
			},
		},
	})

	if res.Status != "PRESERVED_SUBPREFIXES" || res.ExpandedBeyondConfirmed || res.ParentAdmitted {
		t.Fatalf("unexpected preservation result: %+v", res)
	}
	if len(res.RejectedSubprefixes) != 5 {
		t.Fatalf("expected 5 rejected subprefixes, got %d: %+v", len(res.RejectedSubprefixes), res.RejectedSubprefixes)
	}

	preservedPfxs := make([]netip.Prefix, 0, len(res.PreservedCIDRs))
	for _, raw := range res.PreservedCIDRs {
		preservedPfxs = append(preservedPfxs, netip.MustParsePrefix(raw))
	}
	preservedSpace, err := ipset.FromPrefixes(preservedPfxs)
	if err != nil {
		t.Fatal(err)
	}

	// Verify confirmed clean /48 is fully preserved.
	if !preservedSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:21::1")) {
		t.Fatal("confirmed 2001:db8:21::/48 must be preserved")
	}
	// Verify confirmed /48 with partial cuts preserves the allowed portion and excludes mandatory & foreign more-specifics.
	if !preservedSpace.V6.ContainsAddr(netip.MustParseAddr("2001:db8:20:1::1")) {
		t.Fatal("allowed portion of 2001:db8:20::/48 must be preserved")
	}
	for _, forbidden := range []string{
		"2001:db8:20:ff00::1", // mandatory exclusion
		"2001:db8:20:fe00::1", // foreign more-specific
		"2001:db8:22::1",      // unconfirmed sibling
		"2001:db8:23::1",      // non-regional
		"2001:db8:24::1",      // wrong origin
		"2001:db8:30::1",      // admission exclusion
		"2001:db8:40::1",      // Global Guard
		"2001:db8:f000::1",    // untouched unconfirmed sibling inside /28
	} {
		if preservedSpace.V6.ContainsAddr(netip.MustParseAddr(forbidden)) {
			t.Fatalf("preserved IPv6 space leaked forbidden/unconfirmed address %s", forbidden)
		}
	}
	if res.UnconfirmedExcludedV6IPs == "0" || res.DeniedExcludedV6IPs == "0" || res.NetNewV6IPs == "0" {
		t.Fatalf("expected non-zero unconfirmed/denied/net-new counts: %+v", res)
	}
}

func TestPreserveConfirmedIPv6SubprefixesFailsClosedWhenNoneConfirmed(t *testing.T) {
	res := PreserveConfirmedIPv6Subprefixes(IPv6SubprefixPreservationInput{
		ParentPrefixes: []string{"2001:db0::/28"},
		ExpectedASN:    64512,
		Confirmed: []ConfirmedIPv6Subprefix{
			{Prefix: "2001:db8:1::/48", OriginASN: 64512, Country: "RU", IndependentFamilies: []string{"BGP_ROUTING"}},
		},
	})
	if res.Status != "NO_CONFIRMED_SUBPREFIXES" || len(res.PreservedCIDRs) != 0 || res.ParentAdmitted {
		t.Fatalf("expected fail-closed empty preservation, got %+v", res)
	}
}

func TestIPv6ParityMonitorAndDiscoveryAndRoutingStatus(t *testing.T) {
	t.Run("monitorASN checks new IPv6 prefixes even when >=3 IPv4 prefixes are also new", func(t *testing.T) {
		checkedPrefixes := map[string]bool{}
		fetch := func(endpoint string) (map[string]any, error) {
			u, err := url.Parse(endpoint)
			if err != nil {
				return nil, err
			}
			res := u.Query().Get("resource")
			switch {
			case strings.Contains(endpoint, "/as-overview/"):
				return map[string]any{"status": "ok", "data": map[string]any{"resource": res, "holder": "Example RU", "country": "RU", "announced": true}}, nil
			case strings.Contains(endpoint, "/announced-prefixes/"):
				return map[string]any{"status": "ok", "data": map[string]any{"resource": res, "prefixes": []any{
					map[string]any{"prefix": "192.0.2.0/24"},
					map[string]any{"prefix": "198.51.100.0/24"},
					map[string]any{"prefix": "203.0.113.0/24"},
					map[string]any{"prefix": "198.51.101.0/24"},
					map[string]any{"prefix": "2001:db8:5::/48"},
				}}}, nil
			case strings.Contains(endpoint, "/prefix-overview/"):
				checkedPrefixes[res] = true
				asns := []any{map[string]any{"asn": json.Number("64512")}}
				if res == "2001:db8:5::/48" {
					asns = append(asns, map[string]any{"asn": json.Number("64599")})
				}
				return map[string]any{"status": "ok", "data": map[string]any{"resource": res, "asns": asns}}, nil
			default:
				return nil, fmt.Errorf("unexpected endpoint %s", endpoint)
			}
		}
		target := asnMonitorTarget{asn: 64512, layer: "CORPORATE", group: "Example", class: "CORE_CORPORATE", country: "RU"}
		prev := &asnSnapshot{ASN: 64512, Holder: "Example RU", Country: "RU", Announced: true, IPv4: []string{}, IPv6: []string{}}
		row := monitorASN(target, false, ipset.Space{}, prev, fetch, map[uint32]string{64512: "Example"}, map[uint32]bool{})
		if !checkedPrefixes["2001:db8:5::/48"] {
			t.Fatalf("IPv6 prefix was starved by IPv4 prefixes: checked=%v", checkedPrefixes)
		}
		foundMOAS := false
		for _, f := range row.Findings {
			if f["type"] == "MOAS_OR_ORIGIN_CHANGE" && f["prefix"] == "2001:db8:5::/48" {
				foundMOAS = true
			}
		}
		if !foundMOAS {
			t.Fatalf("expected IPv6 MOAS finding, got %+v", row.Findings)
		}
	})

	t.Run("fetchIndependentRoutingStatus reads IPv6 RIS peer visibility", func(t *testing.T) {
		st := fetchIndependentRoutingStatus(func(string) (map[string]any, error) {
			return map[string]any{
				"status": "ok",
				"data": map[string]any{
					"announced_space": map[string]any{
						"v4": map[string]any{"prefixes": json.Number("0")},
						"v6": map[string]any{"prefixes": json.Number("2")},
					},
					"visibility": map[string]any{
						"v4": map[string]any{"ris_peers_seeing": json.Number("0")},
						"v6": map[string]any{"ris_peers_seeing": json.Number("240")},
					},
				},
			}, nil
		}, 64512)
		if st.SourceStatus != "AVAILABLE" || !st.Active || st.V6Prefixes != 2 || st.RISPeersSeeing != 240 {
			t.Fatalf("expected IPv6 routing status active with 240 peers, got %+v", st)
		}
	})

	t.Run("EvaluateDiscoveryCandidateValue marks pure-IPv6 uncovered ASN as PR-eligible", func(t *testing.T) {
		ru, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
		empty := ipset.Space{}
		masks := ResearchCoverageMasks{
			RU: &ru, Private: &empty, Effective: &empty, Mandatory: &empty, Admission: &empty,
			DatSHA: "dat-sha", MaskSHA: "mask-sha",
		}
		eval, err := EvaluateDiscoveryCandidateValue(DiscoveryCandidateInput{
			ASN:          64512,
			Organization: "Example RU Bank",
			Country:      "RU",
			IPv4Prefixes: []string{"192.0.2.0/24"},    // already 100% covered in RU
			IPv6Prefixes: []string{"2001:db8:7::/48"}, // net-new IPv6
		}, masks, map[uint32]bool{}, map[uint32]bool{})
		if err != nil {
			t.Fatal(err)
		}
		if !eval.PREligible || eval.NoisyPRSuppressed || eval.NetUncoveredV4 != "0" || eval.NetUncoveredV6 == "0" {
			t.Fatalf("expected pure-IPv6 candidate PR-eligible, got %+v", eval)
		}
		if eval.Coverage["ipv6_only_gain"] != true {
			t.Fatalf("expected ipv6_only_gain=true, got %+v", eval.Coverage)
		}
	})

	t.Run("researchASN enriches broad < /48 IPv6 prefix with BGP more-specifics", func(t *testing.T) {
		fetch := func(endpoint string) (map[string]any, error) {
			u, _ := url.Parse(endpoint)
			res := u.Query().Get("resource")
			ripe := func(data map[string]any) map[string]any {
				data["resource"] = res
				return map[string]any{"status": "ok", "data": data}
			}
			switch {
			case strings.Contains(endpoint, "/as-overview/"):
				return ripe(map[string]any{"holder": "Example Bank", "country": "RU", "announced": true}), nil
			case strings.Contains(endpoint, "/announced-prefixes/"):
				return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "2001:db8:100::/40"}}}), nil
			case strings.Contains(endpoint, "/rir-stats-country/"):
				return ripe(map[string]any{"located_resources": []any{map[string]any{"location": "RU"}}}), nil
			case strings.Contains(endpoint, "/routing-status/"):
				return ripe(map[string]any{"more_specifics": []any{
					map[string]any{"prefix": "2001:db8:100::/48", "origin": json.Number("64512")},
					map[string]any{"prefix": "2001:db8:101::/48", "origin": json.Number("64599")},
				}}), nil
			case u.Host == "rdap.db.ripe.net", strings.Contains(endpoint, "/whois/"), u.Host == "www.peeringdb.com", strings.Contains(endpoint, "/rpki-validation/"):
				return nil, fmt.Errorf("not needed for fixture")
			default:
				return nil, fmt.Errorf("unexpected %s", endpoint)
			}
		}
		ev := researchASN(context.Background(), 64512, fetch)
		ms, ok := ev["ipv6_more_specifics"].([]IPv6MoreSpecificsReport)
		if !ok || len(ms) != 1 || !ms[0].HasOriginConflict {
			t.Fatalf("expected ipv6_more_specifics conflict in research evidence, got %+v", ev["ipv6_more_specifics"])
		}
		conflicts, ok := ev["ipv6_more_specific_conflicts"].([]IPv6MoreSpecificRoute)
		if !ok || len(conflicts) != 1 || conflicts[0].OriginASN != 64599 {
			t.Fatalf("expected AS64599 more-specific conflict, got %+v", ev["ipv6_more_specific_conflicts"])
		}
	})
}

func TestResearchASNDetectsGlobalGuardIPv6SubprefixAndPopulatesCandidateFields(t *testing.T) {
	guards := map[uint32]bool{13335: true}
	makeFetch := func(country string, failRIR bool) JSONFetcher {
		return func(endpoint string) (map[string]any, error) {
			u, _ := url.Parse(endpoint)
			res := u.Query().Get("resource")
			ripe := func(data map[string]any) map[string]any {
				data["resource"] = res
				return map[string]any{"status": "ok", "data": data}
			}
			switch {
			case strings.Contains(endpoint, "/as-overview/"):
				return ripe(map[string]any{"holder": "BroadBank RU", "country": country, "announced": true}), nil
			case strings.Contains(endpoint, "/announced-prefixes/"):
				return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "2001:d00::/24"}}}), nil
			case strings.Contains(endpoint, "/rir-stats-country/"):
				if failRIR {
					return nil, fmt.Errorf("rir-stats unavailable")
				}
				return ripe(map[string]any{"located_resources": []any{map[string]any{"location": country}}}), nil
			case u.Host == "rdap.db.ripe.net":
				return map[string]any{
					"startAutnum": json.Number("64522"),
					"endAutnum":   json.Number("64522"),
					"name":        "BROADBANK-AS",
					"country":     country,
					"entities": []any{
						map[string]any{
							"handle": "ORG-BB1-RIPE",
							"roles":  []any{"registrant"},
							"vcardArray": []any{
								"vcard",
								[]any{
									[]any{"fn", map[string]any{}, "text", "BroadBank LLC"},
								},
							},
						},
					},
				}, nil
			case u.Host == "www.peeringdb.com":
				return map[string]any{
					"data": []any{
						map[string]any{
							"asn":       json.Number("64522"),
							"name":      "BroadBank",
							"info_type": "Enterprise",
							"website":   "https://broadbank.ru",
						},
					},
				}, nil
			case strings.Contains(endpoint, "/routing-status/"):
				return ripe(map[string]any{
					"more_specifics": []any{
						map[string]any{"prefix": "2001:db8:42::/48", "origin": json.Number("64522")},
						map[string]any{"prefix": "2001:db8:42:ff00::/56", "origin": json.Number("64599")},
						map[string]any{"prefix": "2001:db8:43::/48", "origin": json.Number("13335")},
					},
				}), nil
			default:
				return nil, fmt.Errorf("optional endpoint %s", endpoint)
			}
		}
	}

	t.Run("passes guards into FetchIPv6MoreSpecifics and populates candidate fields", func(t *testing.T) {
		ev := researchASN(context.Background(), 64522, makeFetch("RU", false), guards)
		if ev["has_global_guard_ipv6_subprefix"] != true {
			t.Fatalf("expected has_global_guard_ipv6_subprefix=true, got %+v", ev["has_global_guard_ipv6_subprefix"])
		}
		guardRoutes, ok := ev["ipv6_more_specific_global_guard_routes"].([]IPv6MoreSpecificRoute)
		if !ok || len(guardRoutes) != 1 || guardRoutes[0].OriginASN != 13335 || guardRoutes[0].Prefix != "2001:db8:43::/48" {
			t.Fatalf("expected AS13335 Global Guard route, got %+v", ev["ipv6_more_specific_global_guard_routes"])
		}
		msReports, ok := ev["ipv6_more_specifics"].([]IPv6MoreSpecificsReport)
		if !ok || len(msReports) != 1 || !msReports[0].HasGlobalGuardSubprefix || len(msReports[0].GlobalGuardRoutes) != 1 {
			t.Fatalf("expected HasGlobalGuardSubprefix on report, got %+v", msReports)
		}

		candidate := map[string]any{"asn": uint32(64522)}
		applyResearchEvidence(candidate, ev, map[uint32]bool{}, guards, researchCoverageMasks{})

		foreign, ok := candidate["foreign_ipv6_more_specifics"].([]string)
		if !ok || !slices.Equal(foreign, []string{"2001:db8:42:ff00::/56", "2001:db8:43::/48"}) {
			t.Fatalf("unexpected foreign_ipv6_more_specifics: %+v", candidate["foreign_ipv6_more_specifics"])
		}
		confirmed, ok := candidate["confirmed_ipv6_subprefixes"].([]ConfirmedIPv6Subprefix)
		if !ok || len(confirmed) != 1 || confirmed[0].Prefix != "2001:db8:42::/48" || confirmed[0].Country != "RU" || !confirmed[0].MoreSpecificBGP {
			t.Fatalf("unexpected confirmed_ipv6_subprefixes: %+v", candidate["confirmed_ipv6_subprefixes"])
		}
	})

	t.Run("does not fabricate confirmed_ipv6_subprefixes when mandatory source is unavailable", func(t *testing.T) {
		ev := researchASN(context.Background(), 64522, makeFetch("RU", true), guards)
		candidate := map[string]any{"asn": uint32(64522)}
		applyResearchEvidence(candidate, ev, map[uint32]bool{}, guards, researchCoverageMasks{})
		if candidate["confirmed_ipv6_subprefixes"] != nil {
			t.Fatalf("must not fabricate confirmed_ipv6_subprefixes on mandatory source outage: %+v", candidate["confirmed_ipv6_subprefixes"])
		}
		foreign, ok := candidate["foreign_ipv6_more_specifics"].([]string)
		if !ok || len(foreign) != 2 {
			t.Fatalf("foreign/guard exclusions should still be recorded: %+v", candidate["foreign_ipv6_more_specifics"])
		}
	})

	t.Run("buildASNResearch propagates guards and populates subprefix fields", func(t *testing.T) {
		discovery := map[string]any{
			"candidates": []map[string]any{
				{"asn": uint32(64522), "organization": "", "presumed_group": "", "discovery_sources": []string{}, "discovery_reasons": []string{}},
			},
		}
		_ = buildASNResearch(context.Background(), discovery, makeFetch("RU", false), 1, map[uint32]bool{}, guards, researchCoverageMasks{})
		cand := discovery["candidates"].([]map[string]any)[0]
		if _, ok := cand["confirmed_ipv6_subprefixes"].([]ConfirmedIPv6Subprefix); !ok {
			t.Fatalf("expected buildASNResearch to populate confirmed_ipv6_subprefixes, got %+v", cand["confirmed_ipv6_subprefixes"])
		}
		if foreign, ok := cand["foreign_ipv6_more_specifics"].([]string); !ok || len(foreign) != 2 {
			t.Fatalf("expected buildASNResearch to populate foreign_ipv6_more_specifics, got %+v", cand["foreign_ipv6_more_specifics"])
		}
	})
}
