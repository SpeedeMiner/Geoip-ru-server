package asn

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestDiscoverRIPERelatedStructuresAndSubsidiaryOrgs(t *testing.T) {
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		q := u.Query()
		switch q.Get("type-filter") {
		case "organisation":
			if q.Get("query-string") != "CORP-MNT" {
				t.Fatalf("unexpected org query: %s", endpoint)
			}
			return map[string]any{
				"objects": map[string]any{
					"object": []any{
						map[string]any{
							"type":        "organisation",
							"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "organisation", "value": "ORG-SUB1-RIPE"}}},
							"attributes": map[string]any{"attribute": []any{
								map[string]any{"name": "mnt-by", "value": "CORP-MNT"},
								map[string]any{"name": "org-name", "value": "Sub One LLC"},
								map[string]any{"name": "country", "value": "RU"},
							}},
						},
						map[string]any{
							"type":        "organisation",
							"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "organisation", "value": "ORG-FOREIGN-RIPE"}}},
							"attributes": map[string]any{"attribute": []any{
								map[string]any{"name": "mnt-by", "value": "OTHER-MNT"},
								map[string]any{"name": "org-name", "value": "Unrelated"},
							}},
						},
					},
				},
			}, nil
		case "aut-num":
			if q.Get("query-string") != "ORG-SUB1-RIPE" {
				t.Fatalf("unexpected aut-num query: %s", endpoint)
			}
			return map[string]any{
				"objects": map[string]any{
					"object": []any{
						map[string]any{
							"type":        "aut-num",
							"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": "AS64520"}}},
							"attributes": map[string]any{"attribute": []any{
								map[string]any{"name": "org", "value": "ORG-SUB1-RIPE"},
								map[string]any{"name": "as-name", "value": "SUB1-AS"},
								map[string]any{"name": "descr", "value": "Bank Subsidiary"},
								map[string]any{"name": "country", "value": "CY"},
							}},
						},
						map[string]any{
							"type":        "aut-num",
							"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": "AS64501"}}},
							"attributes": map[string]any{"attribute": []any{
								map[string]any{"name": "org", "value": "ORG-SUB1-RIPE"},
							}},
						},
					},
				},
			}, nil
		default:
			t.Fatalf("unexpected endpoint: %s", endpoint)
			return nil, nil
		}
	}

	got, warnings, err := DiscoverRIPERelatedStructures(context.Background(), "RIPE-NCC-END-MNT", "CorpGroup", nil, nil, fetch)
	if err != nil || len(got) != 0 || len(warnings) != 0 {
		t.Fatalf("generic RIR maintainer must be skipped: got=%v warnings=%v err=%v", got, warnings, err)
	}

	got, warnings, err = DiscoverRIPERelatedStructures(context.Background(), "CORP-MNT", "CorpGroup", map[uint32]bool{64501: true}, map[uint32]bool{}, fetch)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("unexpected error/warnings: warnings=%v err=%v", warnings, err)
	}
	if len(got) != 1 || got[0].ASN != 64520 || got[0].PresumedGroup != "CorpGroup" || got[0].Country != "CY" || !got[0].IsCorporateRelated || got[0].AutomaticAdmission {
		t.Fatalf("unexpected subsidiary candidates: %+v", got)
	}
	if !reflect.DeepEqual(got[0].DiscoverySources, []string{"corporate-group-related:CorpGroup", "ripe-db:subsidiary-org:ORG-SUB1-RIPE"}) {
		t.Fatalf("unexpected sources: %v", got[0].DiscoverySources)
	}

	// Verify discoverASNSeedsPage picks up mnt-lower/sponsoring-org and queues subsidiary ORG handles.
	state := map[string]any{"schema": researchStateSchema, "candidates": map[string]any{}}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	targets := []asnMonitorTarget{{asn: 64510, layer: "CORPORATE", group: "CorpGroup", entity: "Corp LLC"}}
	seedFetch := func(endpoint string) (map[string]any, error) {
		if strings.Contains(endpoint, "stat.ripe.net/data/whois") {
			return map[string]any{
				"status": "ok",
				"data": map[string]any{"records": []any{
					[]any{
						map[string]any{"key": "mnt-lower", "value": "CORP-LOWER-MNT"},
						map[string]any{"key": "sponsoring-org", "value": "ORG-SPON-RIPE"},
						map[string]any{"key": "mnt-lower", "value": "RIPE-NCC-HM-MNT"},
					},
				}},
			}, nil
		}
		if strings.Contains(endpoint, "inverse-attribute=mnt-by") {
			return map[string]any{
				"objects": map[string]any{"object": []any{
					map[string]any{
						"type":        "aut-num",
						"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": "AS64521"}}},
						"attributes": map[string]any{"attribute": []any{
							map[string]any{"name": "mnt-by", "value": "CORP-LOWER-MNT"},
							map[string]any{"name": "org", "value": "ORG-CHILD-RIPE"},
							map[string]any{"name": "as-name", "value": "CHILD-AS"},
							map[string]any{"name": "country", "value": "RU"},
						}},
					},
				}},
			}, nil
		}
		return map[string]any{"objects": map[string]any{"object": []any{}}}, nil
	}
	report, err := discoverASNSeedsPage(context.Background(), targets, map[uint32]bool{}, seedFetch, 10, "", state, now)
	if err != nil {
		t.Fatalf("discoverASNSeedsPage failed: %v", err)
	}
	if report["status"] != "PASS" {
		t.Fatalf("unexpected report status: %+v", report)
	}
	history := state["handle_states"].(map[string]any)
	childEntry, ok := history["ORG-CHILD-RIPE"].(map[string]any)
	if !ok || childEntry["status"] != "deferred" || childEntry["source_kind"] != "subsidiary_org" {
		t.Fatalf("expected subsidiary ORG-CHILD-RIPE queued as deferred, got %+v", history)
	}
	if _, ok := history["ORG-SPON-RIPE"]; !ok {
		t.Fatalf("expected sponsoring-org ORG-SPON-RIPE discovered, got %+v", history)
	}
	if _, ok := history["RIPE-NCC-HM-MNT"]; ok {
		t.Fatalf("generic RIR mnt-lower must be ignored, got %+v", history)
	}
}

func TestDiscoverPeeringDBRussianIXPs(t *testing.T) {
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		rows := []map[string]any{}
		if req.URL.Query().Get("ix_id") == "100" {
			rows = append(rows,
				map[string]any{"asn": 64530, "ix_id": 100, "name": "MSK-IX Moscow: ForeignRU", "status": "ok", "operational": true},
				map[string]any{"asn": 64531, "ix_id": 100, "name": "MSK-IX Moscow: RegionalOp", "status": "ok", "operational": true},
				map[string]any{"asn": 174, "ix_id": 100, "name": "MSK-IX Moscow: Cogent", "status": "ok", "operational": true},
				map[string]any{"asn": 64599, "ix_id": 100, "name": "MSK-IX Moscow: Guarded", "status": "ok", "operational": true},
			)
		}
		return 200, map[string]any{"data": rows}
	})
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		res := u.Query().Get("resource")
		country := "RU"
		if res == "AS64530" {
			country = "NL"
		}
		return map[string]any{"status": "ok", "data": map[string]any{
			"located_resources": []any{map[string]any{"resource": res, "location": country}},
			"parameters":        map[string]any{"query_resource": res},
		}}, nil
	}
	got, warnings, err := DiscoverPeeringDBRussianIXPs(context.Background(), nil, map[uint32]bool{64599: true}, client, fetch, func(context.Context, time.Duration) error { return nil })
	if err != nil || len(warnings) != 0 || len(got) != 2 {
		t.Fatalf("unexpected result: got=%+v warnings=%v err=%v", got, warnings, err)
	}
	if got[0].ASN != 64530 || got[0].Country != "NL" || got[0].DiscoverySources[0] != "peeringdb:ixp:MSK-IX" {
		t.Fatalf("unexpected foreign IXP member: %+v", got[0])
	}
	cats0, _ := ClassifyDiscoveryPriority(got[0])
	if !containsString(cats0, PriorityForeignRegisteredRU) {
		t.Fatalf("expected FOREIGN_REGISTERED_RU_COMPANY, got %v", cats0)
	}
	if got[1].ASN != 64531 || got[1].Country != "RU" || got[1].DiscoverySources[0] != "peeringdb:ru-ixp-member:MSK-IX" {
		t.Fatalf("unexpected regional IXP member: %+v", got[1])
	}
	cats1, _ := ClassifyDiscoveryPriority(got[1])
	if !containsString(cats1, PriorityRegionalOperator) {
		t.Fatalf("expected REGIONAL_OPERATOR, got %v", cats1)
	}
}

func TestDiscoverBGPNewRoutesAndOriginChanges(t *testing.T) {
	baseline := []BGPPrefixOrigin{
		{Prefix: "198.51.100.0/24", OriginASN: 64501, Source: "ripe-ris"},
		{Prefix: "2001:db8:10::/48", OriginASN: 64502, Source: "routeviews"},
	}
	current := []BGPPrefixOrigin{
		{Prefix: "198.51.100.0/24", OriginASN: 64550, Source: "ripe-ris"},
		{Prefix: "203.0.113.0/24", OriginASN: 64501, Source: "routeviews"},
		{Prefix: "2001:db8:10::/48", OriginASN: 64502, Source: "routeviews"},
		{Prefix: "192.0.2.0/24", OriginASN: 64599, Source: "ripe-ris"},
	}
	known := map[uint32]bool{64501: true, 64502: true}
	guards := map[uint32]bool{64599: true}
	groups := map[uint32]string{64501: "AlphaGroup"}

	got, err := DiscoverBGPNewRoutesAndOriginChanges(baseline, current, known, guards, groups)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %+v", got)
	}
	if got[0].ASN != 64501 || !got[0].IsKnownASN || !reflect.DeepEqual(got[0].IPv4Prefixes, []string{"203.0.113.0/24"}) {
		t.Fatalf("unexpected known ASN new route: %+v", got[0])
	}
	cats0, _ := ClassifyDiscoveryPriority(got[0])
	if !containsString(cats0, PriorityKnownASNNewAnnouncement) {
		t.Fatalf("expected KNOWN_ASN_NEW_ANNOUNCEMENT, got %v", cats0)
	}
	if got[1].ASN != 64550 || got[1].PresumedGroup != "AlphaGroup" || !reflect.DeepEqual(got[1].PreviousOrigins, []uint32{64501}) || got[1].DiscoverySources[0] != "ripe-ris:origin-change" {
		t.Fatalf("unexpected origin change candidate: %+v", got[1])
	}

	if _, err := DiscoverBGPNewRoutesAndOriginChanges(nil, []BGPPrefixOrigin{{Prefix: "0.0.0.0/0", OriginASN: 64501}}, known, guards, groups); err == nil {
		t.Fatal("expected /0 prefix rejection")
	}
}

func TestDiscoverRIRAllocationsAndTransfers(t *testing.T) {
	delegated := strings.Join([]string{
		"# comment",
		"ripencc|RU|asn|64560|2|20261220|allocated",
		"ripencc|RU|asn|64562|1|20200101|allocated",
		"ripencc|DE|asn|64563|1|20261220|allocated",
	}, "\n")
	transfers := []RIRTransferRecord{
		{Registry: "ripencc", Country: "NL", ResourceType: "ipv4", Resource: "198.51.100.0/24", RecipientOrg: "AlphaGroup", RecipientASN: 64564, TransferDate: "2026-12-25"},
		{Registry: "ripencc", Country: "US", ResourceType: "ipv4", Resource: "198.51.101.0/24", RecipientOrg: "Unrelated Corp", RecipientASN: 64565, TransferDate: "2026-12-25"},
	}
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	got, err := DiscoverRIRAllocationsAndTransfers(strings.NewReader(delegated), transfers, since, map[uint32]bool{64561: true}, nil, map[string]string{"AlphaGroup": "AlphaGroup"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected AS64560 and AS64564, got %+v", got)
	}
	if got[0].ASN != 64560 || got[0].Country != "RU" || got[0].DiscoverySources[0] != "rir:allocation:ripencc:RU" {
		t.Fatalf("unexpected allocation: %+v", got[0])
	}
	if got[1].ASN != 64564 || got[1].PresumedGroup != "AlphaGroup" || !got[1].IsCorporateRelated || !reflect.DeepEqual(got[1].IPv4Prefixes, []string{"198.51.100.0/24"}) {
		t.Fatalf("unexpected transfer: %+v", got[1])
	}
}

func TestDiscoverOfficialPublications(t *testing.T) {
	pubs := []OfficialPublication{
		{Provider: "Cloud.ru", Category: PriorityRUCloud, Country: "RU", Format: "cidr", ASN: 64570, Body: strings.NewReader("# official\n198.51.100.0/24\n2001:db8:20::/48\n")},
		{Provider: "BYOIP Tenant", Category: PriorityBYOIPLeased, Country: "RU", Format: "geofeed", ASN: 64571, Body: strings.NewReader("203.0.113.0/24,RU,RU-MOW,Moscow\n192.0.2.0/24,DE,DE-BE,Berlin\n")},
		{Provider: "EdgeCenter CDN", Category: PriorityRUCDNDDOS, Country: "RU", Format: "json", ASN: 64572, Body: strings.NewReader(`{"ipv4_prefixes":["198.18.0.0/24"],"ipv6_prefixes":["2001:db8:30::/48"]}`)},
	}
	got, err := DiscoverOfficialPublications(pubs, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 publication candidates, got %+v", got)
	}
	if !got[1].IsBYOIPOrLeased || !reflect.DeepEqual(got[1].IPv4Prefixes, []string{"203.0.113.0/24"}) {
		t.Fatalf("geofeed country filter or BYOIP flag failed: %+v", got[1])
	}
	if _, err := DiscoverOfficialPublications([]OfficialPublication{{Provider: "Bad", Format: "cidr", ASN: 64573, Body: strings.NewReader("0.0.0.0/0\n")}}, nil, nil); err == nil {
		t.Fatal("expected /0 rejection")
	}
}

func TestDiscoverOfficialPublicationsGeofeedSkipsHostBits(t *testing.T) {
	pub := OfficialPublication{
		Provider: "Timeweb",
		Country:  "RU",
		Format:   "geofeed",
		ASN:      9123,
		Body: strings.NewReader("198.51.100.0/24,RU\n" +
			"2a03:6f00:1::1/96,RU\n" +
			"2001:db8:20::/48,RU\n"),
	}
	got, err := DiscoverOfficialPublications([]OfficialPublication{pub}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected one publication candidate, got %+v", got)
	}
	if !reflect.DeepEqual(got[0].IPv4Prefixes, []string{"198.51.100.0/24"}) ||
		!reflect.DeepEqual(got[0].IPv6Prefixes, []string{"2001:db8:20::/48"}) {
		t.Fatalf("unexpected geofeed prefixes: IPv4 %v, IPv6 %v", got[0].IPv4Prefixes, got[0].IPv6Prefixes)
	}
}

func TestDiscoverOfficialPublicationsGeofeedRejectsInvalidPrefixes(t *testing.T) {
	for _, prefix := range []string{"0.0.0.0/0", "::/0", "::1/0", "not-a-prefix"} {
		t.Run(prefix, func(t *testing.T) {
			pub := OfficialPublication{
				Provider: "Bad",
				Country:  "RU",
				Format:   "geofeed",
				ASN:      64573,
				Body:     strings.NewReader("198.51.100.0/24,RU\n" + prefix + ",RU\n"),
			}
			if got, err := DiscoverOfficialPublications([]OfficialPublication{pub}, nil, nil); err == nil || got != nil {
				t.Fatalf("expected the batch to fail on %q, got %+v, %v", prefix, got, err)
			}
		})
	}
}

func TestDiscoverConfirmedCorporateGroupRelated(t *testing.T) {
	targets := []MonitorTarget{{ASN: 64501, Layer: "CORPORATE", Group: "Sber", Entity: "PJSC Sberbank"}}
	inputs := []DiscoveryCandidateInput{
		{ASN: 64580, Organization: "LLC Sberbank", Country: "CY"},
		{ASN: 64581, Organization: "Unrelated Corp", Country: "RU"},
	}
	got := DiscoverConfirmedCorporateGroupRelated(inputs, targets, nil)
	if len(got) != 1 || got[0].ASN != 64580 || got[0].PresumedGroup != "Sber" || !got[0].IsCorporateRelated {
		t.Fatalf("unexpected correlated candidates: %+v", got)
	}
}

func TestClassifyDiscoveryPriorityAllSevenDirections(t *testing.T) {
	cases := []struct {
		name string
		in   DiscoveryCandidateInput
		want string
	}{
		{"foreign RU", DiscoveryCandidateInput{Country: "NL", DiscoverySources: []string{"peeringdb:ixp:MSK-IX"}}, PriorityForeignRegisteredRU},
		{"bank marketplace gov", DiscoveryCandidateInput{Organization: "Ozon Bank LLC", Country: "RU"}, PriorityBankMarketplaceGov},
		{"ru cloud", DiscoveryCandidateInput{Organization: "Yandex Cloud", Country: "RU"}, PriorityRUCloud},
		{"byoip leased", DiscoveryCandidateInput{Organization: "Tenant", IsBYOIPOrLeased: true}, PriorityBYOIPLeased},
		{"regional operator", DiscoveryCandidateInput{Organization: "Ufanet Telecom", Country: "RU"}, PriorityRegionalOperator},
		{"ru cdn ddos", DiscoveryCandidateInput{Organization: "Qrator Labs", Country: "RU"}, PriorityRUCDNDDOS},
		{"known asn new announcement", DiscoveryCandidateInput{IsKnownASN: true, IPv4Prefixes: []string{"198.51.100.0/24"}, DiscoverySources: []string{"ripe-ris:new-route"}}, PriorityKnownASNNewAnnouncement},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cats, rank := ClassifyDiscoveryPriority(tc.in)
			if !containsString(cats, tc.want) || rank < 1 || rank > 7 {
				t.Fatalf("expected %s, got cats=%v rank=%d", tc.want, cats, rank)
			}
		})
	}
}

func TestEvaluateDiscoveryCandidateNetDeltaAfterAllExclusions(t *testing.T) {
	mustSpace := func(cidrs ...string) ipset.Space {
		ps := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			ps = append(ps, netip.MustParsePrefix(c))
		}
		s, err := ipset.FromPrefixes(ps)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ru := mustSpace("192.0.2.0/24", "2001:db8:1::/48")
	priv := mustSpace("198.51.100.0/26", "2001:db8:2::/50")
	eff := mustSpace("198.51.100.64/26", "2001:db8:2:4000::/50")
	mand := mustSpace("198.51.100.128/26", "2001:db8:2:8000::/50")
	adm := mustSpace("198.51.100.192/26", "2001:db8:2:c000::/50")
	masks := ResearchCoverageMasks{RU: &ru, Private: &priv, Effective: &eff, Mandatory: &mand, Admission: &adm, DatSHA: "fixture-dat", MaskSHA: "fixture-masks"}

	// Case 1: Partially excluded candidate -> exact remaining IPv4 and IPv6 delta.
	effHalf := mustSpace("198.51.100.64/26")
	partialMasks := masks
	partialMasks.Effective = &effHalf
	partialMasks.Admission = &ipset.Space{}
	inPartial := DiscoveryCandidateInput{
		ASN:          64590,
		Organization: "Example Bank",
		Country:      "RU",
		IPv4Prefixes: []string{"198.51.100.0/24"}, // 256 - 64 (priv) - 64 (eff) - 64 (mand) = 64
		IPv6Prefixes: []string{"2001:db8:2::/48"}, // 2^80 - 2^78 (priv) - 2^78 (mand) = 2^79
	}
	evalPartial, err := EvaluateDiscoveryCandidateValue(inPartial, partialMasks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantV6 := "604462909807314587353088" // 2^79
	if evalPartial.NetUncoveredV4 != "64" || evalPartial.NetUncoveredV6 != wantV6 || !evalPartial.PREligible || evalPartial.NoisyPRSuppressed || evalPartial.AutomaticAdmission {
		t.Fatalf("unexpected partial post-exclusion evaluation: %+v", evalPartial)
	}

	// Case 2: Uncovered in RU, but 100% removed by Private U Effective U Mandatory U Admission -> MONITORING_ONLY, no PR.
	inExcluded := DiscoveryCandidateInput{
		ASN:          64591,
		Organization: "Example Corp",
		Country:      "RU",
		IPv4Prefixes: []string{"198.51.100.0/24"},
		IPv6Prefixes: []string{"2001:db8:2::/48"},
	}
	evalExcluded, err := EvaluateDiscoveryCandidateValue(inExcluded, masks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if evalExcluded.NetUncoveredV4 != "0" || evalExcluded.NetUncoveredV6 != "0" || evalExcluded.Disposition != "MONITORING_ONLY" || evalExcluded.LifecycleStatus != "ALREADY_COVERED" || evalExcluded.MonitoringMode != "MONITORING_ONLY" || evalExcluded.PREligible || !evalExcluded.NoisyPRSuppressed {
		t.Fatalf("expected monitoring-only with suppressed noisy PR, got %+v", evalExcluded)
	}

	// Case 3: Incomplete masks -> UNKNOWN_COVERAGE, never PR eligible.
	incomplete := masks
	incomplete.Admission = nil
	evalUnknown, err := EvaluateDiscoveryCandidateValue(inExcluded, incomplete, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if evalUnknown.Disposition != "UNKNOWN_COVERAGE" || evalUnknown.PREligible {
		t.Fatalf("expected UNKNOWN_COVERAGE, got %+v", evalUnknown)
	}
}

func TestSharedHostingRemainsClassificationOnly(t *testing.T) {
	in := DiscoveryCandidateInput{
		ASN:          64592,
		Organization: "Acme Technologies Shared Hosting",
		Country:      "RU",
		Description:  "Virtual hosting and VPS provider",
		IPv4Prefixes: []string{"203.0.113.0/24"},
	}
	masks := ResearchCoverageMasks{RU: &ipset.Space{}, Private: &ipset.Space{}, Effective: &ipset.Space{}, Mandatory: &ipset.Space{}, Admission: &ipset.Space{}, DatSHA: "d", MaskSHA: "m"}
	eval, err := EvaluateDiscoveryCandidateValue(in, masks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if eval.RecommendedClass != "SHARED_INFRA" || eval.AdmissionMode != "classification-only" || !eval.ClassificationOnly || eval.DirectAuthority || eval.PREligible || eval.Disposition != "CLASSIFICATION_ONLY_REVIEW" {
		t.Fatalf("shared hosting must remain classification-only: %+v", eval)
	}

	// Also verify evaluateResearchCandidate keeps shared hosting strictly SHARED_INFRA / classification-only.
	const stamp = "2027-01-01T10:00:00Z"
	ev := map[string]any{
		"asn":                  uint32(64592),
		"org_name":             "Acme Technologies Shared Hosting",
		"holder":               "Acme Technologies Shared Hosting",
		"registration_country": "RU",
		"fetched_at":           stamp,
		"sources":              []string{"rdap:ripe-autnum", "ripestat:announced-prefixes", "ripestat:rir-stats-country", "peeringdb:net"},
		"ipv4_prefixes":        []string{"203.0.113.0/24"},
		"ipv6_prefixes":        []string{},
		"country_signals": []map[string]string{
			{"source": "ripestat:rir-stats-country", "issuer": "RIR", "dataset": "DELEGATED", "upstream_lineage": "RIR_REGISTRATION", "source_family": "RIR_REGISTRATION", "target": "AS64592", "object_id": "AS64592", "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": "RU"},
			{"source": "peeringdb:website", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": "AS64592", "object_id": "AS64592", "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": "RU"},
		},
		"ownership_signals": []map[string]string{
			{"source": "rdap:ripe-autnum", "issuer": "RIPE_NCC", "dataset": "RDAP", "upstream_lineage": "RIR_REGISTRATION", "source_family": "RIR_REGISTRATION", "target": "AS64592", "object_id": "AS64592", "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": "acme technologies shared hosting"},
			{"source": "peeringdb:net", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": "AS64592", "object_id": "AS64592", "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": "acme technologies shared hosting"},
		},
		"mandatory_source_errors": []string{},
	}
	res := evaluateResearchCandidate(ev, nil, nil)
	if res["recommended_class"] != "SHARED_INFRA" || res["admission_mode"] != "classification-only" || res["infrastructure_type"] != "HOSTING" {
		t.Fatalf("evaluateResearchCandidate must keep shared hosting classification-only: %+v", res)
	}
}

func TestProductionWorkflowIsolatedFromResearchAPIs(t *testing.T) {
	path := filepath.Join("..", "..", "..", ".github", "workflows", "geoip-v41.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read geoip-v41.yml: %v", err)
	}
	content := strings.ToLower(string(raw))
	forbidden := []string{
		"rest.db.ripe.net",
		"stat.ripe.net",
		"rdap.db.ripe.net",
		"peeringdb.com",
		"api.routeviews.org",
		"internetdb.shodan.io",
		"caida.org",
		"maint asn-audit",
		"maint asn-admission",
	}
	for _, token := range forbidden {
		if strings.Contains(content, token) {
			t.Fatalf("production workflow geoip-v41.yml must not reference research token %q", token)
		}
	}
}

func containsString(items []string, want string) bool {
	for _, s := range items {
		if s == want {
			return true
		}
	}
	return false
}

func TestSubsidiaryOrgTwoRunQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "discovery.json")
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	targets := []asnMonitorTarget{{asn: 64510, layer: "CORPORATE", group: "CorpGroup", entity: "Corp LLC"}}

	orgInverseQueried := false
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		q := u.Query()
		if strings.Contains(endpoint, "stat.ripe.net/data/whois") {
			return map[string]any{
				"status": "ok",
				"data": map[string]any{"records": []any{
					[]any{map[string]any{"key": "mnt-lower", "value": "CORP-LOWER-MNT"}},
				}},
			}, nil
		}
		if q.Get("inverse-attribute") == "mnt-by" && q.Get("query-string") == "CORP-LOWER-MNT" {
			return map[string]any{
				"objects": map[string]any{"object": []any{
					map[string]any{
						"type":        "aut-num",
						"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": "AS64521"}}},
						"attributes": map[string]any{"attribute": []any{
							map[string]any{"name": "mnt-by", "value": "CORP-LOWER-MNT"},
							map[string]any{"name": "org", "value": "ORG-CHILD-RIPE"},
							map[string]any{"name": "as-name", "value": "CHILD-PARENT-AS"},
							map[string]any{"name": "country", "value": "RU"},
						}},
					},
				}},
			}, nil
		}
		if q.Get("inverse-attribute") == "org" && q.Get("query-string") == "ORG-CHILD-RIPE" {
			orgInverseQueried = true
			return map[string]any{
				"objects": map[string]any{"object": []any{
					map[string]any{
						"type":        "aut-num",
						"primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": "AS64522"}}},
						"attributes": map[string]any{"attribute": []any{
							map[string]any{"name": "org", "value": "ORG-CHILD-RIPE"},
							map[string]any{"name": "as-name", "value": "CHILD-SUB-AS"},
							map[string]any{"name": "country", "value": "RU"},
						}},
					},
				}},
			}, nil
		}
		return map[string]any{"objects": map[string]any{"object": []any{}}}, nil
	}

	// Run 1: discovers CORP-LOWER-MNT -> AS64521 and queues ORG-CHILD-RIPE as subsidiary_org.
	state := discoveryTestState(t, path)
	report1, err := discoverASNSeedsPage(context.Background(), targets, map[uint32]bool{}, fetch, 4, path, state, now)
	if err != nil || report1["status"] != "PASS" {
		t.Fatalf("run 1 failed: report=%+v err=%v", report1, err)
	}
	history := state["handle_states"].(map[string]any)
	childEntry, ok := history["ORG-CHILD-RIPE"].(map[string]any)
	if !ok || childEntry["status"] != "deferred" || childEntry["source_kind"] != "subsidiary_org" {
		t.Fatalf("run 1 did not queue subsidiary ORG-CHILD-RIPE: %+v", history)
	}
	if _, ok := childEntry["whois_seeds"].(map[string]any)["64510"]; !ok {
		t.Fatalf("expected parent whois_seeds bound on ORG-CHILD-RIPE: %+v", childEntry)
	}

	// Run 2: reloads persisted state, re-queries seed AS64510 (which still only lists CORP-LOWER-MNT),
	// and must still query inverse-attribute=org for ORG-CHILD-RIPE and find AS64522.
	state2 := discoveryTestState(t, path)
	report2, err := discoverASNSeedsPage(context.Background(), targets, map[uint32]bool{}, fetch, 4, path, state2, now.Add(time.Hour))
	if err != nil || report2["status"] != "PASS" {
		t.Fatalf("run 2 failed: report=%+v err=%v", report2, err)
	}
	if !orgInverseQueried {
		t.Fatal("run 2 did not query inverse-attribute=org for ORG-CHILD-RIPE")
	}
	history2 := state2["handle_states"].(map[string]any)
	if got := history2["ORG-CHILD-RIPE"].(map[string]any)["status"]; got != "completed" {
		t.Fatalf("expected ORG-CHILD-RIPE completed after run 2, got %v", got)
	}
	candidates := state2["candidates"].(map[string]any)
	childCand, ok := candidates["64522"].(map[string]any)
	if !ok || childCand["automatic_admission"] != false {
		t.Fatalf("expected child AS64522 discovered and enqueued, got %+v", candidates)
	}
	if !containsString(researchStrings(childCand["evidence_sources"]), "ripe-db:inverse-org:ORG-CHILD-RIPE") {
		t.Fatalf("expected inverse-org source on AS64522, got %+v", childCand)
	}
}

func TestSharedHostingPriorityVsVerifiedRUCloudAndCDN(t *testing.T) {
	const stamp = "2027-01-01T10:00:00Z"
	makeEvidence := func(asn uint32, org, pdb string) map[string]any {
		subject := "AS64593"
		if asn == 64594 {
			subject = "AS64594"
		} else if asn == 64595 {
			subject = "AS64595"
		} else if asn == 64596 {
			subject = "AS64596"
		}
		return map[string]any{
			"asn":                  asn,
			"org_name":             org,
			"holder":               org,
			"org_handle":           "ORG-TEST-RIPE",
			"peeringdb_type":       pdb,
			"registration_country": "RU",
			"fetched_at":           stamp,
			"sources":              []string{"rdap:ripe-autnum", "ripestat:announced-prefixes", "ripestat:rir-stats-country", "peeringdb:net"},
			"ipv4_prefixes":        []string{"203.0.113.0/24"},
			"ipv6_prefixes":        []string{},
			"country_signals": []map[string]string{
				{"source": "ripestat:rir-stats-country", "issuer": "RIR", "dataset": "DELEGATED", "upstream_lineage": "RIR_REGISTRATION", "source_family": "RIR_REGISTRATION", "target": subject, "object_id": subject, "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": "RU"},
				{"source": "peeringdb:website", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": subject, "object_id": subject, "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": "RU"},
			},
			"ownership_signals": []map[string]string{
				{"source": "rdap:ripe-autnum", "issuer": "RIPE_NCC", "dataset": "RDAP", "upstream_lineage": "RIR_REGISTRATION", "source_family": "RIR_REGISTRATION", "target": subject, "object_id": subject, "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": strings.ToLower(org)},
				{"source": "peeringdb:net", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": subject, "object_id": subject, "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": strings.ToLower(org)},
			},
			"mandatory_source_errors": []string{},
		}
	}

	for _, tc := range []struct {
		name      string
		asn       uint32
		org       string
		pdb       string
		wantClass string
		wantInfra string
		wantMode  string
	}{
		{"selectel cloud colocation", 64593, "Selectel Cloud and Colocation", "Content", "LOCAL_CLOUD", "CLOUD", "protected"},
		{"timeweb cloud vps", 64594, "Timeweb Cloud VPS", "Content", "LOCAL_CLOUD", "CLOUD", "protected"},
		{"acme shared hosting vps", 64595, "Acme Technologies Shared Hosting / VPS", "", "SHARED_INFRA", "HOSTING", "classification-only"},
		{"qrator ddos colocation", 64596, "Qrator Labs DDoS Colocation", "Content", "SHARED_INFRA", "CDN", "classification-only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := evaluateResearchCandidate(makeEvidence(tc.asn, tc.org, tc.pdb), nil, nil)
			if res["recommended_class"] != tc.wantClass || res["infrastructure_type"] != tc.wantInfra || res["admission_mode"] != tc.wantMode || res["automatic_admission"] != false {
				t.Fatalf("got class=%v infra=%v mode=%v auto=%v; full=%+v", res["recommended_class"], res["infrastructure_type"], res["admission_mode"], res["automatic_admission"], res)
			}
		})
	}
}

func TestCoverageDiscoveryEdgeCaseFixes(t *testing.T) {
	// 1. Empty prefixes must return INACTIVE_MONITORING (not ALREADY_COVERED).
	masks := ResearchCoverageMasks{RU: &ipset.Space{}, Private: &ipset.Space{}, Effective: &ipset.Space{}, Mandatory: &ipset.Space{}, Admission: &ipset.Space{}, DatSHA: "d", MaskSHA: "m"}
	emptyEval, err := EvaluateDiscoveryCandidateValue(DiscoveryCandidateInput{ASN: 64601, Organization: "Quiet Corp", Country: "RU"}, masks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if emptyEval.Disposition != "INACTIVE_MONITORING" || emptyEval.LifecycleStatus != "INACTIVE_MONITORING" || emptyEval.PREligible || emptyEval.Reason != "no_announced_prefixes" {
		t.Fatalf("expected INACTIVE_MONITORING for empty prefixes, got %+v", emptyEval)
	}

	// 2. Known-ASN ipv4/ipv6 transfers must be retained with IsKnownASN=true and prefixes preserved.
	transfers := []RIRTransferRecord{
		{Registry: "ripencc", Country: "RU", ResourceType: "ipv4", Resource: "198.51.100.0/24", RecipientOrg: "Known Corp", RecipientASN: 64602, TransferDate: "2026-12-20"},
		{Registry: "ripencc", Country: "RU", ResourceType: "asn", Resource: "AS64602", RecipientOrg: "Known Corp", RecipientASN: 64602, TransferDate: "2026-12-20"},
	}
	trGot, err := DiscoverRIRAllocationsAndTransfers(nil, transfers, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), map[uint32]bool{64602: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(trGot) != 1 || trGot[0].ASN != 64602 || !trGot[0].IsKnownASN || !reflect.DeepEqual(trGot[0].IPv4Prefixes, []string{"198.51.100.0/24"}) {
		t.Fatalf("expected known-ASN ipv4 transfer preserved, got %+v", trGot)
	}

	// 3. Geofeed with wantCountry != "" must reject rows with empty country.
	pubs := []OfficialPublication{
		{
			Provider: "Geo Provider",
			Country:  "RU",
			Format:   "geofeed",
			ASN:      64603,
			Body:     strings.NewReader("203.0.113.0/24,RU,RU-MOW,Moscow\n192.0.2.0/24,,,Unknown\n198.51.100.0/24,DE,DE-BE,Berlin\n"),
		},
	}
	pubGot, err := DiscoverOfficialPublications(pubs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubGot) != 1 || !reflect.DeepEqual(pubGot[0].IPv4Prefixes, []string{"203.0.113.0/24"}) {
		t.Fatalf("geofeed must reject empty country when wantCountry is set, got %+v", pubGot)
	}

	// 4. ClassifyDiscoveryPriority must not auto-tag bank/cloud/shared hosting RU IXP members as REGIONAL_OPERATOR.
	for _, tc := range []struct {
		name    string
		in      DiscoveryCandidateInput
		wantCat string
	}{
		{"bank at RU IXP", DiscoveryCandidateInput{ASN: 64604, Organization: "Example Bank", Country: "RU", IsRussianIXPMember: true}, PriorityBankMarketplaceGov},
		{"cloud at RU IXP", DiscoveryCandidateInput{ASN: 64605, Organization: "Selectel Cloud", Country: "RU", IsRussianIXPMember: true}, PriorityRUCloud},
		{"shared hosting at RU IXP", DiscoveryCandidateInput{ASN: 64606, Organization: "Acme Shared Hosting", Country: "RU", IsRussianIXPMember: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cats, _ := ClassifyDiscoveryPriority(tc.in)
			if containsString(cats, PriorityRegionalOperator) {
				t.Fatalf("unexpected REGIONAL_OPERATOR for %s: %v", tc.name, cats)
			}
			if tc.wantCat != "" && !containsString(cats, tc.wantCat) {
				t.Fatalf("expected %s for %s, got %v", tc.wantCat, tc.name, cats)
			}
		})
	}
}

func TestRunASNAuditWithCoverageDiscoveryWiring(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	relDir := filepath.Join(tmp, "release")
	pubsDir := filepath.Join(tmp, "pubs")
	for _, d := range []string{dataDir, relDir, pubsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mustSHA := func(p string) string {
		s, err := replay.SHA256FileHex(p)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Minimal dataDir files required by readASNMonitorTargets and loadResearchCoverageFrom.
	write(dataDir, "v41-global-infrastructure-asns.tsv", "64999\tGlobalGuard\thttps://example.com\n")
	write(dataDir, "geoip_RU_company_asns.tsv", "AS64501\tAlphaGroup\tAlpha Bank LLC\thttps://example.com/alpha\n")
	write(dataDir, "geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64501\tCORE_CORPORATE\tAlphaGroup\tDedicated\n")
	write(dataDir, "v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64502\tOverlaySvc\tRU\tverified\t2026-12-01\thttps://example.com\t-\n")
	write(dataDir, "v41-reviewed-rkn-ip-records.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n")
	tgPath := write(dataDir, "v41-telegram-official-cidrs.txt", "149.154.160.0/20\n2001:67c:4e8::/48\n")
	regAdmPath := write(dataDir, "v41-regional-admission-exclusions.tsv", "prefix\treason\n")
	v6AdmPath := write(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv", "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n")

	// Minimal releaseDir with valid geoip_RU.dat covering 192.0.2.0/24.
	priv, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48")})
	if err != nil {
		t.Fatal(err)
	}
	datBytes, err := emit.EncodeDAT(priv, ru)
	if err != nil {
		t.Fatal(err)
	}
	datPath := filepath.Join(relDir, "geoip_RU.dat")
	if err := os.WriteFile(datPath, datBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	exclPath := write(relDir, "geoip_RU_v41_blocked_ip_exclusions.txt", "198.51.100.0/24 # sources=test\n")
	write(relDir, "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum", mustSHA(exclPath)+"  geoip_RU_v41_blocked_ip_exclusions.txt\n")

	// Minimal v41-block-inputs.tar.gz containing an empty antifilter-subnet.lst.
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "antifilter-subnet.lst", Mode: 0o644, Size: 0}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relDir, "v41-block-inputs.tar.gz"), tarBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	datSHA := mustSHA(datPath)
	manContent := `{
		"schema": 2,
		"core_blocks": true,
		"output_sha256": "` + datSHA + `",
		"telegram_official": {"input_sha256": "` + mustSHA(tgPath) + `"},
		"regional_admission_exclusions": {"role": "` + gate.DirectAdmissionRole + `", "records": []},
		"reviewed_ipv6_admission_exclusions": {"role": "` + gate.DirectAdmissionRole + `", "records": []},
		"input_sha256": {
			"regional_admission_exclusions": "` + mustSHA(regAdmPath) + `",
			"reviewed_ipv6_admission_exclusions": "` + mustSHA(v6AdmPath) + `"
		}
	}`
	manPath := write(relDir, "geoip_RU_v41_manifest.json", manContent)
	datAsset, err := replay.DescribeAsset(datPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	manAsset, err := replay.DescribeAsset(manPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	relMan := replay.ReleaseManifest{
		Schema:       replay.SchemaV2,
		SourceCommit: strings.Repeat("a", 40),
		WorkflowRun:  "12345",
		RunAttempt:   1,
		Assets: map[string]replay.ReleaseAsset{
			"geoip_RU.dat":               datAsset,
			"geoip_RU_v41_manifest.json": manAsset,
		},
	}
	for _, name := range replay.SnapshotAssets {
		if _, exists := relMan.Assets[name]; exists {
			continue
		}
		p := filepath.Join(relDir, name)
		if _, statErr := os.Stat(p); os.IsNotExist(statErr) {
			write(relDir, name, "x\n")
		}
		asset, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
		relMan.Assets[name] = asset
	}
	relManBytes, err := json.Marshal(relMan)
	if err != nil {
		t.Fatal(err)
	}
	write(relDir, replay.ReleaseManifestName, string(relManBytes))

	// Offline discovery feeds:
	// - BGP: AS64501 (known) new route 203.0.113.0/24 (uncovered -> REVIEW_CANDIDATE)
	// - RIR delegated: AS64700 (new RU ASN allocation, no prefixes -> INACTIVE_MONITORING)
	// - RIR transfer: AS64701 (new RU transfer of 192.0.2.0/24, fully covered by RU DAT -> ALREADY_COVERED / suppressed)
	// - Official pub: AS64702 (Yandex Cloud, uncovered 198.18.0.0/24 -> REVIEW_CANDIDATE, RU_CLOUD)
	bgpBase := write(tmp, "bgp_base.json", `[{"prefix":"192.0.2.0/24","origin_asn":64501,"source":"ripe-ris"}]`)
	bgpCur := write(tmp, "bgp_cur.json", `[{"prefix":"192.0.2.0/24","origin_asn":64501,"source":"ripe-ris"},{"prefix":"203.0.113.0/24","origin_asn":64501,"source":"routeviews"}]`)
	rirDel := write(tmp, "delegated.txt", "ripencc|RU|asn|64700|1|20261220|allocated\n")
	rirTr := write(tmp, "transfers.json", `[{"registry":"ripencc","country":"RU","resource_type":"ipv4","resource":"192.0.2.0/24","recipient_org":"Covered Corp","recipient_asn":64701,"transfer_date":"2026-12-20"}]`)
	write(pubsDir, "yandex_cloud.json", `{"provider":"Yandex Cloud","country":"RU","format":"json","asn":64702,"ipv4_prefixes":["198.18.0.0/24"]}`)

	// Mock HTTP client: PeeringDB returns empty data, RIPE returns empty valid responses.
	mockClient := ixpTestClient(t, func(req *http.Request) (int, any) {
		switch {
		case req.URL.Host == "www.peeringdb.com":
			return 200, map[string]any{"data": []any{}}
		case strings.Contains(req.URL.Path, "as-overview"):
			return 200, map[string]any{"status": "ok", "data": map[string]any{"holder": "Test", "country": "RU", "announced": true}}
		case strings.Contains(req.URL.Path, "announced-prefixes"):
			return 200, map[string]any{"status": "ok", "data": map[string]any{"prefixes": []any{}}}
		case strings.Contains(req.URL.Path, "whois"):
			return 200, map[string]any{"status": "ok", "data": map[string]any{"records": []any{}}}
		case req.URL.Host == "rest.db.ripe.net":
			return 200, map[string]any{"objects": map[string]any{"object": []any{}}}
		default:
			return 200, map[string]any{"status": "ok", "data": map[string]any{}}
		}
	})

	statePath := filepath.Join(tmp, "v42-asn-research-state.json")
	outPath := filepath.Join(tmp, "report.json")
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	hard, hardErr := discoveryinput.ReadDiscoveryBlockFeed(relDir, dataDir, filepath.Join(relDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
	checkMasks := loadResearchCoverageFrom(relDir, dataDir, &hard)
	if hardErr != nil || len(checkMasks.Errors) > 0 {
		t.Fatalf("fixture masks invalid: hardErr=%v masksErrors=%v", hardErr, checkMasks.Errors)
	}

	err = RunASNAuditWithOptions(ASNAuditOptions{
		StatePath:               statePath,
		ReleaseDir:              relDir,
		DataDir:                 dataDir,
		OutPath:                 outPath,
		BGPBaselinePath:         bgpBase,
		BGPCurrentPath:          bgpCur,
		RIRDelegatedPath:        rirDel,
		RIRTransfersPath:        rirTr,
		OfficialPublicationsDir: pubsDir,
		MaxDiscoveryQueries:     2,
		SetMaxDiscovery:         true,
		MaxResearch:             0,
		HTTPClient:              mockClient,
		Now:                     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunASNAuditWithOptions failed: %v", err)
	}

	report, err := readJSONMap(outPath)
	if err != nil {
		t.Fatal(err)
	}
	disc := report["discovery"].(map[string]any)
	covDisc := disc["coverage_discovery"].(map[string]any)
	if covDisc["masks_complete"] != true {
		t.Fatalf("expected masks_complete=true, got %+v (release err checks)", covDisc)
	}
	if fmt.Sprint(covDisc["suppressed_covered"]) != "1" || fmt.Sprint(covDisc["inactive_monitoring"]) != "1" || fmt.Sprint(covDisc["reviewable"]) != "2" {
		t.Fatalf("unexpected coverage_discovery summary: %+v", covDisc)
	}

	state, err := loadResearchProgress(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cands := state["candidates"].(map[string]any)

	// Fully covered AS64701 must be suppressed as ALREADY_COVERED / MONITORING_ONLY.
	covered := cands["64701"].(map[string]any)
	if covered["lifecycle_status"] != "ALREADY_COVERED" || covered["monitoring_mode"] != "MONITORING_ONLY" || covered["noisy_pr_suppressed"] != true || covered["pr_eligible"] != false || covered["automatic_admission"] != false {
		t.Fatalf("expected AS64701 suppressed as ALREADY_COVERED, got %+v", covered)
	}

	// No-prefix AS64700 must be INACTIVE_MONITORING.
	inactive := cands["64700"].(map[string]any)
	if inactive["lifecycle_status"] != "INACTIVE_MONITORING" || inactive["pr_eligible"] != false || inactive["automatic_admission"] != false {
		t.Fatalf("expected AS64700 INACTIVE_MONITORING, got %+v", inactive)
	}

	// Uncovered AS64501 (BGP new route) must carry KNOWN_ASN_NEW_ANNOUNCEMENT and rank.
	bgpCand := cands["64501"].(map[string]any)
	if !containsString(researchStrings(bgpCand["priority_categories"]), PriorityKnownASNNewAnnouncement) || fmt.Sprint(bgpCand["priority_rank"]) != "7" || bgpCand["automatic_admission"] != false {
		t.Fatalf("unexpected AS64501 priority metadata: %+v", bgpCand)
	}

	// Uncovered AS64702 (official publication) must carry RU_CLOUD and rank 3.
	pubCand := cands["64702"].(map[string]any)
	if !containsString(researchStrings(pubCand["priority_categories"]), PriorityRUCloud) || fmt.Sprint(pubCand["priority_rank"]) != "3" || pubCand["automatic_admission"] != false {
		t.Fatalf("unexpected AS64702 priority metadata: %+v", pubCand)
	}
}
