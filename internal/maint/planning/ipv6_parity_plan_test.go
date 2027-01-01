package planning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
)

func setupIPv6ParityAdmissionFixtures(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		companyPlanFile:                      "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64496\tExisting\tExisting Corp\thttps://stat.ripe.net/AS64496\n",
		policyPlanFile:                       "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64496\tCORE_CORPORATE\tExisting\tDedicated corporate/first-party origin\n",
		overlayPlanFile:                      "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64497\tOverlaySvc\tRU\tOverlay test\t2026-12-01\thttps://stat.ripe.net/AS64497\t-\n",
		"v41-global-infrastructure-asns.tsv": "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.com\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	companyTXT := filepath.Join(root, companyTXTPlanFile)
	if err := os.WriteFile(companyTXT, []byte(files[companyPlanFile]), 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, companyTXT
}

func TestAdmissionPlanPureIPv6ContributionCreatesPR(t *testing.T) {
	dataDir, companyTXT := setupIPv6ParityAdmissionFixtures(t)
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	t.Run("SHARED_INFRA with zero IPv4 delta and positive IPv6 gain is not deferred", func(t *testing.T) {
		dir := t.TempDir()
		statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
		cand := makeAdmissionStateCandidate(64520, now, "IPv6ISP", "IPv6ISP", "SHARED_INFRA", []string{"198.51.100.0/24"}, []string{"2001:db8:20::/48"}, 0)
		cand["coverage"] = map[string]any{
			"coverage_status":               "EXACT",
			"announced_v4_ips":              256,
			"uncovered_v4_ips":              0,
			"uncovered_v6_ips":              "1208925819614629174706176",
			"potentially_admissible_v4_ips": 0,
			"potentially_admissible_v6_ips": "1208925819614629174706176",
		}
		if err := writeJSON(statePath, map[string]any{"candidates": map[string]any{"64520": cand}}); err != nil {
			t.Fatal(err)
		}
		opts := ASNAdmissionPlanOptions{
			StatePath:      statePath,
			DataDir:        dataDir,
			CompanyTXTPath: companyTXT,
			OutPath:        planPath,
			BaseSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Now:            func() time.Time { return now },
		}
		if err := RunASNAdmissionPlanWithOptions(opts); err != nil {
			t.Fatal(err)
		}
		plan, err := readJSONMap(planPath)
		if err != nil {
			t.Fatal(err)
		}
		if plan["has_changes"] != true {
			t.Fatalf("expected pure-IPv6 SHARED_INFRA plan to produce PR changes, got %+v", plan)
		}
		if plan["ipv6_only_batch"] != true {
			t.Fatalf("expected ipv6_only_batch=true, got %+v", plan["ipv6_only_batch"])
		}
		if fmt.Sprint(plan["batch_uncovered_v4_ips"]) != "0" {
			t.Fatalf("expected batch_uncovered_v4_ips=0, got %v", plan["batch_uncovered_v4_ips"])
		}
		if fmt.Sprint(plan["batch_uncovered_v6_ips"]) != "1208925819614629174706176" {
			t.Fatalf("unexpected batch_uncovered_v6_ips=%v", plan["batch_uncovered_v6_ips"])
		}
		if plan["reason"] == "deferred_shared_infra_batch" {
			t.Fatal("pure-IPv6 SHARED_INFRA candidate must not be deferred")
		}
	})

	t.Run("IPv6-only CORE_CORPORATE ASN with empty IPv4 prefixes creates PR", func(t *testing.T) {
		dir := t.TempDir()
		statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
		cand := makeAdmissionStateCandidate(64521, now, "IPv6Corp", "IPv6Corp", "CORE_CORPORATE", []string{}, []string{"2001:db8:21::/48"}, 0)
		cand["coverage"] = map[string]any{
			"coverage_status":               "EXACT",
			"announced_v4_ips":              0,
			"uncovered_v4_ips":              0,
			"uncovered_v6_ips":              "1208925819614629174706176",
			"potentially_admissible_v4_ips": 0,
			"potentially_admissible_v6_ips": "1208925819614629174706176",
		}
		if err := writeJSON(statePath, map[string]any{"candidates": map[string]any{"64521": cand}}); err != nil {
			t.Fatal(err)
		}
		opts := ASNAdmissionPlanOptions{
			StatePath:      statePath,
			DataDir:        dataDir,
			CompanyTXTPath: companyTXT,
			OutPath:        planPath,
			BaseSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Now:            func() time.Time { return now },
		}
		if err := RunASNAdmissionPlanWithOptions(opts); err != nil {
			t.Fatal(err)
		}
		plan, err := readJSONMap(planPath)
		if err != nil {
			t.Fatal(err)
		}
		if plan["has_changes"] != true || plan["ipv6_only_batch"] != true {
			t.Fatalf("expected IPv6-only CORE_CORPORATE PR plan, got %+v", plan)
		}
		if fmt.Sprint(plan["batch_protected_v6_slash48_units"]) != "1" {
			t.Fatalf("expected batch_protected_v6_slash48_units=1, got %v", plan["batch_protected_v6_slash48_units"])
		}
	})
}

func TestAdmissionPlanBroadIPv6PreservesOnlyConfirmedSubprefixes(t *testing.T) {
	dataDir, companyTXT := setupIPv6ParityAdmissionFixtures(t)
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")

	// Broad /24 announcement must NOT be admitted as a whole ASN, while its
	// confirmed /48 subprefix is safely preserved in scoped_ipv6_subprefix_preservation.
	cand := makeAdmissionStateCandidate(64522, now, "BroadNet", "BroadNet", "CORE_CORPORATE", []string{}, []string{"2001:d00::/24"}, 0)
	cand["coverage"] = map[string]any{
		"coverage_status":  "EXACT",
		"announced_v4_ips": 0,
		"uncovered_v4_ips": 0,
		"uncovered_v6_ips": "1000000",
	}
	cand["confirmed_ipv6_subprefixes"] = []maintasn.ConfirmedIPv6Subprefix{
		{
			Prefix:              "2001:db8:42::/48",
			OriginASN:           64522,
			Country:             "RU",
			IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING"},
			MoreSpecificBGP:     true,
		},
		{
			Prefix:              "2001:db8:43::/48",
			OriginASN:           64522,
			Country:             "RU",
			IndependentFamilies: []string{"BGP_ROUTING"}, // unconfirmed
		},
	}
	if err := writeJSON(statePath, map[string]any{"candidates": map[string]any{"64522": cand}}); err != nil {
		t.Fatal(err)
	}
	opts := ASNAdmissionPlanOptions{
		StatePath:      statePath,
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		OutPath:        planPath,
		BaseSHA:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Now:            func() time.Time { return now },
	}
	if err := RunASNAdmissionPlanWithOptions(opts); err != nil {
		t.Fatal(err)
	}
	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != false {
		t.Fatalf("broad /24 ASN must not be whole-ASN admitted: %+v", plan)
	}
	deferred, ok := plan["deferred"].([]any)
	if !ok || len(deferred) != 1 {
		t.Fatalf("expected 1 deferred entry, got %+v", plan["deferred"])
	}
	item := deferred[0].(map[string]any)
	if item["reason"] != "ipv6_prefix_too_broad_/24" {
		t.Fatalf("unexpected defer reason: %+v", item)
	}
	sub, ok := item["scoped_ipv6_subprefix_preservation"].(map[string]any)
	if !ok {
		t.Fatalf("missing scoped_ipv6_subprefix_preservation: %+v", item)
	}
	if sub["status"] != "PRESERVED_SUBPREFIXES" || sub["parent_admitted"] != false || sub["expanded_beyond_confirmed"] != false {
		t.Fatalf("unexpected subprefix preservation: %+v", sub)
	}
	preserved, _ := sub["preserved_cidrs"].([]any)
	if len(preserved) != 1 || preserved[0] != "2001:db8:42::/48" {
		t.Fatalf("expected only confirmed 2001:db8:42::/48 preserved, got %+v", preserved)
	}
}

func TestEndToEndASNResearchToAdmissionPlanScopedIPv6SubprefixPreservation(t *testing.T) {
	dataDir, companyTXT := setupIPv6ParityAdmissionFixtures(t)
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "v42-asn-research-state.json")
	planPath := filepath.Join(dir, "admission-plan.json")

	// Start with plain pending candidates — NO manual confirmed_ipv6_subprefixes
	// or foreign_ipv6_more_specifics seeded in state!
	state := map[string]any{
		"schema":          "v42-asn-research-state-v1",
		"state_version":   0,
		"research_cursor": 0,
		"candidates": map[string]any{
			"64522": map[string]any{
				"asn":                 64522,
				"lifecycle_status":    "NEW",
				"automatic_admission": false,
			},
			"64523": map[string]any{
				"asn":                 64523,
				"lifecycle_status":    "NEW",
				"automatic_admission": false,
			},
		},
		"research_cursor_meta": map[string]any{},
		"admission_batches":    map[string]any{},
	}

	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		res := u.Query().Get("resource")
		ripe := func(data map[string]any) map[string]any {
			data["resource"] = res
			return map[string]any{"status": "ok", "data": data}
		}
		switch {
		case strings.Contains(endpoint, "/as-overview/"):
			if res == "AS64522" {
				return ripe(map[string]any{"holder": "BroadBank RU", "country": "RU", "announced": true}), nil
			}
			return ripe(map[string]any{"holder": "VolumeBank RU", "country": "RU", "announced": true}), nil
		case strings.Contains(endpoint, "/announced-prefixes/"):
			if res == "AS64522" {
				// Broad < /29 prefix triggers ipv6_prefix_too_broad_/24.
				return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "2001:d00::/24"}}}), nil
			}
			// /31 = 131072 /48 units (> 65536) triggers exceeds_single_asn_ipv6_volume.
			return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "2001:db8::/31"}}}), nil
		case strings.Contains(endpoint, "/rir-stats-country/"):
			return ripe(map[string]any{"located_resources": []any{map[string]any{"location": "RU"}}}), nil
		case u.Host == "rdap.db.ripe.net":
			asnNum := "64522"
			name, orgName, handle := "BROADBANK-AS", "BroadBank LLC", "ORG-BB22-RIPE"
			if strings.HasSuffix(u.Path, "/64523") {
				asnNum, name, orgName, handle = "64523", "VOLUMEBANK-AS", "VolumeBank LLC", "ORG-VB23-RIPE"
			}
			return map[string]any{
				"startAutnum": json.Number(asnNum),
				"endAutnum":   json.Number(asnNum),
				"name":        name,
				"country":     "RU",
				"entities": []any{
					map[string]any{
						"handle": handle,
						"roles":  []any{"registrant"},
						"vcardArray": []any{
							"vcard",
							[]any{
								[]any{"fn", map[string]any{}, "text", orgName},
							},
						},
					},
				},
			}, nil
		case u.Host == "www.peeringdb.com":
			if u.Query().Get("asn") == "64522" {
				return map[string]any{"data": []any{map[string]any{
					"asn": json.Number("64522"), "name": "BroadBank", "info_type": "Enterprise", "website": "https://broadbank.ru",
				}}}, nil
			}
			return map[string]any{"data": []any{map[string]any{
				"asn": json.Number("64523"), "name": "VolumeBank", "info_type": "Enterprise", "website": "https://volumebank.ru",
			}}}, nil
		case strings.Contains(endpoint, "/routing-status/"):
			if res == "2001:d00::/24" {
				return ripe(map[string]any{
					"more_specifics": []any{
						map[string]any{"prefix": "2001:db8:42::/48", "origin": json.Number("64522")},
						map[string]any{"prefix": "2001:db8:42:ff00::/56", "origin": json.Number("64599")}, // foreign cut
						map[string]any{"prefix": "2001:db8:43::/48", "origin": json.Number("13335")},      // Global Guard
						map[string]any{"prefix": "2001:db8:44::/48", "origin": json.Number("64522")},      // MOAS with Global Guard
						map[string]any{"prefix": "2001:db8:44::/48", "origin": json.Number("13335")},      // Global Guard MOAS
					},
				}), nil
			}
			if res == "2001:db8::/31" {
				return ripe(map[string]any{
					"more_specifics": []any{
						map[string]any{"prefix": "2001:db8:10::/48", "origin": json.Number("64523")},
						map[string]any{"prefix": "2001:db8:10:fe00::/56", "origin": json.Number("13335")}, // Global Guard cut
					},
				}), nil
			}
			return nil, fmt.Errorf("unexpected routing-status %s", res)
		default:
			return nil, fmt.Errorf("optional endpoint %s", endpoint)
		}
	}

	empty := ipset.Space{}
	masks := maintasn.ResearchCoverageMasks{
		RU: &empty, Private: &empty, Effective: &empty, Mandatory: &empty, Admission: &empty,
		DatSHA: "test-dat-sha", MaskSHA: "test-mask-sha",
	}
	guards := map[uint32]bool{13335: true}

	if _, err := maintasn.RunPersistentASNResearchWithWorkers(context.Background(), statePath, state, fetch, 5, 1, map[uint32]bool{}, guards, masks, now); err != nil {
		t.Fatalf("RunPersistentASNResearchWithWorkers failed: %v", err)
	}

	// Verify state persisted by asn_research automatically includes confirmed & foreign fields.
	persisted, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cands := persisted["candidates"].(map[string]any)
	for _, key := range []string{"64522", "64523"} {
		c := cands[key].(map[string]any)
		if c["confirmed_ipv6_subprefixes"] == nil || c["foreign_ipv6_more_specifics"] == nil {
			t.Fatalf("AS%s missing auto-populated subprefix fields in state: %+v", key, c)
		}
	}

	// Run admission plan directly on the persisted research state.
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:      statePath,
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		OutPath:        planPath,
		BaseSHA:        strings.Repeat("a", 40),
		Now:            func() time.Time { return now },
	}); err != nil {
		t.Fatalf("RunASNAdmissionPlanWithOptions failed: %v", err)
	}

	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != false {
		t.Fatalf("broad/oversized IPv6 ASNs must not be whole-ASN admitted: %+v", plan)
	}
	deferred, ok := plan["deferred"].([]any)
	if !ok || len(deferred) != 2 {
		t.Fatalf("expected 2 deferred entries, got %+v", plan["deferred"])
	}

	byASN := map[string]map[string]any{}
	for _, raw := range deferred {
		item := raw.(map[string]any)
		byASN[fmt.Sprint(item["asn"])] = item
	}

	parseSpace := func(rawCIDRs []any) ipset.Space {
		t.Helper()
		pfxs := make([]netip.Prefix, 0, len(rawCIDRs))
		for _, c := range rawCIDRs {
			pfxs = append(pfxs, netip.MustParsePrefix(fmt.Sprint(c)))
		}
		sp, err := ipset.FromPrefixes(pfxs)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}

	// Check AS64522 (ipv6_prefix_too_broad_/24).
	item22 := byASN["64522"]
	if item22["reason"] != "ipv6_prefix_too_broad_/24" {
		t.Fatalf("unexpected reason for AS64522: %+v", item22)
	}
	sub22, ok := item22["scoped_ipv6_subprefix_preservation"].(map[string]any)
	if !ok || sub22["status"] != "PRESERVED_SUBPREFIXES" || sub22["parent_admitted"] != false || sub22["expanded_beyond_confirmed"] != false {
		t.Fatalf("unexpected AS64522 subprefix preservation: %+v", sub22)
	}
	sp22 := parseSpace(sub22["preserved_cidrs"].([]any))
	if !sp22.V6.ContainsAddr(netip.MustParseAddr("2001:db8:42:1::1")) {
		t.Fatal("AS64522 confirmed allowed subrange 2001:db8:42:1::1 must be preserved")
	}
	for _, excluded := range []string{
		"2001:db8:42:ff00::1", // foreign more-specific cut
		"2001:db8:43::1",      // Global Guard subprefix
		"2001:db8:44::1",      // MOAS with Global Guard
		"2001:d00:99::1",      // unconfirmed sibling inside /24
	} {
		if sp22.V6.ContainsAddr(netip.MustParseAddr(excluded)) {
			t.Fatalf("AS64522 leaked excluded/unconfirmed IP %s", excluded)
		}
	}

	// Check AS64523 (exceeds_single_asn_ipv6_volume).
	item23 := byASN["64523"]
	if item23["reason"] != "exceeds_single_asn_ipv6_volume" {
		t.Fatalf("unexpected reason for AS64523: %+v", item23)
	}
	sub23, ok := item23["scoped_ipv6_subprefix_preservation"].(map[string]any)
	if !ok || sub23["status"] != "PRESERVED_SUBPREFIXES" || sub23["parent_admitted"] != false || sub23["expanded_beyond_confirmed"] != false {
		t.Fatalf("unexpected AS64523 subprefix preservation: %+v", sub23)
	}
	sp23 := parseSpace(sub23["preserved_cidrs"].([]any))
	if !sp23.V6.ContainsAddr(netip.MustParseAddr("2001:db8:10:1::1")) {
		t.Fatal("AS64523 confirmed allowed subrange 2001:db8:10:1::1 must be preserved")
	}
	for _, excluded := range []string{
		"2001:db8:10:fe00::1", // Global Guard cut
		"2001:db9::1",         // unconfirmed sibling inside /31
	} {
		if sp23.V6.ContainsAddr(netip.MustParseAddr(excluded)) {
			t.Fatalf("AS64523 leaked excluded/unconfirmed IP %s", excluded)
		}
	}
}
