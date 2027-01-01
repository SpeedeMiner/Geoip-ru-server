package planning

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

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
