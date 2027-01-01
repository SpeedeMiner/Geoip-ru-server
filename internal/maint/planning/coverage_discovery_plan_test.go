package planning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestAdmissionPlanPostExclusionDeltaAndMonitoringOnly(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Align manifest with core_blocks and include IPv4+IPv6 Telegram CIDRs so ReadDiscoveryMasks validates against setupQualityAuditFixtures.
	tgPath := filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	write(tgPath, "91.108.4.0/22\n2001:b28:f23d::/48\n")
	regPath := filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv")
	write(regPath, "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n")
	v6Path := filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv")
	write(v6Path, "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n")
	manifestPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	manifest, err := readJSONMap(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest["core_blocks"] = true
	manifest["telegram_official"].(map[string]any)["input_sha256"] = sha256HexFile(t, tgPath)
	manifest["regional_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	manifest["reviewed_ipv6_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	hashes := manifest["input_sha256"].(map[string]any)
	hashes["regional_admission_exclusions"] = sha256HexFile(t, regPath)
	hashes["reviewed_ipv6_admission_exclusions"] = sha256HexFile(t, v6Path)
	if err := writeJSON(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	releasePath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	release, err := readJSONMap(releasePath)
	if err != nil {
		t.Fatal(err)
	}
	dmAsset, err := replay.DescribeAsset(manifestPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	release["assets"].(map[string]any)["geoip_RU_v41_manifest.json"] = dmAsset
	if err := writeJSON(releasePath, release); err != nil {
		t.Fatal(err)
	}

	hard, err := discoveryinput.ReadDiscoveryBlockFeed(releaseDir, dataDir, filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
	if err != nil {
		t.Fatal(err)
	}
	masks := loadResearchCoverageFrom(releaseDir, dataDir, &hard)
	if len(masks.errors) != 0 {
		t.Fatalf("incomplete fixture masks: %v", masks.errors)
	}
	company, err := os.ReadFile(filepath.Join(dataDir, companyPlanFile))
	if err != nil {
		t.Fatal(err)
	}
	companyTXT := filepath.Join(t.TempDir(), companyTXTPlanFile)
	write(companyTXT, string(company))
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	makeCand := func(asn uint32, org, class string, v4, v6 []string) map[string]any {
		c := planningCandidate(asn, now, org, v4, v6)
		c["lifecycle_status"] = "MANUAL_REVIEW"
		c["recommended_class"] = class
		if class == "CORE_CORPORATE" {
			c["false_direct_risk"] = "LOW"
		}
		cov, err := computeExactResearchCoverage(v4, v6, masks)
		if err != nil {
			t.Fatal(err)
		}
		c["coverage"] = cov
		return c
	}

	// Subtest 1: Fully covered after exclusions (198.51.100.128/25 is in effective/mandatory; 2001:b28:f23d::/48 is in Telegram mandatory exclusions).
	t.Run("fully covered after exclusions suppressed", func(t *testing.T) {
		dir := t.TempDir()
		statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
		state := map[string]any{
			"schema":        "v42-asn-research-state-v1",
			"state_version": 1,
			"candidates": map[string]any{
				"64540": makeCand(64540, "ExcludedCorp", "CORE_CORPORATE", []string{"198.51.100.128/25"}, []string{"2001:b28:f23d::/48"}),
			},
		}
		if err := writeJSON(statePath, state); err != nil {
			t.Fatal(err)
		}
		if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
			StatePath: statePath, DataDir: dataDir, ReleaseDir: releaseDir, CompanyTXTPath: companyTXT,
			DryRun: true, OutPath: planPath, Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		plan, err := readJSONMap(planPath)
		if err != nil {
			t.Fatal(err)
		}
		if plan["has_changes"] != false {
			t.Fatalf("expected no PR for fully excluded candidate, got %+v", plan)
		}
		deferred := plan["deferred"].([]any)
		if len(deferred) != 1 || deferred[0].(map[string]any)["reason"] != "fully_covered_monitoring_only" {
			t.Fatalf("expected fully_covered_monitoring_only deferral, got %+v", deferred)
		}
	})

	// Subtest 2: Partially excluded candidate uses exact post-exclusion IPv4 delta (256 - 128 = 128, not 256).
	t.Run("post-exclusion delta used in plan batch", func(t *testing.T) {
		dir := t.TempDir()
		statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
		state := map[string]any{
			"schema":        "v42-asn-research-state-v1",
			"state_version": 1,
			"candidates": map[string]any{
				"64541": makeCand(64541, "PartialCorp", "CORE_CORPORATE", []string{"198.51.100.0/24"}, nil),
			},
		}
		if err := writeJSON(statePath, state); err != nil {
			t.Fatal(err)
		}
		if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
			StatePath: statePath, DataDir: dataDir, ReleaseDir: releaseDir, CompanyTXTPath: companyTXT,
			DryRun: true, OutPath: planPath, Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		plan, err := readJSONMap(planPath)
		if err != nil {
			t.Fatal(err)
		}
		if plan["has_changes"] != true || !reflect.DeepEqual(toIntSlice(plan["selected_asns"]), []int{64541}) {
			t.Fatalf("unexpected plan: %+v", plan)
		}
		if got, ok := parseCoverageUint64(plan["batch_uncovered_v4_ips"]); !ok || got != 128 {
			t.Fatalf("expected post-exclusion batch_uncovered_v4_ips=128, got %v", plan["batch_uncovered_v4_ips"])
		}
	})

	// Subtest 3: SHARED_INFRA (shared hosting) in planAdmissionReview stays classification-only (0 potential DIRECT IPs).
	t.Run("shared hosting zero direct authority in review plan", func(t *testing.T) {
		state := map[string]any{
			"candidates": map[string]any{
				"64542": makeCand(64542, "SharedHost", "SHARED_INFRA", []string{"198.51.100.0/25"}, []string{"2001:db8:2::/48"}),
			},
		}
		review, err := planAdmissionReview(state, nil, nil, masks, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if review["potential_direct_v4_ips"].(json.Number).String() != "0" || review["potential_direct_v6_ips"] != "0" {
			t.Fatalf("SHARED_INFRA must not propose DIRECT IPs, got v4=%v v6=%v", review["potential_direct_v4_ips"], review["potential_direct_v6_ips"])
		}
	})
}
