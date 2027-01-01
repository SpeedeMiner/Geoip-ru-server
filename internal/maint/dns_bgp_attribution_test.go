package maint

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestDNSAttributionUsesReleaseBoundEvidence(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, corporateOriginIndex)
	if err := os.WriteFile(index, []byte("192.0.2.0/24 # AS64512\n2001:db8::/32 # AS64513\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sha, _, err := replay.SHA256File(index)
	if err != nil {
		t.Fatal(err)
	}
	policy := map[string]any{"input_sha256": map[string]string{"regional_origin_prefixes": sha}, "regional_admission_exclusions": map[string]any{"records": []any{map[string]string{"prefix": "198.51.100.0/24"}}}, "reviewed_ipv6_admission_exclusions": map[string]any{"records": []any{map[string]string{"prefix": "2001:db9::/32"}}}}
	raw, _ := json.Marshal(policy)
	path := filepath.Join(dir, "geoip_RU_v41_manifest.json")
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	asset, err := replay.DescribeAsset(path, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &replay.ReleaseManifest{Assets: map[string]replay.ReleaseAsset{"geoip_RU_v41_manifest.json": asset}}
	findings := []map[string]any{{"ip": "192.0.2.1", "outcome": "FP", "origin_asns": []string{"AS64512"}}, {"ip": "2001:db8::1", "outcome": "FP", "origin_asns": []string{"AS64599"}}, {"ip": "198.51.100.1", "outcome": "FN"}, {"ip": "2001:db9::1", "outcome": "FN"}, {"ip": "10.0.0.1", "outcome": "FN"}}
	priv, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	attributeDNSFindings(findings, map[string]ipset.Space{"PRIVATE": priv}, dnsAuditRules(dir, manifest))
	for i, want := range []string{"MATCH", "DIFFERENT"} {
		matches := findings[i]["matching_rules"].([]map[string]string)
		if matches[0]["origin_relation"] != want || matches[0]["indexed_origin_asns"] == "" {
			t.Fatalf("incorrect indexed origin relationship: %#v", matches)
		}
	}
	if status, _ := findings[2]["regional_origin_index"].(map[string]string); status["status"] != "IP_NOT_PRESENT" || status["confidence"] != "VERIFIED_INDEX_ONLY" {
		t.Fatalf("missing scoped index assessment: %#v", findings[2])
	}
	for i, f := range findings {
		want := "INCLUDED_REGIONAL_ORIGIN"
		if i == 2 || i == 3 {
			want = "MATCHED_ADMISSION_EXCLUSION"
		}
		if i == 4 {
			want = "PRIVATE_PRECEDENCE"
		}
		if f["decision_reason"] != want {
			t.Fatalf("finding %d: %#v", i, f)
		}
		if (i == 2 || i == 3) && f["attribution_confidence"] != "MATCH_ONLY" {
			t.Fatalf("exclusion match overstated: %#v", f)
		}
	}
	if err := os.WriteFile(index, []byte("203.0.113.0/24 # AS64512\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f := []map[string]any{{"ip": "203.0.113.1", "outcome": "FP"}}
	attributeDNSFindings(f, nil, dnsAuditRules(dir, manifest))
	if f[0]["decision_reason"] != "NEEDS_INVESTIGATION" || f[0]["regional_origin_index"] != nil {
		t.Fatalf("unbound index trusted: %#v", f)
	}
}

func TestDNSAttributionBindsASNRegistriesToRelease(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sha, _, err := replay.SHA256File(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha
	}
	companySHA := write("geoip_RU_company_asns.tsv", "AS64512\tGroup\tCompany\tSource\n")
	overlaySHA := write("v42-verified-service-overlay.tsv", "asn\tservice\nAS64513\tService\n")
	guardSHA := write("v41-global-infrastructure-asns.tsv", "ASN\tPROVIDER\tPOLICY\nAS64514\tGuard\tDENY_GEOIP_ONLY\n")
	policy := map[string]any{"shared_infra_admission": map[string]any{"input_sha256": map[string]string{"company_registry": companySHA}}, "input_sha256": map[string]string{"verified_service_overlay": overlaySHA}, "global_infrastructure_guard": map[string]string{"registry_sha256": guardSHA}}
	raw, _ := json.Marshal(policy)
	path := filepath.Join(dir, "geoip_RU_v41_manifest.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	asset, err := replay.DescribeAsset(path, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &replay.ReleaseManifest{Assets: map[string]replay.ReleaseAsset{"geoip_RU_v41_manifest.json": asset}}
	findings := []map[string]any{
		{"ip": "192.0.2.1", "outcome": "FP", "prefix": "192.0.2.0/24", "origin_asns": []string{"AS64512"}},
		{"ip": "2001:db8::1", "outcome": "FN", "prefix": "2001:db8::/32", "origin_asns": []string{"AS64513"}},
		{"ip": "198.51.100.1", "outcome": "FN", "prefix": "198.51.100.0/24", "origin_asns": []string{"AS64514"}},
		{"ip": "203.0.113.1", "outcome": "FN", "prefix": "192.0.2.0/24", "origin_asns": []string{"AS64514"}},
	}
	attributeDNSFindings(findings, nil, dnsAuditRules(dir, manifest, dir))
	for i, want := range []string{"MATCHED_COMPANY_ASN", "MATCHED_VERIFIED_SERVICE_ASN", "MATCHED_GLOBAL_GUARD_ASN", "NEEDS_INVESTIGATION"} {
		if findings[i]["decision_reason"] != want || (i < 3 && findings[i]["attribution_confidence"] != "MATCH_ONLY") {
			t.Fatalf("finding %d: %#v", i, findings[i])
		}
	}
	write("v41-global-infrastructure-asns.tsv", "ASN\tPROVIDER\tPOLICY\nAS64514\tChanged\tDENY_GEOIP_ONLY\n")
	findings[2]["decision_reason"] = ""
	attributeDNSFindings(findings[2:3], nil, dnsAuditRules(dir, manifest, dir))
	if findings[2]["decision_reason"] != "NEEDS_INVESTIGATION" {
		t.Fatalf("unbound guard trusted: %#v", findings[2])
	}
}
