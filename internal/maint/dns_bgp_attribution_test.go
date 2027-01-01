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
	findings := []map[string]any{{"ip": "192.0.2.1", "outcome": "FP"}, {"ip": "2001:db8::1", "outcome": "FP"}, {"ip": "198.51.100.1", "outcome": "FN"}, {"ip": "2001:db9::1", "outcome": "FN"}, {"ip": "10.0.0.1", "outcome": "FN"}}
	priv, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	attributeDNSFindings(findings, map[string]ipset.Space{"PRIVATE": priv}, dnsAuditRules(dir, manifest))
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
	if f[0]["decision_reason"] != "NEEDS_INVESTIGATION" {
		t.Fatalf("unbound index trusted: %#v", f)
	}
}
