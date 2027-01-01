package maint

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type dnsAuditRule struct {
	prefix     netip.Prefix
	reason     string
	source     string
	confidence string
}

// The policy manifest is accepted only when bound by the same release manifest
// as the DAT. Matching an exclusion does not by itself prove it was decisive.
func dnsAuditRules(releaseDir string, manifest *replay.ReleaseManifest) []dnsAuditRule {
	path := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	want, ok := manifest.Assets["geoip_RU_v41_manifest.json"]
	if !ok {
		return nil
	}
	got, err := replay.DescribeAsset(path, want.Bytes)
	if err != nil || got != want {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var policy struct {
		Regional struct {
			Records []map[string]string `json:"records"`
		} `json:"regional_admission_exclusions"`
		IPv6 struct {
			Records []map[string]string `json:"records"`
		} `json:"reviewed_ipv6_admission_exclusions"`
		Hashes map[string]string `json:"input_sha256"`
	}
	if json.Unmarshal(raw, &policy) != nil {
		return nil
	}
	var rules []dnsAuditRule
	for _, table := range []struct {
		rows   []map[string]string
		source string
	}{
		{policy.Regional.Records, "v41-regional-admission-exclusions.tsv"},
		{policy.IPv6.Records, "v41-reviewed-ipv6-admission-exclusions.tsv"},
	} {
		for _, row := range table.rows {
			p, err := netip.ParsePrefix(row["prefix"])
			if err == nil && p == p.Masked() {
				rules = append(rules, dnsAuditRule{p, "MATCHED_ADMISSION_EXCLUSION", table.source, "MATCH_ONLY"})
			}
		}
	}
	indexPath := filepath.Join(releaseDir, corporateOriginIndex)
	sha, _, err := replay.SHA256File(indexPath)
	if err != nil || sha == "" || sha != policy.Hashes["regional_origin_prefixes"] {
		return rules
	}
	f, err := os.Open(indexPath)
	if err != nil {
		return rules
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	var indexRules []dnsAuditRule
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(strings.SplitN(line, "#", 2)[0]))
		if err != nil || p != p.Masked() {
			return rules
		}
		indexRules = append(indexRules, dnsAuditRule{p, "INCLUDED_REGIONAL_ORIGIN", corporateOriginIndex, "VERIFIED_INPUT"})
	}
	if scan.Err() != nil {
		return rules
	}
	return append(rules, indexRules...)
}

func attributeDNSFindings(findings []map[string]any, cats map[string]ipset.Space, rules []dnsAuditRule) {
	for _, f := range findings {
		addr, err := netip.ParseAddr(f["ip"].(string))
		if err != nil {
			continue
		}
		f["decision_reason"] = "NEEDS_INVESTIGATION"
		f["decision_source"] = "release DAT membership"
		f["attribution_confidence"] = "UNRESOLVED"
		if f["outcome"] == "FN" {
			private := cats["PRIVATE"]
			if (addr.Is4() && private.V4.ContainsAddr(addr)) || (addr.Is6() && private.V6.ContainsAddr(addr)) {
				f["decision_reason"], f["decision_source"], f["attribution_confidence"] = "PRIVATE_PRECEDENCE", "geoip_RU.dat:PRIVATE", "VERIFIED"
				continue
			}
		}
		matches := []map[string]string{}
		for _, rule := range rules {
			if !rule.prefix.Contains(addr) || (f["outcome"] == "FP") != (rule.reason == "INCLUDED_REGIONAL_ORIGIN") {
				continue
			}
			matches = append(matches, map[string]string{"reason": rule.reason, "source": rule.source, "prefix": rule.prefix.String(), "confidence": rule.confidence})
		}
		if len(matches) > 0 {
			f["matching_rules"] = matches
			f["decision_reason"], f["decision_source"], f["attribution_confidence"] = matches[0]["reason"], matches[0]["source"], matches[0]["confidence"]
		}
	}
}
