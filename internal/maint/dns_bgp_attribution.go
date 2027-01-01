package maint

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type dnsAuditRule struct {
	prefix     netip.Prefix
	reason     string
	source     string
	confidence string
	asn        uint32
	origins    string
}

// The policy manifest is accepted only when bound by the same release manifest
// as the DAT. Matching an exclusion does not by itself prove it was decisive.
func dnsAuditRules(releaseDir string, manifest *replay.ReleaseManifest, dataDirs ...string) []dnsAuditRule {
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
		Shared struct {
			Hashes map[string]string `json:"input_sha256"`
		} `json:"shared_infra_admission"`
		Guard struct {
			RegistrySHA string `json:"registry_sha256"`
		} `json:"global_infrastructure_guard"`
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
				rules = append(rules, dnsAuditRule{prefix: p, reason: "MATCHED_ADMISSION_EXCLUSION", source: table.source, confidence: "MATCH_ONLY"})
			}
		}
	}
	dataDir := ".github/data"
	if len(dataDirs) != 0 && dataDirs[0] != "" {
		dataDir = dataDirs[0]
	}
	verified := func(name, want string) string {
		path := filepath.Join(dataDir, name)
		sha, _, err := replay.SHA256File(path)
		if err != nil || want == "" || sha != want {
			return ""
		}
		return path
	}
	companyName := "geoip_RU_company_asns.tsv"
	if path := verified(companyName, policy.Shared.Hashes["company_registry"]); path != "" {
		if company, err := replay.ReadCompanyASNRegistry(path, nil, 1); err == nil {
			asns := make([]uint32, 0, len(company))
			for asn := range company {
				asns = append(asns, asn)
			}
			sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
			for _, asn := range asns {
				rules = append(rules, dnsAuditRule{asn: asn, reason: "MATCHED_COMPANY_ASN", source: companyName, confidence: "MATCH_ONLY"})
			}
		}
	}
	for _, table := range []struct {
		name, hash, reason string
		policyColumn       bool
	}{
		{"v42-verified-service-overlay.tsv", policy.Hashes["verified_service_overlay"], "MATCHED_VERIFIED_SERVICE_ASN", false},
		{"v41-global-infrastructure-asns.tsv", policy.Guard.RegistrySHA, "MATCHED_GLOBAL_GUARD_ASN", true},
	} {
		path := verified(table.name, table.hash)
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) < 2 {
			continue
		}
		head := strings.Split(strings.TrimSpace(lines[0]), "\t")
		if len(head) == 0 || !strings.EqualFold(strings.TrimSpace(head[0]), "asn") {
			continue
		}
		var parsed []dnsAuditRule
		for _, line := range lines[1:] {
			fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
			if len(fields) != len(head) {
				parsed = nil
				break
			}
			asn, err := bgpindex.ParseASNToken(strings.TrimSpace(fields[0]))
			if err != nil {
				parsed = nil
				break
			}
			if table.policyColumn && (len(fields) < 3 || fields[2] != "DENY_GEOIP_ONLY") {
				continue
			}
			parsed = append(parsed, dnsAuditRule{asn: asn, reason: table.reason, source: table.name, confidence: "MATCH_ONLY"})
		}
		rules = append(rules, parsed...)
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
		prefixText, originText, ok := strings.Cut(line, "#")
		p, err := netip.ParsePrefix(strings.TrimSpace(prefixText))
		if !ok || err != nil || p != p.Masked() {
			return rules
		}
		origins := []string{}
		for _, token := range strings.Split(originText, ",") {
			asn, err := bgpindex.ParseASNToken(strings.TrimSpace(token))
			if err != nil {
				return rules
			}
			origins = append(origins, fmt.Sprintf("AS%d", asn))
		}
		indexRules = append(indexRules, dnsAuditRule{prefix: p, reason: "INCLUDED_REGIONAL_ORIGIN", source: corporateOriginIndex, confidence: "VERIFIED_INPUT", origins: strings.Join(origins, ",")})
	}
	if scan.Err() != nil {
		return rules
	}
	return append(append(rules, indexRules...), dnsAuditRule{reason: "REGIONAL_INDEX_COMPLETE", source: corporateOriginIndex})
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
		delete(f, "matching_rules")
		delete(f, "regional_origin_index")
		if f["outcome"] == "FN" {
			private := cats["PRIVATE"]
			if (addr.Is4() && private.V4.ContainsAddr(addr)) || (addr.Is6() && private.V6.ContainsAddr(addr)) {
				f["decision_reason"], f["decision_source"], f["attribution_confidence"] = "PRIVATE_PRECEDENCE", "geoip_RU.dat:PRIVATE", "VERIFIED"
				continue
			}
		}
		matches := []map[string]string{}
		indexComplete, indexContainsIP := false, false
		for _, rule := range rules {
			if rule.reason == "REGIONAL_INDEX_COMPLETE" {
				indexComplete = true
				continue
			}
			if rule.reason == "INCLUDED_REGIONAL_ORIGIN" && rule.prefix.Contains(addr) {
				indexContainsIP = true
			}
			if rule.asn != 0 {
				prefix, err := netip.ParsePrefix(fmt.Sprint(f["prefix"]))
				origins, _ := f["origin_asns"].([]string)
				if err != nil || prefix != prefix.Masked() || !prefix.Contains(addr) || f["origin_invalid_prefix"] == true {
					continue
				}
				matched := false
				for _, token := range origins {
					if value, err := bgpindex.ParseASNToken(token); err == nil && value == rule.asn {
						matched = true
						break
					}
				}
				if matched {
					matches = append(matches, map[string]string{"reason": rule.reason, "source": rule.source, "prefix": prefix.String(), "origin_asn": fmt.Sprintf("AS%d", rule.asn), "confidence": rule.confidence})
				}
				continue
			}
			if !rule.prefix.Contains(addr) || (f["outcome"] == "FP") != (rule.reason == "INCLUDED_REGIONAL_ORIGIN") {
				continue
			}
			match := map[string]string{"reason": rule.reason, "source": rule.source, "prefix": rule.prefix.String(), "confidence": rule.confidence}
			if rule.origins != "" {
				match["indexed_origin_asns"] = rule.origins
				match["origin_relation"] = "UNAVAILABLE"
				if origins, ok := f["origin_asns"].([]string); ok && len(origins) > 0 {
					match["origin_relation"] = "DIFFERENT"
					for _, a := range origins {
						for _, b := range strings.Split(rule.origins, ",") {
							if a == b {
								match["origin_relation"] = "MATCH"
							}
						}
					}
				}
			}
			matches = append(matches, match)
		}
		if indexComplete && !indexContainsIP {
			f["regional_origin_index"] = map[string]string{"status": "IP_NOT_PRESENT", "source": corporateOriginIndex, "confidence": "VERIFIED_INDEX_ONLY"}
		}
		if len(matches) > 0 {
			f["matching_rules"] = matches
			best := matches[0]
			for _, match := range matches {
				if match["confidence"] == "VERIFIED_INPUT" {
					best = match
					break
				}
			}
			f["decision_reason"], f["decision_source"], f["attribution_confidence"] = best["reason"], best["source"], best["confidence"]
		}
	}
}
