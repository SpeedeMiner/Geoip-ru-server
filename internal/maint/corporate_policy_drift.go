package maint

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The regional release index contains every curated company origin from the
// pinned ipverse snapshot. Its registry binding is required before interpreting
// an absent origin as unannounced.
const corporateOriginIndex = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"

var corporateOriginToken = regexp.MustCompile(`^AS([1-9][0-9]*)(?:\[[^\]]*\])*$`)

type corporateDriftFinding struct {
	ASN         uint32 `json:"asn"`
	PolicyClass string `json:"policy_class"`
	Type        string `json:"type"`
	Evidence    string `json:"evidence"`
	Risk        string `json:"risk"`
}

func corporateDriftEligible(target asnMonitorTarget) bool {
	if target.layer != "CORPORATE" {
		return false
	}
	if target.class == "CORE_CORPORATE" || target.class == "LOCAL_CLOUD" {
		return true
	}
	// LOCAL_CLOUD is currently a designation in the SHARED_INFRA note.
	if target.class == "SHARED_INFRA" {
		for _, part := range strings.Split(target.note, ";") {
			if strings.TrimSpace(part) == "LOCAL_CLOUD" {
				return true
			}
		}
	}
	return false
}

func corporateCanonicalSHA(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// Git may check out TSV files with CRLF on Windows. The release binds LF.
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func readCorporateOriginIndex(path, registryPath string) (map[uint32][2]int, error) {
	want, err := corporateCanonicalSHA(registryPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	counts := map[uint32][2]int{}
	scan := bufio.NewScanner(f)
	bound, rows := false, 0
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# company_asn_registry_sha256=") {
				if bound || strings.TrimPrefix(line, "# company_asn_registry_sha256=") != want {
					return nil, fmt.Errorf("company registry binding mismatch")
				}
				bound = true
			}
			continue
		}
		prefix, origins, ok := strings.Cut(line, " # ")
		p, err := netip.ParsePrefix(prefix)
		if !ok || err != nil || p.Bits() == 0 || p != p.Masked() {
			return nil, fmt.Errorf("invalid corporate origin index row")
		}
		for _, origin := range strings.Split(origins, ",") {
			// Region labels can follow the ASN in additional brackets.
			match := corporateOriginToken.FindStringSubmatch(strings.TrimSpace(origin))
			if match == nil {
				return nil, fmt.Errorf("invalid corporate origin token")
			}
			n, err := strconv.ParseUint(match[1], 10, 32)
			if err != nil {
				return nil, err
			}
			c := counts[uint32(n)]
			if p.Addr().Is4() {
				c[0]++
			} else {
				c[1]++
			}
			counts[uint32(n)] = c
		}
		rows++
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if !bound || rows == 0 {
		return nil, fmt.Errorf("missing registry binding or empty origin index")
	}
	return counts, nil
}

func evaluateCorporateDrift(targets []asnMonitorTarget, guards map[uint32]bool, counts map[uint32][2]int, cache map[string]any) []corporateDriftFinding {
	findings := []corporateDriftFinding{}
	for _, target := range targets {
		if !corporateDriftEligible(target) {
			continue
		}
		class := target.class
		if class == "SHARED_INFRA" {
			class = "LOCAL_CLOUD"
		}
		add := func(kind, evidence string) {
			findings = append(findings, corporateDriftFinding{target.asn, class, kind, evidence, "MEDIUM"})
		}
		if counts != nil && counts[target.asn] == [2]int{} {
			add("CORE_CORPORATE_UNANNOUNCED", "No IPv4 or IPv6 prefixes in the bound ipverse-derived release index")
		}
		if guards[target.asn] {
			add("CORE_CORPORATE_GLOBAL_CONFLICT", "ASN is present in v41-global-infrastructure-asns.tsv")
		}
		entry, _ := cache[strconv.FormatUint(uint64(target.asn), 10)].(map[string]any)
		facts, _ := entry["verified_facts"].(map[string]any)
		pdb := strings.TrimSpace(researchText(facts["peeringdb_type"]))
		if pdb == "" {
			pdb = strings.TrimSpace(researchText(entry["peeringdb_type"]))
		}
		country := strings.ToUpper(strings.TrimSpace(researchText(entry["registration_country"])))
		if strings.EqualFold(pdb, "NSP") || strings.EqualFold(pdb, "Cable/DSL/ISP") ||
			(strings.EqualFold(pdb, "Content") && len(country) == 2 && country != "RU") {
			add("CORE_CORPORATE_RECLASSIFY_SHARED", fmt.Sprintf("Cached PeeringDB type %s; registration country %s", pdb, country))
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ASN != findings[j].ASN {
			return findings[i].ASN < findings[j].ASN
		}
		return findings[i].Type < findings[j].Type
	})
	return findings
}

func corporatePolicyDrift(targets []asnMonitorTarget, guards map[uint32]bool, dataDir, releaseDir string, research map[string]any) map[string]any {
	var counts map[uint32][2]int
	indexStatus := "UNAVAILABLE"
	var indexErr error
	if releaseDir != "" {
		counts, indexErr = readCorporateOriginIndex(filepath.Join(releaseDir, corporateOriginIndex), filepath.Join(dataDir, "geoip_RU_company_asns.tsv"))
		if indexErr == nil {
			indexStatus = "LOADED"
		}
	}
	cache, ok := research["candidates"].(map[string]any)
	cacheStatus := "UNAVAILABLE"
	if ok {
		cacheStatus = "LOADED"
	}
	result := map[string]any{"index_status": indexStatus, "cache_status": cacheStatus,
		"index_source": corporateOriginIndex, "findings": evaluateCorporateDrift(targets, guards, counts, cache),
		"automatic_admission": false, "production_registry_mutation": false}
	if indexErr != nil {
		result["index_error"] = indexErr.Error()
	}
	return result
}
