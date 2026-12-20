package maint

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// The regional release index contains every curated company origin from the
// pinned ipverse snapshot. Its registry binding is required before interpreting
// an absent origin as unannounced.
const corporateOriginIndex = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"
const corporateRISArchive = "v41-riswhois-inputs.tar.gz"

// Read both families before returning counts so a partial or corrupt dump cannot
// be interpreted as evidence that an ASN is unannounced.
func readCorporateRIS(releaseDir string) (map[uint32][2]int, error) {
	risDir := releaseDir
	archive := filepath.Join(releaseDir, corporateRISArchive)
	if _, err := os.Stat(archive); err == nil {
		tmp, err := os.MkdirTemp("", "corporate-ris-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		digest, _, err := replay.SHA256File(archive)
		if err != nil {
			return nil, err
		}
		risDir = filepath.Join(tmp, "ris")
		if err := replay.RestoreRIS(archive, digest, risDir); err != nil {
			return nil, err
		}
		return readCorporateRISFamilies(risDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return readCorporateRISFamilies(risDir)
}

func readCorporateRISFamilies(dir string) (map[uint32][2]int, error) {
	counts := make(map[uint32][2]int)
	for i, family := range []int{4, 6} {
		path := filepath.Join(dir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family))
		stats, err := bgpindex.ReadRISStream(path, family, bgpindex.RISMinPeers, func(_ netip.Prefix, asn uint32, peers string) {
			// ReadRISStream validates decimal peer counts, including values
			// larger than uint64. Such positive values meet the threshold.
			n, err := strconv.ParseUint(peers, 10, 64)
			if asn == 0 || (err == nil && n < bgpindex.RISMinPeers) || (err != nil && peers[0] == '-') {
				return
			}
			c := counts[asn]
			if c[i] < math.MaxInt {
				c[i]++
			}
			counts[asn] = c
		})
		if err != nil {
			return nil, err
		}
		if stats.Rows == 0 {
			return nil, fmt.Errorf("empty RIS IPv%d", family)
		}
	}
	if len(counts) == 0 {
		return nil, fmt.Errorf("no visible RIS origins")
	}
	return counts, nil
}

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
			add("CORE_CORPORATE_UNANNOUNCED", "No IPv4 or IPv6 prefixes in the loaded release origin index")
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
	indexSource := corporateOriginIndex
	var indexErr error
	if releaseDir != "" {
		indexPath := filepath.Join(releaseDir, corporateOriginIndex)
		if _, err := os.Stat(indexPath); os.IsNotExist(err) {
			indexSource = corporateRISArchive
			counts, indexErr = readCorporateRIS(releaseDir)
		} else if err != nil {
			indexErr = err
		} else {
			counts, indexErr = readCorporateOriginIndex(indexPath, filepath.Join(dataDir, "geoip_RU_company_asns.tsv"))
		}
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
		"index_source": indexSource, "findings": evaluateCorporateDrift(targets, guards, counts, cache),
		"automatic_admission": false, "production_registry_mutation": false}
	if indexErr != nil {
		result["index_error"] = indexErr.Error()
	}
	return result
}
