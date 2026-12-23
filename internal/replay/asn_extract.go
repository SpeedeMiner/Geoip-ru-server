package replay

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// RegionalOnlyClassifiedASNs matches extract_ru_asn_prefixes_v41.py:70.
// AS197695 (REG.RU) must only be admitted via RIR RU/BY/KZ inventory, never solely via company allowlist.
var RegionalOnlyClassifiedASNs = map[uint32]bool{
	197695: true,
}

type CompanyASNRow struct {
	Group    string
	Entity   string
	Evidence string
}

type CompanyPolicyRow struct {
	Class string
	Group string
	Note  string
}

type StaticOverrideRow struct {
	Prefix      netip.Prefix
	PrefixStr   string
	ASN         uint32
	Reason      string
	AddedDate   string
	ReviewAfter string
}

type ASNExtractOutputs struct {
	SelectedSpace  ipset.Space
	GlobalSpace    ipset.Space
	CompanySpace   ipset.Space
	CoreSpace      ipset.Space
	SharedSpace    ipset.Space
	RegionalSpace  ipset.Space
	SelectedCount  int
	ActiveASNs     int
	ActiveBYKZASNs int
	GlobalCount    int
}

func IsSelectedASN(asn uint32, rirRU, rirBYKZ map[uint32]bool, company map[uint32]CompanyASNRow) bool {
	if rirRU[asn] || rirBYKZ[asn] {
		return true
	}
	_, isComp := company[asn]
	return isComp && !RegionalOnlyClassifiedASNs[asn]
}

// LoadGlobalGuardASNs loads AS714 plus all DENY_GEOIP_ONLY ASNs from v41-global-infrastructure-asns.tsv.
func LoadGlobalGuardASNs(path string) (map[uint32]bool, error) {
	guarded := map[uint32]bool{714: true}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return guarded, nil
		}
		return nil, err
	}
	lines := splitLinesLF(data)
	if len(lines) == 0 {
		return guarded, nil
	}
	header := strings.Split(lines[0], "\t")
	asnCol, polCol := -1, -1
	for i, h := range header {
		switch strings.TrimSpace(h) {
		case "ASN":
			asnCol = i
		case "POLICY":
			polCol = i
		}
	}
	if asnCol == -1 || polCol == -1 {
		return guarded, nil
	}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) <= asnCol || len(fields) <= polCol {
			continue
		}
		if strings.TrimSpace(fields[polCol]) == "DENY_GEOIP_ONLY" {
			asn, perr := bgpindex.ParseASNToken(fields[asnCol])
			if perr != nil {
				return nil, errSyntax("invalid global guard ASN %q: %v", fields[asnCol], perr)
			}
			guarded[asn] = true
		}
	}
	return guarded, nil
}

func ReadRIRASNFile(path, label string, minimum int) (map[uint32]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	result := make(map[uint32]bool)
	for _, raw := range splitLinesLF(data) {
		val := strings.ToUpper(strings.TrimSpace(raw))
		if val == "" || strings.HasPrefix(val, "#") {
			continue
		}
		asn, perr := bgpindex.ParseASNToken(val)
		if perr != nil {
			return nil, errSyntax("invalid ASN in RIR registry %s: %q", path, raw)
		}
		result[asn] = true
	}
	if len(result) < minimum {
		return nil, errGuard("RIR ASN sanity check failed: only %d %s ASNs (min %d)", len(result), label, minimum)
	}
	return result, nil
}

func ReadCompanyASNRegistry(path string, guardASNs map[uint32]bool, minimum int) (map[uint32]CompanyASNRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCompanyASNRegistry(data, guardASNs, minimum)
}

// ParseCompanyASNRegistry validates a company registry snapshot.
func ParseCompanyASNRegistry(data []byte, guardASNs map[uint32]bool, minimum int) (map[uint32]CompanyASNRow, error) {
	result := make(map[uint32]CompanyASNRow)
	lineCount := 0
	for i, raw := range splitLinesLF(trimBOM(data)) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(raw, "\t")
		if len(fields) != 4 {
			return nil, errSyntax("malformed company ASN registry line %d: expected 4 TSV fields", i+1)
		}
		for k := range fields {
			fields[k] = strings.TrimSpace(fields[k])
			if fields[k] == "" {
				return nil, errSyntax("malformed company ASN registry line %d: empty TSV field", i+1)
			}
		}
		asn, perr := bgpindex.ParseASNToken(fields[0])
		if perr != nil {
			return nil, errSyntax("invalid company ASN on line %d: %q", i+1, fields[0])
		}
		if guardASNs[asn] {
			return nil, errGuard("Global Guard ASN AS%d cannot enter corporate ASN registry", asn)
		}
		row := CompanyASNRow{Group: fields[1], Entity: fields[2], Evidence: fields[3]}
		if prev, exists := result[asn]; exists && prev != row {
			return nil, errGuard("conflicting company ownership entries for AS%d", asn)
		}
		result[asn] = row
		lineCount++
	}
	if lineCount < minimum {
		return nil, errGuard("company ASN allowlist unexpectedly small: %d entries (min %d)", lineCount, minimum)
	}
	return result, nil
}

func ReadCompanyASNPolicy(path string, registry map[uint32]CompanyASNRow, guardASNs map[uint32]bool) (map[uint32]CompanyPolicyRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCompanyASNPolicy(data, registry, guardASNs)
}

// ParseCompanyASNPolicy validates policy against the supplied registry snapshot.
func ParseCompanyASNPolicy(data []byte, registry map[uint32]CompanyASNRow, guardASNs map[uint32]bool) (map[uint32]CompanyPolicyRow, error) {
	policy := make(map[uint32]CompanyPolicyRow)
	headerSeen := false
	for i, raw := range splitLinesLF(trimBOM(data)) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(raw, "\t")
		if !headerSeen {
			if len(fields) != 4 || fields[0] != "ASN" || fields[1] != "EXCEPTION_CLASS" || fields[2] != "COMPANY_GROUP" || fields[3] != "POLICY_NOTE" {
				return nil, errSyntax("unexpected company policy TSV header on line %d", i+1)
			}
			headerSeen = true
			continue
		}
		if len(fields) != 4 {
			return nil, errSyntax("malformed ASN exception policy row %d", i+1)
		}
		asn, perr := bgpindex.ParseASNToken(fields[0])
		if perr != nil {
			return nil, errSyntax("invalid policy ASN on line %d: %q", i+1, fields[0])
		}
		if guardASNs[asn] {
			return nil, errGuard("Global Guard ASN AS%d cannot enter corporate ASN policy", asn)
		}
		role := strings.TrimSpace(fields[1])
		if role != "CORE_CORPORATE" && role != "SHARED_INFRA" {
			return nil, errSyntax("invalid exception class for AS%d: %s", asn, role)
		}
		if _, dup := policy[asn]; dup {
			return nil, errGuard("duplicate exception policy for AS%d", asn)
		}
		regRow, ok := registry[asn]
		if !ok {
			return nil, errGuard("policy ASN AS%d is absent from company registry", asn)
		}
		group := strings.TrimSpace(fields[2])
		if group != regRow.Group {
			return nil, errGuard("company group mismatch for AS%d: policy=%q registry=%q", asn, group, regRow.Group)
		}
		policy[asn] = CompanyPolicyRow{Class: role, Group: group, Note: strings.TrimSpace(fields[3])}
	}
	for asn := range registry {
		if _, ok := policy[asn]; !ok {
			return nil, errGuard("company ASN AS%d missing exception policy entry", asn)
		}
	}
	return policy, nil
}

var staticASNRE = regexp.MustCompile(`^AS([1-9][0-9]*)$`)

func ReadStaticOverrides(path string) (map[string]StaticOverrideRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := splitLinesLF(trimBOM(data))
	if len(lines) == 0 {
		return nil, errSyntax("%s: empty static overrides file", path)
	}
	header := strings.Split(lines[0], "\t")
	wantHeader := []string{"cidr", "asn", "reason", "added_date", "review_after"}
	if len(header) != len(wantHeader) {
		return nil, errSyntax("%s: unexpected override schema", path)
	}
	for i := range wantHeader {
		if header[i] != wantHeader[i] {
			return nil, errSyntax("%s: unexpected override header column %d: %q", path, i, header[i])
		}
	}
	out := make(map[string]StaticOverrideRow)
	for i, raw := range lines[1:] {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		fields := strings.Split(raw, "\t")
		if len(fields) != 5 {
			return nil, errSyntax("%s:%d: expected 5 TSV fields", path, i+2)
		}
		for _, f := range fields {
			if f == "" {
				return nil, errSyntax("%s:%d: empty field", path, i+2)
			}
		}
		p, perr := parsePrefixStringStrict(fields[0])
		if perr != nil || p.Bits() == 0 {
			return nil, errSyntax("%s:%d: invalid or non-canonical prefix %q", path, i+2, fields[0])
		}
		pStr := FormatPrefixPython(p)
		if pStr != fields[0] {
			return nil, errSyntax("%s:%d: non-canonical prefix string %q != %q", path, i+2, fields[0], pStr)
		}
		m := staticASNRE.FindStringSubmatch(fields[1])
		if m == nil {
			return nil, errSyntax("%s:%d: invalid ASN %q", path, i+2, fields[1])
		}
		asn64, aerr := strconv.ParseUint(m[1], 10, 64)
		if aerr != nil || asn64 == 0 || asn64 > 4294967295 {
			return nil, errSyntax("%s:%d: ASN out of range %q", path, i+2, fields[1])
		}
		added, e1 := time.Parse(time.DateOnly, fields[3])
		review, e2 := time.Parse(time.DateOnly, fields[4])
		if e1 != nil || e2 != nil || review.Before(added) || strings.TrimSpace(fields[2]) != fields[2] {
			return nil, errSyntax("%s:%d: invalid review metadata", path, i+2)
		}
		if _, dup := out[pStr]; dup {
			return nil, errSyntax("%s:%d: duplicate static override %s", path, i+2, pStr)
		}
		out[pStr] = StaticOverrideRow{
			Prefix:      p,
			PrefixStr:   pStr,
			ASN:         uint32(asn64),
			Reason:      fields[2],
			AddedDate:   fields[3],
			ReviewAfter: fields[4],
		}
	}
	return out, nil
}

// RunASNExtractionFromIndex ports extract_ru_asn_prefixes_v41.py (Go index mode),
// build_company_asn_prefix_classes_v41.py, and build_company_asn_prefixes.py.
func RunASNExtractionFromIndex(
	indexDir string,
	rirRUPath, rirBYKZPath, companyPath, policyPath, globalGuardPath, overridesPath string,
	ruPrefixesOut, globalPrefixesOut, asnManifestOut, companyManifestOut, asnStatsOut string,
	companyOut, coreOut, sharedOut, regionalOut string,
	nowUTC time.Time,
	minRIR, minCompany, minActiveSelected, minActiveBYKZ, minGlobal int,
	cache ...*FileHashCache,
) (*ASNExtractOutputs, error) {
	guardASNs, err := LoadGlobalGuardASNs(globalGuardPath)
	if err != nil {
		return nil, err
	}
	rirRU, err := ReadRIRASNFile(rirRUPath, "RU", minRIR)
	if err != nil {
		return nil, err
	}
	rirBYKZ, err := ReadRIRASNFile(rirBYKZPath, "BY/KZ", minRIR)
	if err != nil {
		return nil, err
	}
	company, err := ReadCompanyASNRegistry(companyPath, guardASNs, minCompany)
	if err != nil {
		return nil, err
	}
	companyPolicy, err := ReadCompanyASNPolicy(policyPath, company, guardASNs)
	if err != nil {
		return nil, err
	}
	overrides, err := ReadStaticOverrides(overridesPath)
	if err != nil {
		return nil, err
	}

	// Verify index manifest schema & target coverage
	manifestBytes, err := os.ReadFile(indexDir + string(os.PathSeparator) + "index-manifest.json")
	if err != nil {
		return nil, errIntegrity("missing BGP index manifest: %v", err)
	}
	var idxManifest bgpindex.Manifest
	if err := json.Unmarshal(manifestBytes, &idxManifest); err != nil {
		return nil, errIntegrity("invalid BGP index manifest: %v", err)
	}
	if idxManifest.Schema != bgpindex.SchemaVersion {
		return nil, errIntegrity("unsupported BGP index schema: %q", idxManifest.Schema)
	}
	if idxManifest.IPverse.NonObjectJSON != 0 || idxManifest.IPverse.MalformedJSON != 0 {
		return nil, errIntegrity("ipverse archive contains malformed or non-object JSON")
	}

	type activeRow struct {
		group, entity, basis, handle, desc, country string
		ipv4, ipv6                                  int
	}
	active := make(map[uint32]*activeRow)
	selectedOrigins := make(map[netip.Prefix]map[uint32]bool)
	rirPrefixSet := make(map[netip.Prefix]bool)
	byKzPrefixSet := make(map[netip.Prefix]bool)
	companyPrefixSet := make(map[netip.Prefix]bool)
	companyCountries := make(map[string]int)
	rirMismatch := make(map[string]int)
	regMismatch := make(map[string]int)
	rawSelV4, rawSelV6 := 0, 0
	rawRIRV4, rawRIRV6 := 0, 0
	rawCompV4, rawCompV6 := 0, 0

	obsFile, err := os.Open(indexDir + string(os.PathSeparator) + "regional_asn_observations.jsonl")
	if err != nil {
		return nil, errIntegrity("missing regional_asn_observations.jsonl: %v", err)
	}
	defer obsFile.Close()
	sc := bufio.NewScanner(obsFile)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec bgpindex.RegionalASNObservation
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, errIntegrity("invalid observation JSONL row: %v", err)
		}
		asn := rec.ASN
		isRU := rirRU[asn]
		isBYKZ := rirBYKZ[asn]
		comp, isComp := company[asn]
		if !IsSelectedASN(asn, rirRU, rirBYKZ, company) {
			continue
		}
		row, exists := active[asn]
		if !exists {
			var reasons []string
			if isRU {
				reasons = append(reasons, "RIR_RU")
			}
			if isBYKZ {
				reasons = append(reasons, "RIR_BY/KZ")
			}
			if isComp {
				reasons = append(reasons, "COMPANY_ALLOWLIST")
			}
			grp, ent := "-", "-"
			if isComp {
				grp, ent = comp.Group, comp.Entity
			}
			row = &activeRow{
				group: grp, entity: ent, basis: strings.Join(reasons, "+"),
				handle: rec.Handle, desc: rec.Description, country: rec.CountryCode,
			}
			active[asn] = row
		}
		if isComp {
			companyCountries[rec.CountryCode]++
		}
		if isRU && rec.CountryCode != "RU" {
			rirMismatch[rec.CountryCode]++
		}
		if isBYKZ && rec.CountryCode != "BY" && rec.CountryCode != "KZ" {
			regMismatch[rec.CountryCode]++
		}
		row.ipv4 += rec.RawIPv4
		row.ipv6 += rec.RawIPv6
		rawSelV4 += rec.RawIPv4
		rawSelV6 += rec.RawIPv6
		if isRU {
			rawRIRV4 += rec.RawIPv4
			rawRIRV6 += rec.RawIPv6
		}
		if isComp {
			rawCompV4 += rec.RawIPv4
			rawCompV6 += rec.RawIPv6
		}
		addList := func(list []string) error {
			for _, tok := range list {
				p, perr := parsePrefixStringStrict(tok)
				if perr != nil {
					return errIntegrity("invalid indexed prefix %q for AS%d: %v", tok, asn, perr)
				}
				if selectedOrigins[p] == nil {
					selectedOrigins[p] = make(map[uint32]bool)
				}
				selectedOrigins[p][asn] = true
				if isRU {
					rirPrefixSet[p] = true
				}
				if isBYKZ {
					byKzPrefixSet[p] = true
				}
				if isComp {
					companyPrefixSet[p] = true
				}
			}
			return nil
		}
		if err := addList(rec.IPv4); err != nil {
			return nil, err
		}
		if err := addList(rec.IPv6); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	// Filter active ASNs with >0 prefixes
	for asn, row := range active {
		if row.ipv4+row.ipv6 == 0 {
			delete(active, asn)
		}
	}

	// Apply Static DIRECT overrides (Rule 5)
	for _, ov := range overrides {
		if !IsSelectedASN(ov.ASN, rirRU, rirBYKZ, company) {
			return nil, errGuard("Static DIRECT override %s uses unselected ASN AS%d", ov.PrefixStr, ov.ASN)
		}
		if selectedOrigins[ov.Prefix] == nil {
			selectedOrigins[ov.Prefix] = make(map[uint32]bool)
		}
		selectedOrigins[ov.Prefix][ov.ASN] = true
	}

	activeBYKZ := 0
	for asn := range active {
		if rirBYKZ[asn] {
			activeBYKZ++
		}
	}
	if len(active) < minActiveSelected || len(selectedOrigins) == 0 {
		return nil, errGuard("too few selected ASNs with BGP data: ASNs=%d prefixes=%d", len(active), len(selectedOrigins))
	}
	if activeBYKZ < minActiveBYKZ {
		return nil, errGuard("too few active BY/KZ RIR ASNs: %d (min %d)", activeBYKZ, minActiveBYKZ)
	}
	if idxManifest.IPverse.UniqueGlobalPrefixes < minGlobal {
		return nil, errGuard("global ipverse prefix set unexpectedly small: %d (min %d)", idxManifest.IPverse.UniqueGlobalPrefixes, minGlobal)
	}

	// Sort all selected prefixes
	selPrefixes := make([]netip.Prefix, 0, len(selectedOrigins))
	for p := range selectedOrigins {
		selPrefixes = append(selPrefixes, p)
	}
	sortPrefixList(selPrefixes)

	// Write geoip_RU_BY_KZ_asn_bgp_prefixes.txt with exact provenance labels (Rule 12)
	var ruSB strings.Builder
	ruSB.WriteString("# DIRECT prefixes selected from RIR-RU/BY/KZ or curated company BGP origins, plus explicit static Yandex DIRECT overrides.\n")
	ruSB.WriteString("# ipverse countryCode is audit-only. [STATIC-DIRECT] marks a project-approved prefix pinned independently of the rolling BGP observation window.\n")
	var compSB, coreSB, sharedSB, regSB strings.Builder

	var compList, coreList, sharedList, regList []netip.Prefix
	for _, p := range selPrefixes {
		pStr := FormatPrefixPython(p)
		asnMap := selectedOrigins[p]
		asns := make([]uint32, 0, len(asnMap))
		for a := range asnMap {
			asns = append(asns, a)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		ov, isStatic := overrides[pStr]
		var originLabels []string
		var compOrigins, coreOrigins, sharedOrigins, protOrigins []string
		for _, asn := range asns {
			var labels []string
			if rirRU[asn] {
				labels = append(labels, "RIR-RU")
			}
			if rirBYKZ[asn] {
				labels = append(labels, "RIR-BY/KZ")
			}
			if c, ok := company[asn]; ok {
				labels = append(labels, strings.ReplaceAll(c.Group, " ", "_"))
				compOrigins = append(compOrigins, fmt.Sprintf("AS%d", asn))
				if pol, pok := companyPolicy[asn]; pok {
					if pol.Class == "CORE_CORPORATE" {
						coreOrigins = append(coreOrigins, fmt.Sprintf("AS%d", asn))
					} else if pol.Class == "SHARED_INFRA" {
						sharedOrigins = append(sharedOrigins, fmt.Sprintf("AS%d", asn))
					}
				}
			}
			if rirRU[asn] || rirBYKZ[asn] || func() bool { _, ok := company[asn]; return ok }() {
				protOrigins = append(protOrigins, fmt.Sprintf("AS%d", asn))
			}
			lbl := fmt.Sprintf("AS%d[%s]", asn, strings.Join(labels, "+"))
			if isStatic && asn == ov.ASN {
				lbl += "[STATIC-DIRECT]"
			}
			originLabels = append(originLabels, lbl)
		}
		fmt.Fprintf(&ruSB, "%s # %s\n", pStr, strings.Join(originLabels, ","))
		if len(compOrigins) > 0 {
			compList = append(compList, p)
			fmt.Fprintf(&compSB, "%s # %s\n", pStr, strings.Join(compOrigins, ","))
		}
		if len(coreOrigins) > 0 {
			coreList = append(coreList, p)
			fmt.Fprintf(&coreSB, "%s # %s\n", pStr, strings.Join(compOrigins, ","))
		} else if len(sharedOrigins) > 0 {
			sharedList = append(sharedList, p)
			fmt.Fprintf(&sharedSB, "%s # %s\n", pStr, strings.Join(compOrigins, ","))
		}
		if len(protOrigins) > 0 {
			regList = append(regList, p)
			fmt.Fprintf(&regSB, "%s # %s\n", pStr, strings.Join(protOrigins, ","))
		}
	}

	if err := writeLF(ruPrefixesOut, ruSB.String()); err != nil {
		return nil, err
	}
	selectedSHA, _, err := hashReplayFile(ruPrefixesOut, cache...)
	if err != nil {
		return nil, err
	}
	companySHA, _, err := hashReplayFile(companyPath, cache...)
	if err != nil {
		return nil, err
	}
	policySHA, _, err := hashReplayFile(policyPath, cache...)
	if err != nil {
		return nil, err
	}
	ruSHA, _, err := hashReplayFile(rirRUPath, cache...)
	if err != nil {
		return nil, err
	}
	byKzSHA, _, err := hashReplayFile(rirBYKZPath, cache...)
	if err != nil {
		return nil, err
	}
	// Restore the provenance headers consumed by the independent priority gate.
	companyBinding := fmt.Sprintf("# Exact selected-origin prefixes from the same pinned ipverse snapshot used by the base builder.\n# selected_origin_input_sha256=%s\n# company_registry_sha256=%s\n# exception_policy_sha256=%s\n", selectedSHA, companySHA, policySHA)
	for _, output := range []struct {
		path, title, rows string
	}{
		{companyOut, "all allowlisted company-ASN origin prefixes", compSB.String()},
		{coreOut, "CORE_CORPORATE origin prefixes (protected from resolver-only blocks)", coreSB.String()},
		{sharedOut, "SHARED_INFRA origin prefixes (protected from resolver-only blocks)", sharedSB.String()},
	} {
		if err := writeLF(output.path, "# v41 "+output.title+"\n"+companyBinding+output.rows); err != nil {
			return nil, err
		}
	}
	regionalBinding := fmt.Sprintf("# v41.1 exact BGP prefixes with a curated corporate or RIR-RU/BY/KZ origin ASN\n# Prefixes come from the same pinned ipverse archive-derived selected-origin input used by the v37 base build.\n# selected_origin_input_sha256=%s\n# company_asn_registry_sha256=%s\n# rir_ru_asn_registry_sha256=%s\n# rir_by_kz_asn_registry_sha256=%s\n", selectedSHA, companySHA, ruSHA, byKzSHA)
	if err := writeLF(regionalOut, regionalBinding+regSB.String()); err != nil {
		return nil, err
	}

	// Copy global_bgp_prefixes.txt with LF
	globData, err := os.ReadFile(indexDir + string(os.PathSeparator) + "global_bgp_prefixes.txt")
	if err != nil {
		return nil, errIntegrity("missing global_bgp_prefixes.txt: %v", err)
	}
	globLines := splitLinesLF(globData)
	var globPrefixes []netip.Prefix
	var globSB strings.Builder
	for _, line := range globLines {
		globSB.WriteString(line + "\n")
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if p, perr := parsePrefixStringStrict(t); perr == nil {
			globPrefixes = append(globPrefixes, p)
		}
	}
	if err := writeLF(globalPrefixesOut, globSB.String()); err != nil {
		return nil, err
	}

	// Write ASN manifest
	activeASNs := make([]uint32, 0, len(active))
	for a := range active {
		activeASNs = append(activeASNs, a)
	}
	sort.Slice(activeASNs, func(i, j int) bool { return activeASNs[i] < activeASNs[j] })
	var manSB strings.Builder
	manSB.WriteString("ASN\tCOMPANY_GROUP\tLEGAL_ENTITY\tINCLUSION_BASIS\tHANDLE\tDESCRIPTION\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\n")
	for _, asn := range activeASNs {
		r := active[asn]
		fmt.Fprintf(&manSB, "AS%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n", asn, r.group, r.entity, r.basis, r.handle, r.desc, r.country, r.ipv4, r.ipv6)
	}
	if err := writeLF(asnManifestOut, manSB.String()); err != nil {
		return nil, err
	}

	// Write company ASN manifest
	compASNs := make([]uint32, 0, len(company))
	for a := range company {
		compASNs = append(compASNs, a)
	}
	sort.Slice(compASNs, func(i, j int) bool { return compASNs[i] < compASNs[j] })
	var cmanSB strings.Builder
	cmanSB.WriteString("ASN\tCOMPANY_GROUP\tLEGAL_ENTITY_OR_NOTE\tEVIDENCE\tACTIVE_IN_IPVERSE\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\tALSO_RIR_RU\tALSO_RIR_BY_KZ\n")
	for _, asn := range compASNs {
		c := company[asn]
		r := active[asn]
		act, cc, v4, v6 := "no", "-", 0, 0
		if r != nil {
			act, cc, v4, v6 = "yes", r.country, r.ipv4, r.ipv6
		}
		alsoRU, alsoBK := "no", "no"
		if rirRU[asn] {
			alsoRU = "yes"
		}
		if rirBYKZ[asn] {
			alsoBK = "yes"
		}
		fmt.Fprintf(&cmanSB, "AS%d\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", asn, c.Group, c.Entity, c.Evidence, act, cc, v4, v6, alsoRU, alsoBK)
	}
	if err := writeLF(companyManifestOut, cmanSB.String()); err != nil {
		return nil, err
	}

	// Stats
	formatCounters := func(m map[string]int) string {
		if len(m) == 0 {
			return "none"
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%s=%d", k, m[k])
		}
		return strings.Join(parts, ", ")
	}
	stats := strings.Join([]string{
		"Generated UTC: " + nowUTC.Format(time.RFC3339),
		fmt.Sprintf("ipverse aggregated.json files: %d", idxManifest.IPverse.ArchiveJSONFiles),
		fmt.Sprintf("RIR delegated-stats registered RU ASNs: %d", len(rirRU)),
		fmt.Sprintf("RIR delegated-stats registered BY/KZ ASNs: %d", len(rirBYKZ)),
		fmt.Sprintf("Curated Russian-company ASN allowlist entries: %d", len(company)),
		fmt.Sprintf("Selected RIR-RU/BY/KZ or company ASNs with ipverse BGP data: %d", len(active)),
		fmt.Sprintf("Active BY/KZ RIR ASNs with ipverse announcements: %d", activeBYKZ),
		fmt.Sprintf("Unique prefixes originated by RIR-RU ASNs: %d", len(rirPrefixSet)),
		fmt.Sprintf("Unique prefixes originated by RIR-BY/KZ ASNs: %d", len(byKzPrefixSet)),
		fmt.Sprintf("Unique prefixes originated by curated Russian-company/affiliate ASNs (observed in ipverse): %d", len(companyPrefixSet)),
		fmt.Sprintf("Unique prefixes in DIRECT company-ASN layer (observed + static overrides): %d", len(compList)),
		fmt.Sprintf("Unique prefixes in DIRECT ASN-origin/pinned layer (RIR-RU/BY/KZ OR company allowlist): %d", len(selPrefixes)),
		fmt.Sprintf("Raw selected IPv4 prefix records (RIR-RU OR company allowlist): %d", rawSelV4),
		fmt.Sprintf("Raw selected IPv6 prefix records (RIR-RU OR company allowlist): %d", rawSelV6),
		fmt.Sprintf("Raw company-allowlisted IPv4 prefix records: %d", rawCompV4),
		fmt.Sprintf("Raw company-allowlisted IPv6 prefix records: %d", rawCompV6),
		fmt.Sprintf("Raw RIR-RU IPv4 prefix records: %d", rawRIRV4),
		fmt.Sprintf("Raw RIR-RU IPv6 prefix records: %d", rawRIRV6),
		fmt.Sprintf("Unique global ipverse prefixes: %d", idxManifest.IPverse.UniqueGlobalPrefixes),
		fmt.Sprintf("Raw global IPv4 prefix records: %d", idxManifest.IPverse.RawGlobalIPv4),
		fmt.Sprintf("Raw global IPv6 prefix records: %d", idxManifest.IPverse.RawGlobalIPv6),
		"Company ASN ipverse countryCode distribution (audit only): " + formatCounters(companyCountries),
		"RIR-RU ASN ipverse countryCode mismatches (audit only): " + formatCounters(rirMismatch),
		"RIR-BY/KZ ASN ipverse countryCode mismatches (audit only): " + formatCounters(regMismatch),
		fmt.Sprintf("Invalid/default prefixes skipped: %d", idxManifest.IPverse.InvalidPrefixes),
		fmt.Sprintf("Non-canonical prefix rows normalized: %d", idxManifest.IPverse.NormalizedPrefixes),
		"Country handling: ipverse countryCode is not used as an inclusion filter for selected RIR-RU, RIR-BY/KZ or company-affiliate origin ASNs.",
	}, "\n") + "\n"
	if err := writeLF(asnStatsOut, stats); err != nil {
		return nil, err
	}

	selSpace, err := ipset.FromPrefixes(selPrefixes)
	if err != nil {
		return nil, err
	}
	globSpace, err := ipset.FromPrefixes(globPrefixes)
	if err != nil {
		return nil, err
	}
	compSpace, err := ipset.FromPrefixes(compList)
	if err != nil {
		return nil, err
	}
	coreSpace, err := ipset.FromPrefixes(coreList)
	if err != nil {
		return nil, err
	}
	sharedSpace, err := ipset.FromPrefixes(sharedList)
	if err != nil {
		return nil, err
	}
	regSpace, err := ipset.FromPrefixes(regList)
	if err != nil {
		return nil, err
	}
	return &ASNExtractOutputs{
		SelectedSpace:  selSpace,
		GlobalSpace:    globSpace,
		CompanySpace:   compSpace,
		CoreSpace:      coreSpace,
		SharedSpace:    sharedSpace,
		RegionalSpace:  regSpace,
		SelectedCount:  len(selPrefixes),
		ActiveASNs:     len(active),
		ActiveBYKZASNs: activeBYKZ,
		GlobalCount:    idxManifest.IPverse.UniqueGlobalPrefixes,
	}, nil
}
