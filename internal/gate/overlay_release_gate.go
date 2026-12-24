package gate

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const ReleaseGateReportMarker = "PRE_PUBLICATION_V41_HARD_POLICY_GATE"

var (
	releaseGateSourceKeys = map[string]string{
		"hard":                          "blocked_exact_and_legacy",
		"core":                          "corporate_core_prefixes",
		"shared":                        "shared_infrastructure_prefixes",
		"rir":                           "regional_rir_inventory",
		"regional_origin_prefixes":      "regional_origin_prefixes",
		"regional_admission_exclusions": "regional_admission_exclusions",
		"reviewed_operator_prefixes":    "reviewed_operator_prefixes",
		"kyoresuas_v4":                  "kyoresuas_standard_ipv4",
		"kyoresuas_v6":                  "kyoresuas_standard_ipv6",
		"kyoresuas_services":            "kyoresuas_services_json",
		"hxehex_ip":                     "hxehex_ipwhitelist",
		"escapingworm":                  "escapingworm_operator_whitelist",
	}
	retiredServiceKeys = map[string]bool{
		"kyoresuas_standard_ipv4":         true,
		"kyoresuas_standard_ipv6":         true,
		"kyoresuas_services_json":         true,
		"escapingworm_operator_whitelist": true,
		"hxehex_ipwhitelist":              true,
	}
	hardSourceLabels = map[string]bool{
		"antifilter-subnet.lst":        true,
		"runetfreedom-static-telegram": true,
		"reviewed-rkn-ip-record":       true,
	}
	staticTelegramHard = []string{
		"91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/21", "91.108.16.0/21",
		"91.108.56.0/22", "95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24",
		"2001:67c:4e8::/48", "2001:b28:f23c::/47", "2001:b28:f23f::/48", "2a0a:f280::/32",
	}
	requiredSafetyFlags = map[string]bool{
		"private_precedence_applied":                                     true,
		"official_telegram_precedes_all_direct_exceptions":               true,
		"confirmed_ip_subnet_precedes_all_direct_exceptions":             true,
		"shared_infrastructure_prefixes_exempt_from_resolver_layer_only": false,
		"rkn_exact_ip_and_subnet_blocks_apply_to_shared_infrastructure":  false,
		"legacy_v38_reclassification_preserves_approved_union":           true,
		"rir_rukzby_selected_origin_resolver_protected":                  true,
		"all_direct_protection_masks_are_resolver_only":                  false,
		"private_precedence_over_all_exceptions":                         true,
		"ipsum_24_auto_carved":                                           false,
	}
	overlayQualityMarkers = []string{
		"CORE_CORPORATE",
		"SHARED_INFRA",
		"Antifilter ipsum REVIEW-ONLY IPv4 /24 prefixes",
		"Regional registration alone does not imply corporate ownership",
	}
)

// companyPrefixPartition checks exact BGP origin records, not interval overlap.
// Different origins can legitimately announce nested prefixes.
func companyPrefixPartition(all, core, shared []netip.Prefix) bool {
	allSet := make(map[netip.Prefix]bool, len(all))
	coreSet := make(map[netip.Prefix]bool, len(core))
	for _, p := range all {
		allSet[p] = true
	}
	for _, p := range core {
		if !allSet[p] {
			return false
		}
		coreSet[p] = true
	}
	union := make(map[netip.Prefix]bool, len(allSet))
	for p := range coreSet {
		union[p] = true
	}
	for _, p := range shared {
		if !allSet[p] || coreSet[p] {
			return false
		}
		union[p] = true
	}
	return len(union) == len(allSet)
}

// OverlayOptions configures ValidateOverlay.
type OverlayOptions struct {
	GlobalGuardRoot              string
	RISDir                       string
	Engine                       string
	BGPIndexDir                  string
	NormalizedDir                string
	BasePath                     string
	GeoIPPath                    string
	TelegramFeedPath             string
	BlockedUnionPath             string
	BlockedExactPath             string
	BlockedResolvedPath          string
	CompanyAllPath               string
	CompanyCorePath              string
	CompanySharedPath            string
	RegionalOriginPrefixesPath   string
	RegionalAdmissionPath        string
	ReviewedIPv6AdmissionPath    string
	ReviewedOperatorPrefixesPath string
	TemporaryRetentionPath       string
	EffectiveBlockedPath         string
	ManifestPath                 string
	QualityPath                  string
	RIRPath                      string
	VerifiedServiceOverlayPath   string
	DataDir                      string
}

func resolveDataDir(dataDir, regPath string) string {
	if dataDir != "" {
		return dataDir
	}
	if regPath != "" {
		return filepath.Dir(regPath)
	}
	return filepath.Join(".github", "data")
}

func verifyHashMatch(manifestInputSHA map[string]string, key, path string) error {
	if path == "" {
		return fmt.Errorf("missing input path for %s", key)
	}
	got, err := replay.SHA256FileHex(path)
	if err != nil {
		return err
	}
	if manifestInputSHA[key] != got {
		return fmt.Errorf("build input SHA-256 mismatch: %s", key)
	}
	return nil
}

// ValidateOverlay performs the independent class-aware protobuf & block-precedence validation.
func ValidateOverlay(opts OverlayOptions, stdout io.Writer) error {
	ctx, err := loadPrePublishContext(PrePublishOptions{Overlay: opts}, true, false, false)
	if err != nil {
		return err
	}
	return validateOverlay(ctx, opts, stdout)
}

func validateOverlay(ctx *PrePublishContext, opts OverlayOptions, stdout io.Writer) error {
	if opts.Engine == "go" && opts.BGPIndexDir == "" {
		return errors.New("--bgp-index-dir is required when --engine=go")
	}
	dataDir := resolveDataDir(opts.DataDir, opts.RegionalAdmissionPath)
	reduced := opts.NormalizedDir != ""

	dat, err := ctx.dat(opts.GeoIPPath)
	if err != nil {
		return err
	}
	cats, datSHA := dat.categories, dat.sha
	ru, priv := cats["RU"], cats["PRIVATE"]
	man := ctx.manifest
	var outSHA string
	_ = json.Unmarshal(man["output_sha256"], &outSHA)
	if outSHA != datSHA {
		return errors.New("Manifest output SHA-256 does not match GeoIP protobuf")
	}
	var inputSHA map[string]string
	_ = json.Unmarshal(man["input_sha256"], &inputSHA)

	coreProfile, err := coreGuardProfileWithReader(man, opts.NormalizedDir, ctx.readFile)
	if err != nil {
		return err
	}
	if !coreProfile {
		return errors.New("overlay validation requires Core profile")
	}

	// The block profile is independent of the normalized DAT catalog.
	var coreBlocks bool
	if raw, ok := man["core_blocks"]; ok {
		if json.Unmarshal(raw, &coreBlocks) != nil || !coreBlocks || !reduced {
			return errors.New("invalid Core blocked-source profile")
		}
		if _, exists := inputSHA["antifilter_ipsum"]; exists {
			return errors.New("advisory ipsum binding in Core block profile")
		}
	}

	// Verify required manifest input hashes
	for key, path := range map[string]string{
		"corporate_company_asn_origin_prefixes": opts.CompanyAllPath,
		"corporate_core_prefixes":               opts.CompanyCorePath,
		"shared_infrastructure_prefixes":        opts.CompanySharedPath,
		"blocked_exact_and_legacy":              opts.BlockedExactPath,
		"blocked_resolver_only":                 opts.BlockedResolvedPath,
		"regional_origin_prefixes":              opts.RegionalOriginPrefixesPath,
		"regional_admission_exclusions":         opts.RegionalAdmissionPath,
		"reviewed_operator_prefixes":            opts.ReviewedOperatorPrefixesPath,
		"reviewed_corporate_byoip":              filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"),
		"corporate_asn_policy":                  filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"),
		"routing_fixtures":                      filepath.Join(dataDir, "v41-routing-fixtures.tsv"),
	} {
		if err := ctx.verifyHash(inputSHA, key, path); err != nil {
			return err
		}
	}
	if reduced {
		ovPath := opts.VerifiedServiceOverlayPath
		if ovPath == "" {
			ovPath = filepath.Join(dataDir, "v42-verified-service-overlay.tsv")
		}
		if err := ctx.verifyHash(inputSHA, "verified_service_overlay", ovPath); err != nil {
			return err
		}
		if val, exists := inputSHA["hxehex_ipwhitelist"]; exists && val != "" {
			return errors.New("HXEHEX diagnostic source provenance mismatch")
		}
	}

	// Verify official Telegram snapshot metadata
	feedPath := opts.TelegramFeedPath
	if feedPath == "" {
		feedPath = filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	}
	tgPrefixes, err := ctx.readTelegram(feedPath)
	if err != nil {
		return err
	}
	tgSHA := ctx.file(feedPath).sha
	var tgMeta struct {
		CIDRs       int    `json:"cidrs"`
		InputSHA256 string `json:"input_sha256"`
	}
	if err := json.Unmarshal(man["telegram_official"], &tgMeta); err != nil || tgMeta.CIDRs != len(tgPrefixes) || tgMeta.InputSHA256 != tgSHA {
		return errors.New("Manifest official Telegram snapshot mismatch")
	}

	// Disjointness checks: RU vs PRIVATE, RU vs effective_blocked
	effList, err := ctx.readCIDRs(opts.EffectiveBlockedPath, true)
	if err != nil {
		return err
	}
	effSp, err := ipset.FromPrefixes(effList)
	if err != nil {
		return err
	}
	if !ru.Intersect(effSp).IsEmpty() {
		return errors.New("RU intersects effective blocked set")
	}

	// Company core/shared partition check
	compAllList, err := ctx.readCIDRs(opts.CompanyAllPath, false)
	if err != nil {
		return err
	}
	compCoreList, err := ctx.readCIDRs(opts.CompanyCorePath, false)
	if err != nil {
		return err
	}
	compSharedList, err := ctx.readCIDRs(opts.CompanySharedPath, false)
	if err != nil {
		return err
	}
	if !companyPrefixPartition(compAllList, compCoreList, compSharedList) {
		return errors.New("Company core/shared masks are not a disjoint exact partition")
	}

	// Blocked union == exact | resolved
	bUnionList, err := ctx.readCIDRs(opts.BlockedUnionPath, true)
	if err != nil {
		return err
	}
	bExactList, err := ctx.readCIDRs(opts.BlockedExactPath, true)
	if err != nil {
		return err
	}
	bResList, err := ctx.readCIDRs(opts.BlockedResolvedPath, true)
	if err != nil {
		return err
	}
	bUnionSp, _ := ipset.FromPrefixes(bUnionList)
	bExactSp, _ := ipset.FromPrefixes(bExactList)
	bResSp, _ := ipset.FromPrefixes(bResList)
	if coreBlocks && (!bResSp.IsEmpty() || !bUnionSp.Equal(bExactSp)) {
		return errors.New("Core approved blocks must equal exact evidence without resolver entries")
	}
	if !bUnionSp.Equal(bExactSp.Union(bResSp)) {
		return errors.New("Approved blocked address-space union differs from exact + resolver sidecars")
	}

	// Safety flags & ipsum_auto_carved
	var safety map[string]any
	if err := json.Unmarshal(man["safety"], &safety); err != nil {
		return errors.New("missing manifest safety flags")
	}
	for k, want := range requiredSafetyFlags {
		if coreBlocks && k == "legacy_v38_reclassification_preserves_approved_union" {
			want = false
		}
		got, ok := safety[k].(bool)
		if !ok || got != want {
			return fmt.Errorf("Missing or incorrect v41 policy safety flag: %s=%v", k, safety[k])
		}
	}
	var blockedSec struct {
		IpsumAutoCarved *bool `json:"ipsum_auto_carved"`
	}
	if err := json.Unmarshal(man["blocked"], &blockedSec); err != nil || blockedSec.IpsumAutoCarved == nil || *blockedSec.IpsumAutoCarved {
		return errors.New("v41 must keep ipsum /24 summaries review-only")
	}

	// Reviewed foreign admission roles & records
	v6Prefixes, v6Rows, err := ctx.readTSV(opts.ReviewedIPv6AdmissionPath, true)
	if err != nil {
		return err
	}
	v6TableSHA := ctx.file(opts.ReviewedIPv6AdmissionPath).sha
	var v6Sec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man[ReviewedIPv6RecordKey], &v6Sec); err != nil || v6Sec.Role != DirectAdmissionRole ||
		inputSHA[ReviewedIPv6RecordKey] != v6TableSHA || !manifestRecordsEqual(v6Sec.Records, v6Rows) {
		return errors.New("Reviewed IPv6 admission exclusion provenance mismatch")
	}
	regList, regRows, err := ctx.readTSV(opts.RegionalAdmissionPath, false)
	if err != nil {
		return err
	}
	var regSec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man["regional_admission_exclusions"], &regSec); err != nil || regSec.Role != DirectAdmissionRole ||
		!manifestRecordsEqual(regSec.Records, regRows) {
		return errors.New("Regional admission exclusion provenance mismatch")
	}

	// CORE/BYOIP coverage check after PRIVATE & mandatory exclusions
	byoipList, _, err := ctx.readTSV(filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"), false)
	if err != nil {
		return err
	}
	corpSp, _ := ipset.FromPrefixes(joinPrefixes(compCoreList, byoipList))
	geoSp, _ := ipset.FromPrefixes(joinPrefixes(regList, v6Prefixes))
	cdnSp, err := reviewedCDNForProfileWithReader(man, dataDir, coreProfile, ctx.readFile)
	if coreProfile && err != nil {
		return err
	}
	admSp := geoSp.Subtract(cdnSp.Union(corpSp))
	if !ru.Intersect(admSp).IsEmpty() {
		return errors.New("DIRECT intersects reviewed foreign admission exclusion")
	}
	coreMissing := corpSp.Subtract(priv).Subtract(effSp).Subtract(admSp).Subtract(ru)
	if !coreMissing.IsEmpty() {
		return errors.New("CORE_CORPORATE prefix coverage lost")
	}

	// RIR country set == {RU, BY, KZ}
	rirRaw, err := ctx.readFile(opts.RIRPath)
	if err != nil {
		return err
	}
	rr := csv.NewReader(strings.NewReader(string(rirRaw)))
	rr.Comma = '\t'
	rh, err := rr.Read()
	if err != nil {
		return err
	}
	cIdx := slicesIndex(rh, "country")
	if cIdx < 0 {
		return errors.New("RIR inventory missing country column")
	}
	countries := map[string]bool{}
	for {
		rec, rerr := rr.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
		countries[rec[cIdx]] = true
	}
	if len(countries) != 3 || !countries["RU"] || !countries["BY"] || !countries["KZ"] {
		return fmt.Errorf("RIR resource inventory country set mismatch: %v", countries)
	}

	// Quality report markers
	qualRaw, err := ctx.readFile(opts.QualityPath)
	if err != nil {
		return err
	}
	qualText := string(qualRaw)
	for _, m := range overlayQualityMarkers {
		if !strings.Contains(qualText, m) {
			return fmt.Errorf("v41 quality report missing policy marker: %s", m)
		}
	}

	rep := map[string]any{
		"geoip_bytes":                    dat.bytes,
		"geoip_sha256":                   datSHA,
		"ru_cidrs":                       len(ru.ToCIDRs()),
		"private_cidrs":                  len(priv.ToCIDRs()),
		"approved_blocked_prefixes":      len(bUnionList),
		"effective_blocked_prefixes":     len(effList),
		"exact_hard_prefixes":            len(bExactList),
		"company_prefixes":               len(compAllList),
		"core_company_prefixes":          len(compCoreList),
		"shared_infrastructure_prefixes": len(compSharedList),
		"status":                         "VALID",
	}
	if stdout != nil {
		b, _ := json.Marshal(rep)
		_, _ = stdout.Write(append(b, '\n'))
	}
	return nil
}

func slicesIndex(s []string, target string) int {
	for i, v := range s {
		if v == target {
			return i
		}
	}
	return -1
}

// ReleaseGateOptions configures ValidateReleaseGate.
type ReleaseGateOptions struct {
	GlobalGuardRoot              string
	RISDir                       string
	Engine                       string
	BGPIndexDir                  string
	NormalizedDir                string
	BasePath                     string
	GeoIPPath                    string
	ManifestPath                 string
	QualityPath                  string
	HardPath                     string
	TelegramFeedPath             string
	CurrentSubnetFeedPath        string
	ConfirmedIPRecordsPath       string
	RegionalAdmissionPath        string
	ReviewedIPv6AdmissionPath    string
	ReviewedOperatorPrefixesPath string
	TemporaryRetentionPath       string
	EffectiveBlockedPath         string
	CorePath                     string
	SharedPath                   string
	RegionalOriginPrefixesPath   string
	RIRPath                      string
	VerifiedServiceOverlayPath   string
	DataDir                      string
}

type hardRow struct {
	Prefix netip.Prefix
	Tags   []string
}

func readHardSources(path string) ([]hardRow, map[netip.Prefix]map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return parseHardSources(raw)
}

func parseHardSources(raw []byte) ([]hardRow, map[netip.Prefix]map[string]bool, error) {
	var rows []hardRow
	byPrefix := map[netip.Prefix]map[string]bool{}
	for i, line := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pfxStr, prov, ok := strings.Cut(line, "#")
		prov = strings.TrimSpace(prov)
		if !ok || !strings.HasPrefix(prov, "sources=") {
			return nil, nil, fmt.Errorf("hard source row %d is missing provenance", i+1)
		}
		p, perr := netip.ParsePrefix(strings.TrimSpace(pfxStr))
		if perr != nil || p != p.Masked() {
			return nil, nil, fmt.Errorf("hard source row %d has invalid CIDR", i+1)
		}
		parts := strings.Split(strings.TrimPrefix(prov, "sources="), ",")
		tagMap := map[string]bool{}
		var tags []string
		for _, part := range parts {
			t := strings.TrimSpace(part)
			if t == "" || !hardSourceLabels[t] {
				return nil, nil, fmt.Errorf("hard source row %d has non-IP or unknown evidence: %s", i+1, t)
			}
			if !tagMap[t] {
				tagMap[t] = true
				tags = append(tags, t)
			}
		}
		if len(tags) == 0 {
			return nil, nil, fmt.Errorf("hard source row %d has non-IP or unknown evidence", i+1)
		}
		sort.Strings(tags)
		rows = append(rows, hardRow{Prefix: p, Tags: tags})
		byPrefix[p] = tagMap
	}
	if len(rows) == 0 {
		return nil, nil, errors.New("hard source has no CIDR records")
	}
	return rows, byPrefix, nil
}

func verifyHardEvidence(byPrefix map[netip.Prefix]map[string]bool, subnetFeed, confirmedPath string) error {
	subnets, _, _, err := replay.ReadBlockedFeed(subnetFeed)
	if err != nil {
		return err
	}
	confirmed, err := replay.ReadConfirmedIPRecords(confirmedPath)
	if err != nil {
		return err
	}
	return checkHardEvidence(byPrefix, subnets, confirmed)
}

func (c *PrePublishContext) verifyHardEvidence(byPrefix map[netip.Prefix]map[string]bool, subnetFeed, confirmedPath string) error {
	raw, err := c.readFile(subnetFeed)
	if err != nil {
		return err
	}
	subnets, _, _, err := replay.ParseBlockedFeed(raw)
	if err != nil {
		return err
	}
	raw, err = c.readFile(confirmedPath)
	if err != nil {
		return err
	}
	confirmed, err := replay.ParseConfirmedIPRecords(confirmedPath, raw)
	if err != nil {
		return err
	}
	return checkHardEvidence(byPrefix, subnets, confirmed)
}

func checkHardEvidence(byPrefix map[netip.Prefix]map[string]bool, subnets []netip.Prefix, confirmed map[netip.Prefix]bool) error {
	expected := map[netip.Prefix]map[string]bool{}
	add := func(p netip.Prefix, src string) {
		m := expected[p]
		if m == nil {
			m = map[string]bool{}
			expected[p] = m
		}
		m[src] = true
	}
	for _, p := range subnets {
		if replay.SubnetAutoApproved(p) {
			add(p, "antifilter-subnet.lst")
		}
	}
	for _, s := range staticTelegramHard {
		add(netip.MustParsePrefix(s), "runetfreedom-static-telegram")
	}
	for p := range confirmed {
		add(p, "reviewed-rkn-ip-record")
	}
	if len(byPrefix) != len(expected) {
		return errors.New("Hard sidecar does not match current explicit IP/subnet evidence")
	}
	for p, wantTags := range expected {
		gotTags, ok := byPrefix[p]
		if !ok || len(gotTags) != len(wantTags) {
			return errors.New("Hard sidecar does not match current explicit IP/subnet evidence")
		}
		for t := range wantTags {
			if !gotTags[t] {
				return errors.New("Hard sidecar does not match current explicit IP/subnet evidence")
			}
		}
	}
	return nil
}

// ValidateReleaseGate executes the fail-closed v41 pre-publication hard/DIRECT policy gate
// and appends PRE_PUBLICATION_V41_HARD_POLICY_GATE (+ GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS) to QualityPath.
func ValidateReleaseGate(opts ReleaseGateOptions, stdout io.Writer) error {
	ctx, err := loadPrePublishContext(PrePublishOptions{ReleaseGate: opts}, false, true, false)
	if err != nil {
		return err
	}
	return validateReleaseGate(ctx, opts, stdout, verifyCoreGlobalGuard, func(section string) error {
		return appendReleaseGateReport(opts.QualityPath, section, opts.GlobalGuardRoot != "", stdout)
	})
}

type coreGuardVerifier func(string, string, string, string, string, string, *PrePublishContext) error

func validateReleaseGate(ctx *PrePublishContext, opts ReleaseGateOptions, stdout io.Writer, verifyGuard coreGuardVerifier, publish func(string) error) error {
	if opts.Engine == "go" && opts.BGPIndexDir == "" {
		return errors.New("--bgp-index-dir is required when --engine=go")
	}
	dataDir := resolveDataDir(opts.DataDir, opts.RegionalAdmissionPath)
	reduced := opts.NormalizedDir != ""

	man := ctx.manifest
	var schema int
	_ = json.Unmarshal(man["schema"], &schema)
	if schema != 2 {
		return errors.New("unexpected v41 manifest schema")
	}
	var outSHA string
	_ = json.Unmarshal(man["output_sha256"], &outSHA)
	dat, err := ctx.dat(opts.GeoIPPath)
	if err != nil {
		return err
	}
	if outSHA != dat.sha {
		return errors.New("GeoIP SHA-256 does not match current build manifest")
	}
	var inputSHA map[string]string
	if err := json.Unmarshal(man["input_sha256"], &inputSHA); err != nil || inputSHA == nil {
		return errors.New("missing manifest input SHA-256 mapping")
	}
	coreProfile, err := coreGuardProfileWithReader(man, opts.NormalizedDir, ctx.readFile)
	if err != nil {
		return err
	}
	if !coreProfile {
		return errors.New("release gate requires Core profile")
	}
	fieldPaths := map[string]string{
		"hard":                          opts.HardPath,
		"core":                          opts.CorePath,
		"shared":                        opts.SharedPath,
		"rir":                           opts.RIRPath,
		"regional_origin_prefixes":      opts.RegionalOriginPrefixesPath,
		"regional_admission_exclusions": opts.RegionalAdmissionPath,
		"reviewed_operator_prefixes":    opts.ReviewedOperatorPrefixesPath,
	}
	for field, key := range releaseGateSourceKeys {
		if reduced && retiredServiceKeys[key] {
			if _, exists := inputSHA[key]; exists {
				return errors.New("retired source in v42 manifest")
			}
			continue
		}
		if err := ctx.verifyHash(inputSHA, key, fieldPaths[field]); err != nil {
			return err
		}
	}
	if err := ctx.verifyHash(inputSHA, "reviewed_corporate_byoip", filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv")); err != nil {
		return err
	}
	if err := ctx.verifyHash(inputSHA, "corporate_asn_policy", filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv")); err != nil {
		return err
	}
	if err := ctx.verifyHash(inputSHA, "routing_fixtures", filepath.Join(dataDir, "v41-routing-fixtures.tsv")); err != nil {
		return err
	}
	if reduced {
		ovPath := opts.VerifiedServiceOverlayPath
		if ovPath == "" {
			ovPath = filepath.Join(dataDir, "v42-verified-service-overlay.tsv")
		}
		if err := ctx.verifyHash(inputSHA, "verified_service_overlay", ovPath); err != nil {
			return err
		}
	}

	cats := dat.categories
	ru, priv := cats["RU"], cats["PRIVATE"]

	// Bind input provenance SHA & verify ipverse archive when global guard root is set
	if reduced && opts.GlobalGuardRoot != "" {
		var sourceProfile string
		_ = json.Unmarshal(man["source_profile"], &sourceProfile)
		if sourceProfile != "v42-authoritative-core" {
			return fmt.Errorf("unexpected source_profile %q for v42 release gate", sourceProfile)
		}
		provPath := filepath.Join(opts.GlobalGuardRoot, "geoip_RU_input_provenance.tsv")
		var boundProv string
		_ = json.Unmarshal(man["input_provenance_sha256"], &boundProv)
		gotProv, err := replay.SHA256FileHex(provPath)
		if err != nil || boundProv != gotProv {
			return errors.New("mandatory source provenance not bound to release gate")
		}
		ipversePath := filepath.Join(opts.GlobalGuardRoot, replay.IPverseArchiveName)
		if err := replay.VerifyIPverseArchive(provPath, ipversePath); err != nil {
			return fmt.Errorf("mandatory ipverse archive verification failed: %w", err)
		}
		if stdout != nil {
			_, _ = io.WriteString(stdout, "{\"source_health\": {\"required\": true, \"semantic_status\": \"STRUCTURE_CHECKED\"}}\n")
		}
	}

	// Verify official Telegram snapshot hash
	feedPath := opts.TelegramFeedPath
	if feedPath == "" {
		feedPath = filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	}
	tgPrefixes, err := ctx.readTelegram(feedPath)
	if err != nil {
		return err
	}
	tgSHA := ctx.file(feedPath).sha
	var tgMeta struct {
		InputSHA256 string `json:"input_sha256"`
	}
	if err := json.Unmarshal(man["telegram_official"], &tgMeta); err != nil || tgMeta.InputSHA256 != tgSHA {
		return errors.New("Official Telegram snapshot hash mismatch")
	}

	// Verify foreign admission provenance
	v6Prefixes, v6Rows, err := ctx.readTSV(opts.ReviewedIPv6AdmissionPath, true)
	if err != nil {
		return err
	}
	var v6Sec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man[ReviewedIPv6RecordKey], &v6Sec); err != nil || v6Sec.Role != DirectAdmissionRole || !manifestRecordsEqual(v6Sec.Records, v6Rows) {
		return errors.New("Missing exact foreign admission policy")
	}
	regPrefixes, regRows, err := ctx.readTSV(opts.RegionalAdmissionPath, false)
	if err != nil {
		return err
	}
	var regSec struct {
		Role    string          `json:"role"`
		Records json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(man["regional_admission_exclusions"], &regSec); err != nil || regSec.Role != DirectAdmissionRole || !manifestRecordsEqual(regSec.Records, regRows) {
		return errors.New("Missing exact foreign admission policy")
	}

	if coreProfile {
		if err := ctx.verifyHash(inputSHA, ReviewedIPv6RecordKey, opts.ReviewedIPv6AdmissionPath); err != nil {
			return err
		}
	}

	// Reconstruct and verify exact hard sidecar evidence
	hardRaw, err := ctx.readFile(opts.HardPath)
	if err != nil {
		return err
	}
	hardRows, hardByPrefix, err := parseHardSources(hardRaw)
	if err != nil {
		return err
	}
	if err := ctx.verifyHardEvidence(hardByPrefix, opts.CurrentSubnetFeedPath, opts.ConfirmedIPRecordsPath); err != nil {
		return err
	}

	effList, err := ctx.readCIDRs(opts.EffectiveBlockedPath, true)
	if err != nil {
		return err
	}
	effSp, _ := ipset.FromPrefixes(effList)
	if !ru.Intersect(effSp).IsEmpty() {
		return errors.New("DIRECT intersects effective blocked set")
	}

	coreList, err := ctx.readCIDRs(opts.CorePath, false)
	if err != nil {
		return err
	}
	sharedList, err := ctx.readCIDRs(opts.SharedPath, false)
	if err != nil {
		return err
	}
	byoipList, _, err := ctx.readTSV(filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"), false)
	if err != nil {
		return err
	}
	coreSp, _ := ipset.FromPrefixes(coreList)
	sharedSp, _ := ipset.FromPrefixes(sharedList)
	byoipSp, _ := ipset.FromPrefixes(byoipList)
	corporateSp := coreSp.Union(byoipSp)
	localCloudSp, err := ctx.readLocalCloudPrefixes(filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"), opts.RegionalOriginPrefixesPath)
	if err != nil {
		return err
	}
	cdnSp, err := reviewedCDNForProfileWithReader(man, dataDir, coreProfile, ctx.readFile)
	if err != nil {
		return err
	}
	geoSp, _ := ipset.FromPrefixes(joinPrefixes(regPrefixes, v6Prefixes))
	admSp := geoSp.Subtract(cdnSp.Union(corporateSp))
	if coreProfile && !ru.Intersect(admSp).IsEmpty() {
		return errors.New("DIRECT intersects reviewed foreign admission exclusion")
	}

	// Hard-block leak check: mandatory hard = rows with tags != {"antifilter-subnet.lst"} | telegram
	var hardPrefixes, mandatoryList []netip.Prefix
	var curIPList, curSubList []netip.Prefix
	for _, hr := range hardRows {
		hardPrefixes = append(hardPrefixes, hr.Prefix)
		if !(len(hr.Tags) == 1 && hr.Tags[0] == "antifilter-subnet.lst") {
			mandatoryList = append(mandatoryList, hr.Prefix)
		}
		for _, t := range hr.Tags {
			if t == "antifilter-ip.lst" {
				curIPList = append(curIPList, hr.Prefix)
			}
			if t == "antifilter-subnet.lst" {
				curSubList = append(curSubList, hr.Prefix)
			}
		}
	}
	mandatoryList = append(mandatoryList, tgPrefixes...)
	hardSp, _ := ipset.FromPrefixes(hardPrefixes)
	mandSp, _ := ipset.FromPrefixes(mandatoryList)
	curIPSp, _ := ipset.FromPrefixes(curIPList)
	curSubSp, _ := ipset.FromPrefixes(curSubList)

	hardDirect := ru.Intersect(hardSp)
	allowedHard := corporateSp.Union(localCloudSp).Subtract(mandSp)
	if unprotected := hardDirect.Subtract(allowedHard); !unprotected.IsEmpty() {
		return errors.New("unprotected hard-block leak in DIRECT")
	}

	// Verify CORE, BYOIP, and LOCAL_CLOUD coverage after PRIVATE & mandatory/admission exclusions
	coreExpected := coreSp.Subtract(priv).Subtract(mandSp)
	byoipExpected := byoipSp.Subtract(priv).Subtract(mandSp)
	lcExpected := localCloudSp.Subtract(priv).Subtract(mandSp).Subtract(admSp)
	coreMissing := coreExpected.Subtract(ru)
	byoipMissing := byoipExpected.Subtract(ru)
	lcMissing := lcExpected.Subtract(ru)
	if !coreMissing.IsEmpty() || !byoipMissing.IsEmpty() {
		return errors.New("CORE/BYOIP coverage missing after mandatory exceptions")
	}
	if !lcMissing.IsEmpty() {
		return errors.New("LOCAL_CLOUD coverage missing after mandatory exceptions")
	}

	// Reconstruct both masks before claiming PASS.
	if err := verifyGuard(opts.GlobalGuardRoot, dataDir, opts.BGPIndexDir, opts.NormalizedDir, opts.ManifestPath, opts.GeoIPPath, ctx); err != nil {
		return err
	}
	// Verify global guard manifest presence if requested
	if opts.GlobalGuardRoot != "" {
		var guard map[string]json.RawMessage
		if err := json.Unmarshal(man["global_infrastructure_guard"], &guard); err != nil {
			return errors.New("missing global_infrastructure_guard manifest record")
		}
		var v6Guard struct {
			StatusCode string `json:"status_code"`
			ReasonCode string `json:"reason_code"`
		}
		if err := json.Unmarshal(man["unobserved_non_regional_ipv6_guard"], &v6Guard); err != nil {
			return errors.New("missing unobserved_non_regional_ipv6_guard manifest record")
		}
		if stdout != nil {
			fmt.Fprintln(stdout, "GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS")
			reason := v6Guard.ReasonCode
			if reason == "" {
				reason = "NONE"
			}
			fmt.Fprintf(stdout, "UNOBSERVED_IPV6_GUARD: %s reason=%s\n", v6Guard.StatusCode, reason)
			if v6Guard.StatusCode == "SKIPPED" {
				fmt.Fprintf(stdout, "::warning::IPv6 guard skipped: %s\n", v6Guard.ReasonCode)
			}
		}
	} else if _, hasGuard := man["global_infrastructure_guard"]; hasGuard {
		return errors.New("global guard inputs missing at release gate")
	}

	// Format exact quality report section matching validate_v41_release_gate.py
	var sec strings.Builder
	sec.WriteString("\n" + ReleaseGateReportMarker + "\n")
	sec.WriteString("Status: PASS\n")
	sec.WriteString("Inputs: this build's SHA256-verified manifest, GeoIP, and source sidecars\n")
	sec.WriteString("Policy: PRIVATE and effective hard blocks excluded from DIRECT\n")
	sec.WriteString("CORE, reviewed BYOIP and LOCAL_CLOUD may override external subnet masks; confirmed IP and Telegram remain mandatory\n")
	sec.WriteString("LOCAL_CLOUD remains subject to explicit geographic admission exclusions\n")
	sec.WriteString("Exception source membership does not prove a current regulator IP block\n")

	for _, fam := range []int{4, 6} {
		famName := fmt.Sprintf("ipv%d", fam)
		var hdCount string
		if fam == 4 {
			hdCount = hardDirect.V4.Count()
		} else {
			hdCount = hardDirect.V6.Count()
		}
		fmt.Fprintf(&sec, "%s: hard_direct=%s, unprotected=0\n", famName, hdCount)
		writeCoverage := func(label string, exp, miss ipset.Space) {
			if fam == 4 {
				fmt.Fprintf(&sec, "  PROTECTED_COVERAGE %s: eligible=%s, missing_addresses=%s, missing_cidrs=%d\n",
					label, exp.V4.Count(), miss.V4.Count(), len(miss.V4.ToCIDRs()))
			} else {
				fmt.Fprintf(&sec, "  PROTECTED_COVERAGE %s: eligible=%s, missing_addresses=%s, missing_cidrs=%d\n",
					label, exp.V6.Count(), miss.V6.Count(), len(miss.V6.ToCIDRs()))
			}
		}
		writeCoverage("CORE_CORPORATE", coreExpected, coreMissing)
		writeCoverage("BYOIP", byoipExpected, byoipMissing)
		writeCoverage("LOCAL_CLOUD", lcExpected, lcMissing)
		writeClass := func(label string, part ipset.Space) {
			var cidrs []netip.Prefix
			var addrs, curIP, curSub string
			if fam == 4 {
				cidrs = part.V4.ToCIDRs()
				addrs = part.V4.Count()
				curIP = part.V4.Intersect(curIPSp.V4).Count()
				curSub = part.V4.Intersect(curSubSp.V4).Count()
			} else {
				cidrs = part.V6.ToCIDRs()
				addrs = part.V6.Count()
				curIP = part.V6.Intersect(curIPSp.V6).Count()
				curSub = part.V6.Intersect(curSubSp.V6).Count()
			}
			var canon strings.Builder
			for _, c := range cidrs {
				canon.WriteString(c.String())
				canon.WriteByte('\n')
			}
			sum := sha256.Sum256([]byte(canon.String()))
			fmt.Fprintf(&sec, "  %s: addresses=%s, current_ip_lst=%s, current_subnet_lst=%s, service_protected=0, review_cidr_count=%d, review_cidrs_sha256=%s\n",
				label, addrs, curIP, curSub, len(cidrs), hex.EncodeToString(sum[:]))
			for _, c := range cidrs {
				fmt.Fprintf(&sec, "    OBSERVED_HARD_DIRECT %s %s\n", label, c.String())
			}
		}
		corePart := hardDirect.Intersect(corporateSp)
		sharedPart := hardDirect.Intersect(sharedSp).Subtract(corePart)
		otherPart := hardDirect.Subtract(corePart).Subtract(sharedPart)
		writeClass("CORE_CORPORATE", corePart)
		writeClass("SHARED_INFRA", sharedPart)
		writeClass("OTHER", otherPart)
	}
	sec.WriteString("Observed CIDRs describe current DIRECT/hard overlaps, not blocks or approvals\n")
	sec.WriteString("Unresolved source conflicts: audit-only; no automatic changes to DIRECT\n")

	return publish(sec.String())
}

func appendReleaseGateReport(path, section string, guard bool, stdout io.Writer) error {
	ctx := newPrePublishContext()
	original := ctx.loadFile(path)
	if original.err != nil {
		return original.err
	}
	if err := updateQualityReport(path, original, section, guard, false); err != nil {
		return err
	}
	if stdout != nil {
		fmt.Fprintf(stdout, "Updated release quality report: %s\n", path)
	}
	return nil
}

func updateQualityReport(path string, original snapshotFile, section string, guard, idempotent bool) error {
	if original.err != nil || original.info == nil {
		return errors.New("quality report was not loaded")
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(original.info, info) || original.info.Size() != info.Size() || !original.info.ModTime().Equal(info.ModTime()) {
		return errors.New("quality report changed during validation")
	}
	orig := string(original.raw)
	guardLine := ""
	if guard {
		guardLine = "\nGLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS\n"
	}
	if strings.Contains(orig, ReleaseGateReportMarker) {
		if idempotent && strings.Count(orig, ReleaseGateReportMarker) == 1 &&
			strings.Contains(orig, section+guardLine) {
			return nil
		}
		return errors.New("release gate report marker already exists in quality report")
	}
	if section == "" || !strings.HasPrefix(section, "\n"+ReleaseGateReportMarker+"\n") {
		return errors.New("invalid release gate report section")
	}
	updated := strings.TrimRight(orig, "\n") + "\n" + section + guardLine
	tmp, err := os.CreateTemp(filepath.Dir(path), ".quality-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(info.Mode().Perm()); err == nil {
		_, err = io.WriteString(tmp, updated)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

func readLocalCloudPrefixes(policyPath, regionalOriginsPath string) (ipset.Space, error) {
	return readLocalCloudPrefixesWithReader(policyPath, regionalOriginsPath, os.ReadFile)
}

func (c *PrePublishContext) readLocalCloudPrefixes(policyPath, regionalOriginsPath string) (ipset.Space, error) {
	return readLocalCloudPrefixesWithReader(policyPath, regionalOriginsPath, c.readFile)
}

func readLocalCloudPrefixesWithReader(policyPath, regionalOriginsPath string, readFile func(string) ([]byte, error)) (ipset.Space, error) {
	registryRaw, err := readFile(filepath.Join(filepath.Dir(policyPath), "geoip_RU_company_asns.tsv"))
	if err != nil {
		return ipset.Space{}, err
	}
	registry, err := replay.ParseCompanyASNRegistry(registryRaw, nil, 1)
	if err != nil {
		return ipset.Space{}, err
	}
	policyRaw, err := readFile(policyPath)
	if err != nil {
		return ipset.Space{}, err
	}
	policies, err := replay.ParseCompanyASNPolicy(policyRaw, registry, nil)
	if err != nil {
		return ipset.Space{}, err
	}
	lcASNs := map[string]bool{}
	for asn, row := range policies {
		if row.Class != "SHARED_INFRA" {
			continue
		}
		for _, note := range strings.Split(row.Note, "; ") {
			if note == "LOCAL_CLOUD" {
				lcASNs[fmt.Sprintf("AS%d", asn)] = true
			}
		}
	}
	if len(lcASNs) == 0 {
		return ipset.Space{}, errors.New("no LOCAL_CLOUD entries in policy")
	}
	origRaw, err := readFile(regionalOriginsPath)
	if err != nil {
		return ipset.Space{}, err
	}
	originASN := regexp.MustCompile(`\bAS[0-9]+\b`)
	var prefixes []netip.Prefix
	for _, line := range strings.Split(strings.ReplaceAll(string(origRaw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pfxStr, comment, ok := strings.Cut(line, "#")
		asns := originASN.FindAllString(comment, -1)
		if !ok || len(asns) == 0 {
			return ipset.Space{}, errors.New("selected-origin record missing ASN provenance")
		}
		matched := false
		for _, asn := range asns {
			if lcASNs[asn] {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		p, perr := netip.ParsePrefix(strings.TrimSpace(pfxStr))
		if perr != nil || p != p.Masked() {
			return ipset.Space{}, fmt.Errorf("invalid LOCAL_CLOUD prefix %q", strings.TrimSpace(pfxStr))
		}
		prefixes = append(prefixes, p)
	}
	return ipset.FromPrefixes(prefixes)
}

// ReadASNResearchMasks reconstructs advisory exclusion masks from the already
// release-bound data manifest using the production validators' parsers.
func ReadASNResearchMasks(manifestPath, datSHA, hardPath, telegramPath, regionalPath, ipv6Path string) (ipset.Space, ipset.Space, error) {
	var zero ipset.Space
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return zero, zero, err
	}
	var man struct {
		Schema    int               `json:"schema"`
		OutputSHA string            `json:"output_sha256"`
		InputSHA  map[string]string `json:"input_sha256"`
		Telegram  struct {
			SHA string `json:"input_sha256"`
		} `json:"telegram_official"`
		Regional struct {
			Role    string          `json:"role"`
			Records json.RawMessage `json:"records"`
		} `json:"regional_admission_exclusions"`
		IPv6 struct {
			Role    string          `json:"role"`
			Records json.RawMessage `json:"records"`
		} `json:"reviewed_ipv6_admission_exclusions"`
	}
	if err := json.Unmarshal(raw, &man); err != nil || man.Schema != 2 || datSHA == "" || man.OutputSHA != datSHA {
		return zero, zero, errors.New("research data manifest does not bind DAT")
	}
	if err := verifyHashMatch(man.InputSHA, "blocked_exact_and_legacy", hardPath); err != nil {
		return zero, zero, err
	}
	tgSHA, err := replay.SHA256FileHex(telegramPath)
	if err != nil || tgSHA != man.Telegram.SHA {
		return zero, zero, errors.New("research Telegram snapshot hash mismatch")
	}
	telegram, err := policy.ReadOfficialTelegram(telegramPath)
	if err != nil {
		return zero, zero, err
	}
	rows, _, err := readHardSources(hardPath)
	if err != nil {
		return zero, zero, err
	}
	mandatory := append([]netip.Prefix{}, telegram...)
	for _, row := range rows {
		for _, tag := range row.Tags {
			if tag == "reviewed-rkn-ip-record" || tag == "runetfreedom-static-telegram" {
				mandatory = append(mandatory, row.Prefix)
				break
			}
		}
	}
	if err := verifyHashMatch(man.InputSHA, "regional_admission_exclusions", regionalPath); err != nil {
		return zero, zero, err
	}
	regional, regRows, err := readFirstColumnTSVPrefixes(regionalPath)
	if err != nil {
		return zero, zero, err
	}
	v6, v6Rows, err := ReadReviewedIPv6Admission(ipv6Path)
	if err != nil {
		return zero, zero, err
	}
	if man.Regional.Role != DirectAdmissionRole || man.IPv6.Role != DirectAdmissionRole || !manifestRecordsEqual(man.Regional.Records, regRows) || !manifestRecordsEqual(man.IPv6.Records, v6Rows) {
		return zero, zero, errors.New("research foreign admission provenance mismatch")
	}
	hard, err := ipset.FromPrefixes(mandatory)
	if err != nil {
		return zero, zero, err
	}
	admission, err := ipset.FromPrefixes(append(regional, v6...))
	return hard, admission, err
}
