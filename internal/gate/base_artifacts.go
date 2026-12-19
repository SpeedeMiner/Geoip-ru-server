package gate

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/upstream"
)

var (
	baseTelegramWide = map[string]bool{
		"91.105.192.0/23": true, "91.108.4.0/22": true, "91.108.8.0/21": true, "91.108.16.0/21": true,
		"91.108.56.0/22": true, "95.161.64.0/20": true, "149.154.160.0/20": true, "185.76.151.0/24": true,
		"2001:67c:4e8::/48": true, "2001:b28:f23c::/47": true, "2001:b28:f23f::/48": true, "2a0a:f280::/32": true,
	}
	baseExpectedInputs = []string{
		"telegram-official-cidrs.txt", "hydra-geoip.dat", "grimbird-geoip.dat", "digne-geoip.dat", "davoyan-geoip.dat",
		"kirill-geoip.dat", "golukon-geoip.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
		"loyalsoldier-ru.dat", "loyalsoldier-by.dat", "loyalsoldier-private.dat",
		"hxehex-cidrwhitelist.txt", "w1zardz-ru-ipv4.txt",
		"kyoresuas-ru-standard-ipv4.txt", "kyoresuas-ru-standard-ipv6.txt", "kyoresuas-services.json",
		"hxehex-ipwhitelist.txt", "escapingworm-operator-cidr.txt",
		"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
		"delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
		"iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz",
		"antifilter-ip.lst", "antifilter-ipresolve.lst", "geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst", "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
		"geoip_RU_v38_pinned_antifilter-subnet.lst", "antifilter-subnet.lst", "antifilter-ipsum.lst",
		"antifilter-community.lst", "refilter-ipsum.lst",
	}
	baseAllowedUnavailable = map[string]bool{
		"ANTIFILTER COMMUNITY CANDIDATES": true,
		"RE-FILTER CANDIDATES":            true,
		"ANTIFILTER IPRESOLVE LIST":       true,
	}
	baseBlockedStatsMarkers = []string{
		"antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-subnet.lst",
		"community-antifilter-community.lst", "re-filter-ipsum.lst",
		"runetfreedom-static-telegram", "v38-approved-baseline",
	}
	baseBlockedChecksumFiles = []string{
		"antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-subnet.lst",
		"antifilter-community.lst", "refilter-ipsum.lst", "geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst", "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
		"geoip_RU_v38_pinned_antifilter-subnet.lst",
	}
	baseCompanyHeader = []string{
		"ASN", "COMPANY_GROUP", "LEGAL_ENTITY_OR_NOTE", "EVIDENCE",
		"ACTIVE_IN_IPVERSE", "IPVERSE_COUNTRY_CODE", "IPV4_PREFIXES", "IPV6_PREFIXES",
		"ALSO_RIR_RU", "ALSO_RIR_BY_KZ",
	}
	baseRequiredASNs   = []string{"AS207304", "AS208795", "AS212066"}
	baseRequiredGroups = []string{"Yandex", "VK/Mail.ru", "Wildberries", "Ozon", "Sberbank", "Selectel"}
	baseQualityMarkers = []string{
		"Unique prefixes originated by curated Russian-company/affiliate ASNs (observed in ipverse):",
		"Unique prefixes in DIRECT company-ASN layer (observed + static overrides):",
		"Company ASN ipverse countryCode distribution (audit only):",
		"Country handling: ipverse countryCode is not used as an inclusion filter",
		"Per-ASN evidence and prefix counts:",
	}
	baseHex40APIRe = regexp.MustCompile(`^https://api\.github\.com/repos/hxehex/russia-mobile-internet-whitelist/(?:branches/main|git/trees/[0-9a-f]{40})$`)
	baseRawRe      = regexp.MustCompile(`^https://raw\.githubusercontent\.com/hxehex/russia-mobile-internet-whitelist/[0-9a-f]{40}/(?:cidrwhitelist|ipwhitelist)\.txt$`)
)

// BaseArtifactsOptions configures ValidateBaseArtifacts.
type BaseArtifactsOptions struct {
	Mode             string
	CoreBlocks       bool
	CoreUpstream     bool
	NativeUpstream   bool
	NormalizedDir    string
	Output           string
	Manifest         string
	CompanyManifest  string
	BGPStats         string
	RIRStats         string
	SourceCounts     string
	QualityReport    string
	Provenance       string
	CategoryAudit    string
	ByKzASNs         string
	BlockedIPs       string
	BlockedReview    string
	BlockedStats     string
	BlockedChecksums string
	InputProvenance  string
	SourceFile       string
}

// ValidateBaseArtifacts verifies the normalized v42 build artifacts and provenance tables.
func ValidateBaseArtifacts(opts BaseArtifactsOptions) error {
	if opts.Mode == "" {
		opts.Mode = "v42"
	}
	if (opts.Mode == "v42") != (opts.NormalizedDir != "") {
		return errors.New("v42 requires --normalized exclusively")
	}
	if (opts.CoreUpstream || opts.NativeUpstream) && !opts.CoreBlocks || (opts.CoreUpstream && opts.NativeUpstream) {
		return errors.New("Core upstream requires Core blocks")
	}
	if opts.CoreBlocks && opts.Mode != "v42" {
		return errors.New("Core block artifacts require v42 normalized inputs")
	}
	blockedMinBytes, blockedMinCount := int64(10000), 1000
	if opts.CoreBlocks {
		// Core has no historical host floor; the mandatory bounded subnet
		// row is independently required below, in addition to width checks.
		blockedMinBytes, blockedMinCount = 1, 1
	}
	type sizeCheck struct {
		path string
		min  int64
	}
	checks := []sizeCheck{
		{opts.Manifest, 100}, {opts.CompanyManifest, 300}, {opts.BGPStats, 100}, {opts.RIRStats, 100},
		{opts.SourceCounts, 100}, {opts.QualityReport, 1600}, {opts.CategoryAudit, 50}, {opts.ByKzASNs, 100},
		{opts.BlockedIPs, blockedMinBytes}, {opts.BlockedReview, 20}, {opts.BlockedStats, 100}, {opts.BlockedChecksums, 200},
		{opts.InputProvenance, 100},
	}
	if opts.NormalizedDir == "" {
		checks = append(checks, sizeCheck{opts.Output, 4}, sizeCheck{opts.Provenance, 50})
	}
	for _, c := range checks {
		info, err := os.Stat(c.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < c.min {
			return fmt.Errorf("Missing or unexpectedly small v37 artifact: %s", c.path)
		}
	}

	provRaw, err := os.ReadFile(opts.InputProvenance)
	if err != nil {
		return err
	}
	r := csv.NewReader(strings.NewReader(string(provRaw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil || !slices.Equal(header, provTSVHeader) {
		return errors.New("Input provenance manifest has an unexpected or missing header")
	}
	coreExpected := map[string]bool{}
	if opts.CoreUpstream || opts.NativeUpstream {
		for _, name := range baseExpectedInputs {
			if !upstream.RetiredV42[name] && !baseBlockAdvisory(name) && !baseUpstreamAdvisory(name) && !(opts.NativeUpstream && name == "loyalsoldier-private.dat") {
				coreExpected[name] = true
			}
		}
	}
	seenFiles := map[string]bool{}
	entryCount := 0
	coreBlockHashes := map[string]string{}
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil || len(row) != 6 {
			return fmt.Errorf("Malformed input provenance row: %v", row)
		}
		entryCount++
		sourceName, localFile, fetchURL, digest, byteCount, status := row[0], row[1], row[2], row[3], row[4], row[5]
		if seenFiles[localFile] {
			return fmt.Errorf("Duplicate local file in input provenance manifest: %s", localFile)
		}
		seenFiles[localFile] = true
		if (opts.CoreUpstream || opts.NativeUpstream) && (!coreExpected[localFile] || status != "downloaded") {
			return fmt.Errorf("unexpected Core provenance member: %s", localFile)
		}
		if opts.CoreBlocks && baseBlockAdvisory(localFile) {
			// A pinned historical snapshot can also feed Core replay. Do not
			// inspect its diagnostic placeholders or interpret their status.
			continue
		}
		if opts.CoreBlocks && (localFile == "antifilter-subnet.lst" || localFile == "telegram-official-cidrs.txt") {
			if status != "downloaded" {
				return fmt.Errorf("Core required block input unavailable: %s", localFile)
			}
			coreBlockHashes[localFile] = digest
		}
		switch status {
		case "downloaded":
			bc, berr := strconv.ParseInt(byteCount, 10, 64)
			if !strings.HasPrefix(fetchURL, "https://") || !hex64Re.MatchString(digest) || berr != nil || bc <= 0 {
				return fmt.Errorf("Invalid downloaded-source provenance row: %v", row)
			}
		case upstream.DiagnosticUnavailableStatus:
			if err := verifyUnavailablePlaceholder(localFile, sourceName, fetchURL, digest, byteCount); err != nil {
				return fmt.Errorf("Invalid unavailable diagnostic provenance: %w", err)
			}
		case "unavailable":
			if !baseAllowedUnavailable[sourceName] || digest != "-" || byteCount != "0" {
				return fmt.Errorf("Unexpected unavailable input in provenance manifest: %v", row)
			}
		default:
			return fmt.Errorf("Unknown input provenance status: %s", status)
		}
	}
	if !opts.CoreBlocks && entryCount < 20 {
		return fmt.Errorf("Input provenance manifest unexpectedly small: %d entries", entryCount)
	}
	var missing []string
	for _, f := range baseExpectedInputs {
		if (opts.NormalizedDir != "" && upstream.RetiredV42[f]) || (opts.CoreBlocks && baseBlockAdvisory(f)) || ((opts.CoreUpstream || opts.NativeUpstream) && baseUpstreamAdvisory(f)) || (opts.NativeUpstream && f == "loyalsoldier-private.dat") {
			continue
		}
		if !seenFiles[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("Input provenance is missing downloaded source files: %s", strings.Join(missing, ", "))
	}

	// BY/KZ ASNs >= 25
	byKzRaw, err := os.ReadFile(opts.ByKzASNs)
	if err != nil {
		return err
	}
	regionalASNs := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(byKzRaw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		regionalASNs[strings.ToUpper(line)] = true
	}
	if len(regionalASNs) < 25 {
		return fmt.Errorf("BY/KZ RIR ASN inventory unexpectedly small: %d", len(regionalASNs))
	}

	// Approved blocked prefixes: profile-specific count floor, unchanged carve threshold
	blockedRaw, err := os.ReadFile(opts.BlockedIPs)
	if err != nil {
		return err
	}
	blockedCount := 0
	for i, line := range strings.Split(strings.ReplaceAll(string(blockedRaw), "\r\n", "\n"), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		tok := strings.Trim(fields[0], "[](){}\"'")
		var p netip.Prefix
		var perr error
		if strings.ContainsRune(tok, '/') {
			p, perr = netip.ParsePrefix(tok)
		} else {
			a, aerr := netip.ParseAddr(tok)
			if aerr != nil {
				perr = aerr
			} else {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if perr != nil || p != p.Masked() {
			return fmt.Errorf("Invalid approved blocked prefix at line %d: %s", i+1, tok)
		}
		allowed := p.Bits() == p.Addr().BitLen() ||
			(p.Addr().Is4() && p.Bits() >= 16) ||
			(p.Addr().Is6() && p.Bits() >= 112) ||
			baseTelegramWide[tok]
		if !allowed {
			return fmt.Errorf("Approved blocked prefix exceeds carve threshold at line %d: %s", i+1, tok)
		}
		blockedCount++
	}
	if blockedCount < blockedMinCount {
		return fmt.Errorf("Approved blocked-prefix input unexpectedly small: %d", blockedCount)
	}

	// Blocked review header, stats markers, checksum filenames
	revRaw, err := os.ReadFile(opts.BlockedReview)
	if err != nil {
		return err
	}
	firstLine, _, _ := strings.Cut(strings.ReplaceAll(string(revRaw), "\r\n", "\n"), "\n")
	if strings.TrimSpace(firstLine) != "SOURCE\tPREFIX\tREASON" {
		return errors.New("Blocked review-only candidate file has an unexpected schema")
	}
	statsRaw, err := os.ReadFile(opts.BlockedStats)
	if err != nil {
		return err
	}
	sumRaw, err := os.ReadFile(opts.BlockedChecksums)
	if err != nil {
		return err
	}
	if opts.CoreBlocks {
		if err := validateCoreBaseBlockEvidence(opts.BlockedStats, sumRaw, coreBlockHashes["antifilter-subnet.lst"]); err != nil {
			return err
		}
	} else {
		for _, m := range baseBlockedStatsMarkers {
			if !strings.Contains(string(statsRaw), m) {
				return fmt.Errorf("Blocked source statistics are missing source: %s", m)
			}
		}
		for _, fn := range baseBlockedChecksumFiles {
			if !strings.Contains(string(sumRaw), fn) {
				return fmt.Errorf("Blocked-source checksum manifest is missing snapshot: %s", fn)
			}
		}
	}

	// Normalized report byte equality in v42 mode (fail closed on missing/unreadable files)
	if opts.NormalizedDir != "" {
		sourceFile := opts.SourceFile
		if sourceFile == "" {
			sourceFile = os.Getenv("SOURCE_FILE")
		}
		if sourceFile == "" {
			return errors.New("SOURCE_FILE is required for v42 normalized report validation")
		}
		for _, pair := range [][2]string{
			{filepath.Join(opts.NormalizedDir, "source-counts.tsv"), opts.SourceCounts},
			{filepath.Join(opts.NormalizedDir, "category-audit.tsv"), opts.CategoryAudit},
		} {
			want, e1 := os.ReadFile(pair[0])
			if e1 != nil {
				return fmt.Errorf("missing normalized report %s: %w", pair[0], e1)
			}
			got, e2 := os.ReadFile(pair[1])
			if e2 != nil {
				return fmt.Errorf("missing report %s: %w", pair[1], e2)
			}
			wantLF := bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
			if !bytes.Equal(got, wantLF) {
				return fmt.Errorf("normalized report mismatch: %s", filepath.Base(pair[1]))
			}
		}
		manRaw, err := os.ReadFile(filepath.Join(opts.NormalizedDir, "manifest.json"))
		if err != nil {
			return fmt.Errorf("missing normalized manifest.json: %w", err)
		}
		var doc struct {
			Schema  string `json:"schema_version"`
			Profile string `json:"source_profile"`
			Inputs  []struct {
				SourceID    string `json:"source_id"`
				InputSHA256 string `json:"input_sha256"`
			} `json:"inputs"`
		}
		if err := json.Unmarshal(manRaw, &doc); err != nil {
			return fmt.Errorf("invalid normalized manifest.json: %w", err)
		}
		if opts.CoreUpstream && (doc.Schema != "v42-core-v1" || doc.Profile != "core-v42") || opts.NativeUpstream && (doc.Schema != "v42-core-v2" || doc.Profile != "core-v42") {
			return errors.New("invalid Core normalized profile")
		}
		if !opts.CoreUpstream && !opts.NativeUpstream && (doc.Schema == "v42-core-v1" || doc.Schema == "v42-core-v2") {
			return errors.New("Core normalized profile requires Core inventory")
		}
		sort.Slice(doc.Inputs, func(i, j int) bool { return doc.Inputs[i].SourceID < doc.Inputs[j].SourceID })
		var sb strings.Builder
		for _, row := range doc.Inputs {
			sb.WriteString(row.SourceID)
			sb.WriteByte('\t')
			sb.WriteString(row.InputSHA256)
			sb.WriteByte('\n')
		}
		gotSrc, err := os.ReadFile(sourceFile)
		if err != nil {
			return fmt.Errorf("missing source file %s: %w", sourceFile, err)
		}
		if !bytes.Equal(gotSrc, []byte(sb.String())) {
			return fmt.Errorf("normalized report mismatch: %s", filepath.Base(sourceFile))
		}
	}

	// Company ASN manifest
	compRaw, err := os.ReadFile(opts.CompanyManifest)
	if err != nil {
		return err
	}
	compRows, err := validateBaseCompanyRows(compRaw)
	if err != nil {
		return err
	}

	// Quality report checks
	qualRaw, err := os.ReadFile(opts.QualityReport)
	if err != nil {
		return err
	}
	qualText := string(qualRaw)
	countLine := fmt.Sprintf("Curated Russian-company ASN allowlist entries: %d", compRows)
	if !strings.Contains(qualText, countLine) {
		return errors.New("Quality report is missing or disagrees with the curated company-ASN registry count")
	}
	for _, m := range baseQualityMarkers {
		if !strings.Contains(qualText, m) {
			return fmt.Errorf("Quality report is missing company-ASN audit metric: %s", m)
		}
	}
	return nil
}

func baseUpstreamAdvisory(name string) bool {
	switch name {
	case "hydra-geoip.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "loyalsoldier-ru.dat", "loyalsoldier-by.dat", "w1zardz-ru-ipv4.txt":
		return true
	}
	return false
}

// baseBlockAdvisory identifies exactly the historical block bundle members
// excluded by the Core block profile, not unrelated source inventories.
func baseBlockAdvisory(name string) bool {
	return name != "antifilter-subnet.lst" && slices.Contains(replay.BlockBundleMembers, name)
}

func validateCoreBaseBlockEvidence(statsPath string, sums []byte, subnetSHA string) error {
	const subnet = "antifilter-subnet.lst"
	const registry = "reviewed-rkn-ip-record"
	counts, err := readBlockFeedStats(statsPath, []string{subnet, registry})
	if err != nil {
		return err
	}
	if counts[subnet].Approved == 0 {
		return errors.New("Core subnet feed has no approved prefixes")
	}
	// Telegram is a curated static source, not an AVAILABLE feed row.
	raw, err := os.ReadFile(statsPath)
	if err != nil {
		return err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	if _, err := r.Read(); err != nil {
		return err
	}
	telegram := false
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if row[0] != "runetfreedom-static-telegram" {
			continue
		}
		if telegram || row[1] != "CURATED" || row[2] != row[3] || row[3] != row[4] || row[4] != strconv.Itoa(len(replay.TelegramPrefixes)) || row[5] != "0" || row[6] != "0" {
			return errors.New("invalid Core Telegram stats")
		}
		telegram = true
	}
	if !telegram {
		return errors.New("missing Core Telegram stats")
	}
	// Compare the subnet checksum with the downloaded provenance, and
	// require the reviewed registry checksum. Strict replay independently
	// verifies the registry bytes and all derived output bindings.
	seen := map[string]bool{}
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		name, label := fields[1], fields[2]
		if name != subnet && name != "v41-reviewed-rkn-ip-records.tsv" {
			continue
		}
		if seen[name] || !hex64Re.MatchString(fields[0]) ||
			(name == subnet && (label != "source="+subnet || fields[0] != subnetSHA)) ||
			(name != subnet && label != "source="+registry) {
			return fmt.Errorf("invalid Core blocked checksum: %s", name)
		}
		seen[name] = true
	}
	if len(seen) != 2 {
		return errors.New("missing Core blocked-source checksums")
	}
	return nil
}

func verifyUnavailablePlaceholder(name, source, fetchURL, digest, size string) error {
	allowed := false
	switch {
	case name == "antifilter-ipsum.lst":
		allowed = source == "ANTIFILTER IPSUM IPV4 /24 SUMMARY" && fetchURL == "https://antifilter.download/list/ipsum.lst"
	case upstream.AdvisoryDAT[name].Repo != "":
		allowed = source == "ROLLING "+name && fetchURL == upstream.AdvisoryURL(name)
	case upstream.HxehexFiles[name] != "":
		allowed = source == "ROLLING "+name && (baseHex40APIRe.MatchString(fetchURL) || baseRawRe.MatchString(fetchURL))
	}
	if !allowed || digest != "-" || size != "0" {
		return fmt.Errorf("unexpected unavailable diagnostic input: %s", name)
	}
	expected := upstream.Placeholder(fetchURL)
	got, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, expected) {
		return fmt.Errorf("diagnostic placeholder mismatch: %s", name)
	}
	return nil
}

func validateBaseCompanyRows(raw []byte) (int, error) {
	// The legacy producer writes literal tab-separated fields, not CSV quoting.
	var rows [][]string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}
	if len(rows) == 0 || !slices.Equal(rows[0], baseCompanyHeader) {
		return 0, errors.New("Company ASN manifest has an unexpected schema")
	}
	compRows := len(rows) - 1
	compByASN := map[string]bool{}
	compGroups := map[string]bool{}
	for _, row := range rows[1:] {
		if len(row) == len(baseCompanyHeader) {
			compByASN[row[0]] = true
			compGroups[row[1]] = true
		}
	}
	if compRows < 19 {
		return 0, fmt.Errorf("Company ASN manifest unexpectedly small: %d entries", compRows)
	}
	for _, a := range baseRequiredASNs {
		if !compByASN[a] {
			return 0, fmt.Errorf("Required Yandex regional origin ASN is missing: %s", a)
		}
	}
	if compByASN["AS208398"] {
		return 0, errors.New("Transit ASN AS208398 must not be imported wholesale as a company origin")
	}
	for _, g := range baseRequiredGroups {
		if !compGroups[g] {
			return 0, fmt.Errorf("Company ASN allowlist is missing required group: %s", g)
		}
	}
	return compRows, nil
}
