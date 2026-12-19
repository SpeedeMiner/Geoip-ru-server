package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"google.golang.org/protobuf/proto"
)

// CompatReportOptions configures downstream compatibility report emission.
type CompatReportOptions struct {
	OutDir              string
	InputsDir           string
	ReplayDir           string
	DataDir             string
	NormalizedDir       string
	CoreRawDir          string // explicit Core generation; empty preserves historical reports
	DatSHA256           string
	DatBytes            int
	InputProvenancePath string
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writeLF(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func formatCIDRListLF(header string, sp ipset.Space) []byte {
	var b strings.Builder
	if header != "" {
		b.WriteString(header)
		if !strings.HasSuffix(header, "\n") {
			b.WriteByte('\n')
		}
	}
	for _, p := range sp.V4.ToCIDRs() {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	for _, p := range sp.V6.ToCIDRs() {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func marshalGeoIPProto(private, ru ipset.Space) ([]byte, error) {
	list := &router.GeoIPList{}
	for _, item := range []struct {
		code string
		sp   ipset.Space
	}{
		{"PRIVATE", private},
		{"RU", ru},
	} {
		entry := &router.GeoIP{CountryCode: item.code}
		for _, p := range item.sp.V4.ToCIDRs() {
			a := p.Addr().As4()
			ip := make([]byte, 4)
			copy(ip, a[:])
			entry.Cidr = append(entry.Cidr, &router.CIDR{Ip: ip, Prefix: uint32(p.Bits())})
		}
		for _, p := range item.sp.V6.ToCIDRs() {
			a := p.Addr().As16()
			ip := make([]byte, 16)
			copy(ip, a[:])
			entry.Cidr = append(entry.Cidr, &router.CIDR{Ip: ip, Prefix: uint32(p.Bits())})
		}
		list.Entry = append(list.Entry, entry)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(list)
}

// EmitNormalizedCompatReports copies/writes geoip_RU_source_counts.txt,
// geoip_RU_category_audit.tsv, and geoip_RU_sources.txt identically to v42_reports.py.
func EmitNormalizedCompatReports(normDir, outDir string) error {
	if normDir == "" {
		return nil
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	for _, pair := range [][2]string{
		{"source-counts.tsv", "geoip_RU_source_counts.txt"},
		{"category-audit.tsv", "geoip_RU_category_audit.tsv"},
	} {
		src := filepath.Join(normDir, pair[0])
		raw, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("read normalized %s: %w", pair[0], err)
		}
		raw = []byte(strings.ReplaceAll(string(raw), "\r\n", "\n"))
		if err := writeLF(filepath.Join(outDir, pair[1]), raw); err != nil {
			return err
		}
	}
	manRaw, err := os.ReadFile(filepath.Join(normDir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("read normalized manifest.json: %w", err)
	}
	var doc struct {
		Inputs []struct {
			SourceID    string `json:"source_id"`
			InputSHA256 string `json:"input_sha256"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(manRaw, &doc); err != nil {
		return fmt.Errorf("parse normalized manifest.json: %w", err)
	}
	sort.Slice(doc.Inputs, func(i, j int) bool { return doc.Inputs[i].SourceID < doc.Inputs[j].SourceID })
	var sb strings.Builder
	for _, row := range doc.Inputs {
		sb.WriteString(row.SourceID)
		sb.WriteByte('\t')
		sb.WriteString(row.InputSHA256)
		sb.WriteByte('\n')
	}
	return writeLF(filepath.Join(outDir, "geoip_RU_sources.txt"), []byte(sb.String()))
}

func readFileSHA(path string) (string, error) {
	sum, _, err := replay.SHA256File(path)
	return sum, err
}

func countCIDRs(sp ipset.Space) (v4, v6 int) {
	return len(sp.V4.ToCIDRs()), len(sp.V6.ToCIDRs())
}

func addrCountsMap(sp ipset.Space) map[string]json.Number {
	return map[string]json.Number{
		"ipv4": json.Number(sp.V4.Count()),
		"ipv6": json.Number(sp.V6.Count()),
	}
}

// PreOverlaySHA256 binds the canonical PRIVATE and pre-overlay RU spaces.
func PreOverlaySHA256(private, ru ipset.Space) string {
	var b strings.Builder
	for _, p := range private.V4.ToCIDRs() {
		b.WriteString("PRIVATE ")
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	for _, p := range private.V6.ToCIDRs() {
		b.WriteString("PRIVATE ")
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	for _, p := range ru.V4.ToCIDRs() {
		b.WriteString("RU ")
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	for _, p := range ru.V6.ToCIDRs() {
		b.WriteString("RU ")
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	return sha256HexBytes([]byte(b.String()))
}

func parseUniqueCIDRFileToSpace(path string) (ipset.Space, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, 0, err
	}
	seen := make(map[netip.Prefix]bool)
	var prefixes []netip.Prefix
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		var p netip.Prefix
		if strings.Contains(tok, "/") {
			p, err = netip.ParsePrefix(tok)
		} else {
			var a netip.Addr
			a, err = netip.ParseAddr(tok)
			if err == nil && a.Zone() == "" {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || !p.IsValid() {
			continue
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	sp, err := ipset.FromPrefixes(prefixes)
	return sp, len(seen), err
}

func maskCIDRsSHA256(sp ipset.Space) string {
	var b strings.Builder
	for _, p := range sp.V4.ToCIDRs() {
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	for _, p := range sp.V6.ToCIDRs() {
		b.WriteString(formatPythonCIDR(p))
		b.WriteByte('\n')
	}
	return sha256HexBytes([]byte(b.String()))
}

// EmitCompatReports writes all auxiliary reports, sidecars, and geoip_RU_v41_manifest.json
// required by downstream CI validators (validate_v41_base_artifacts.py, validate_v41_overlay.py,
// validate_v41_release_gate.py, validate_v41_source_health.py / F-043-v2).
func EmitCompatReports(res *BuildResult, opts CompatReportOptions) error {
	core := opts.CoreRawDir != ""
	if core {
		if _, err := replay.ReadDiagnosticNormalized(opts.NormalizedDir, opts.CoreRawDir); err != nil {
			return fmt.Errorf("verify Core normalized reports: %w", err)
		}
	}
	if err := os.MkdirAll(opts.OutDir, 0755); err != nil {
		return err
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(opts.InputsDir, ".github", "data")
	}
	replayDir := opts.ReplayDir
	if replayDir == "" {
		replayDir = opts.OutDir
	}
	vsoRecords := readTSVRecords(filepath.Join(dataDir, "v42-verified-service-overlay.tsv"))
	wantedRIS := make(map[int]bool)
	for _, record := range vsoRecords {
		if asn, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(record["asn"])), "AS")); err == nil {
			wantedRIS[asn] = true
		}
	}
	if !core {
		for _, record := range readTSVRecords(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv")) {
			if strings.TrimSpace(record["POLICY"]) != "DENY_GEOIP_ONLY" {
				continue
			}
			if asn, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(record["ASN"])), "AS")); err == nil {
				wantedRIS[asn] = true
			}
		}
	}
	risRoutes := readCompatRIS(replayDir, wantedRIS)

	// 1. Ensure production replay aliases & checksum sidecars exist.
	if err := replay.EmitProductionAliases(replayDir, opts.InputsDir, opts.OutDir); err != nil {
		return fmt.Errorf("emit replay aliases: %w", err)
	}
	if opts.NormalizedDir != "" {
		if err := EmitNormalizedCompatReports(opts.NormalizedDir, opts.OutDir); err != nil {
			return fmt.Errorf("emit normalized compat reports: %w", err)
		}
	}

	// 2. geoip_RU_categories.txt
	ruV4, ruV6 := countCIDRs(res.RU)
	privV4, privV6 := countCIDRs(res.PRIVATE)
	categoriesBody := fmt.Sprintf(
		"# GeoIP DIRECT RU+BY+KZ v41 categories; RU is the regional/service DIRECT bucket.\n"+
			"RU\t%d\tIPv4=%s\tIPv6=%s\n"+
			"PRIVATE\t%d\tIPv4=%s\tIPv6=%s\n",
		ruV4+ruV6, res.RU.V4.Count(), res.RU.V6.Count(),
		privV4+privV6, res.PRIVATE.V4.Count(), res.PRIVATE.V6.Count(),
	)
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_categories.txt"), []byte(categoriesBody)); err != nil {
		return err
	}

	// 3. geoip_RU_v41_blocked_ip_exclusions.txt + .sha256sum
	blockedHeader := "# v41 effective blocks: IP/subnet evidence and Telegram outrank all DIRECT masks.\n" +
		"# DNS-derived and unverified legacy entries cannot carve protected regional or service coverage.\n" +
		"# PRIVATE always wins; Antifilter ipsum /24 remains review-only.\n"
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_v41_blocked_ip_exclusions.txt"), formatCIDRListLF(blockedHeader, res.EffectiveBlocked)); err != nil {
		return err
	}
	if err := replay.WriteSHA256Sidecar(opts.OutDir, "geoip_RU_v41_blocked_ip_exclusions.txt"); err != nil {
		return err
	}

	// 4. v41-global-pre-guard.dat + v41-global-geoip-exclusions.txt
	preGuardBytes, err := marshalGeoIPProto(res.PRIVATE, res.PreGuardRU)
	if err != nil {
		return fmt.Errorf("marshal pre-guard DAT: %w", err)
	}
	if err := writeLF(filepath.Join(opts.OutDir, "v41-global-pre-guard.dat"), preGuardBytes); err != nil {
		return err
	}
	if err := writeLF(filepath.Join(opts.OutDir, "v41-global-geoip-exclusions.txt"), formatCIDRListLF("", res.GlobalGuardMask)); err != nil {
		return err
	}

	// 5. Hydra attribution is historical/Discovery only, never a Core guard input.
	var hydraAudit, hydraRouting map[string]any
	if !core {
		var err error
		hydraAudit, hydraRouting, err = emitHydraAttribution(res, opts, dataDir, replayDir, risRoutes)
		if err != nil {
			return err
		}
	}

	// 6. geoip_RU_v41_source_metrics.tsv, geoip_RU_v41_prefix_provenance.tsv, geoip_RU_v41_blocked_provenance.tsv
	coreSp := res.inputs["core-company"].toIPSetSpace()
	regionalOriginsSp := res.inputs["regional-origins"].toIPSetSpace()
	regionalResourcesSp := res.inputs["regional-resources"].toIPSetSpace()
	overlaySp := res.inputs["service-overlay"].toIPSetSpace()
	reviewedOpSp := res.inputs["reviewed-operator"].toIPSetSpace()

	// Measure the exact materialized RIR inventory by country, retaining
	// unique input CIDR counts independently of the union address space.
	rirPrefixes := make(map[string]map[netip.Prefix]bool)
	for _, row := range readTSVRecords(filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_rir_registered_prefixes.tsv")) {
		country := row["country"]
		prefix, err := netip.ParsePrefix(row["prefix"])
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 || (country != "RU" && country != "BY" && country != "KZ") {
			return fmt.Errorf("invalid regional resource metric input")
		}
		if rirPrefixes[country] == nil {
			rirPrefixes[country] = make(map[netip.Prefix]bool)
		}
		rirPrefixes[country][prefix] = true
	}
	allCompSp, allCompCnt, err := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_company_asn_bgp_prefixes.txt"))
	if err != nil {
		return fmt.Errorf("read corporate source metrics: %w", err)
	}
	metricsHeader := "ipv4_addresses\tipv4_already_in_v37\tipv4_new_after_policy\tipv6_addresses\tipv6_already_in_v37\tipv6_new_after_policy\tsource_id\tunique_cidrs\n"
	var metricsBuf strings.Builder
	metricsBuf.WriteString(metricsHeader)
	baseSpace := res.Stages["P06"]
	newSpace := res.RU.Subtract(baseSpace)
	writeMetric := func(id string, sp ipset.Space, count int) {
		already := sp.Intersect(baseSpace)
		newOnly := sp.Intersect(newSpace)
		fmt.Fprintf(&metricsBuf, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
			sp.V4.Count(), already.V4.Count(), newOnly.V4.Count(),
			sp.V6.Count(), already.V6.Count(), newOnly.V6.Count(), id, count)
	}
	for _, country := range []string{"RU", "BY", "KZ"} {
		prefixes := make([]netip.Prefix, 0, len(rirPrefixes[country]))
		for prefix := range rirPrefixes[country] {
			prefixes = append(prefixes, prefix)
		}
		if len(prefixes) == 0 {
			return fmt.Errorf("missing regional resource metrics for %s", country)
		}
		sp, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			return err
		}
		writeMetric("rir-"+country, sp, len(prefixes))
	}
	writeMetric("corporate-company-asn-origins", allCompSp, allCompCnt)
	// Authoritative Core Hydra routing-intent sources are advisory-only:
	// the measured admission sets are empty (raw evidence is reported separately).
	if !core {
		writeMetric("hydra-direct", ipset.Space{}, 0)
		writeMetric("hydra-whitelist", ipset.Space{}, 0)
	}
	for _, item := range []struct {
		id string
		sp ipset.Space
	}{
		{"rir-rukzby-selected-origin-protected", regionalOriginsSp},
		{"rir-regional-resources", regionalResourcesSp},
		{"reviewed-operator-prefixes", reviewedOpSp},
		{"verified-service-overlay", overlaySp},
		{"static-override", res.inputs["static-override"].toIPSetSpace()},
	} {
		v4c, v6c := countCIDRs(item.sp)
		writeMetric(item.id, item.sp, v4c+v6c)
	}
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_v41_source_metrics.tsv"), []byte(metricsBuf.String())); err != nil {
		return err
	}

	var provBuf strings.Builder
	provBuf.WriteString("source_id\tcategory\tservice\ttier\tasn_list\tdomains\tprefix\n")
	for _, p := range coreSp.ToCIDRs() {
		fmt.Fprintf(&provBuf, "core-company-asn-origins\tCORE_CORPORATE exact origin\t\t\t\t\t%s\n", p.String())
	}
	for _, p := range overlaySp.ToCIDRs() {
		fmt.Fprintf(&provBuf, "verified-service-overlay\tverified-bgp-origin\t\tverified-bgp-origin\t\t\t%s\n", p.String())
	}
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_v41_prefix_provenance.tsv"), []byte(provBuf.String())); err != nil {
		return err
	}

	var bpBuf strings.Builder
	bpBuf.WriteString("source_id\tprefix\tfamily\taddresses\toverlap_preblock_direct\talready_approved_blocked\tcore_company_asn_exempted_addresses\tshared_infrastructure_resolver_exempted_addresses\tpotential_additional_proxy_addresses\n")
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_v41_blocked_provenance.tsv"), []byte(bpBuf.String())); err != nil {
		return err
	}

	// 7. Compute input hashes & summary counts for manifest + quality report.
	fileSHA := func(dir, name string) string {
		sum, err := readFileSHA(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return sum
	}
	provPath := opts.InputProvenancePath
	if provPath == "" {
		provPath = filepath.Join(opts.InputsDir, "geoip_RU_input_provenance.tsv")
	}
	inputProvSHA, _ := readFileSHA(provPath)
	normManSHA := ""
	if opts.NormalizedDir != "" {
		normManSHA, _ = readFileSHA(filepath.Join(opts.NormalizedDir, "manifest.json"))
	}
	preOverlaySHA := PreOverlaySHA256(res.PRIVATE, res.Stages["P06"])
	regRemV4, revRemV6Str, unreachRemV4, unreachRemV6 := computeAdmissionRemovalCounts(res, dataDir)
	regionalUnobsRetained := computeRegionalUnobservedRetained(replayDir, opts.InputsDir, res.PreGuardRU)
	ipsumStats := map[string]any{"status": "UNAVAILABLE", "role": "diagnostic-only"}
	ipsumSHA := ""
	if !res.CoreBlocks {
		ipsumStats = computeIpsumStats(filepath.Join(opts.InputsDir, "antifilter-ipsum.lst"))
		ipsumSHA = fileSHA(opts.InputsDir, "antifilter-ipsum.lst")
	}
	vsoPerASN, _ := computeOverlayPerASN(vsoRecords, opts.InputsDir, replayDir, risRoutes)

	coreFileSp, coreFileCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_company_asn_core_bgp_prefixes.txt"))
	sharedFileSp, sharedFileCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_shared_infrastructure_bgp_prefixes.txt"))
	_, blockedBaseCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_exclusions.txt"))
	_, blockedExactCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"))
	_, blockedResCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.OutDir, "geoip_RU_blocked_ipresolve_resolver_only.txt"))
	effV4C, effV6C := countCIDRs(res.EffectiveBlocked)
	p10V4C, p10V6C := countCIDRs(res.GlobalGuardMask)
	p11V4C, p11V6C := countCIDRs(res.UnobservedIPv6Mask)
	_ = p11V4C
	p10SHA := maskCIDRsSHA256(res.GlobalGuardMask)
	p11SHA := maskCIDRsSHA256(res.UnobservedIPv6Mask)
	ovV4C, ovV6C := countCIDRs(overlaySp)
	_, teleCnt, _ := parseUniqueCIDRFileToSpace(filepath.Join(opts.InputsDir, "telegram-official-cidrs.txt"))

	// Deterministic UTC timestamp tied to review_as_of (no floating wall-clock time).
	genUTC := res.AsOf + "T00:00:00+00:00"

	unobsStatus := "applied"
	unobsStatusCode := "APPLIED"
	if res.inputs["ipv6-ris"].empty() {
		unobsStatus = "skipped"
		unobsStatusCode = "SKIPPED"
	}
	var risSources map[string]any
	if risManRaw, rerr := os.ReadFile(filepath.Join(opts.InputsDir, "ris", "riswhois-manifest.json")); rerr == nil {
		var risDoc struct {
			Sources map[string]any `json:"sources"`
		}
		if json.Unmarshal(risManRaw, &risDoc) == nil && len(risDoc.Sources) > 0 {
			risSources = risDoc.Sources
		}
	}
	var ignoredOverbroad int
	if idxManRaw, rerr := os.ReadFile(filepath.Join(replayDir, "loo-bgp-index", "index-manifest.json")); rerr == nil {
		var idxDoc struct {
			RIS map[string]struct {
				IgnoredOverbroad int `json:"ipv6_guard_ignored_overbroad_routes"`
			} `json:"ris"`
		}
		if json.Unmarshal(idxManRaw, &idxDoc) == nil {
			ignoredOverbroad = idxDoc.RIS["6"].IgnoredOverbroad
		}
	}
	unobsRecord := map[string]any{
		"after_ipv6_addresses":           res.RU.V6.Count(),
		"before_ipv6_addresses":          res.PreGuardRU.V6.Count(),
		"ignored_overbroad_ris_routes":   ignoredOverbroad,
		"mask_sha256":                    p11SHA,
		"protected_unobserved_retained":  0,
		"reason":                         nil,
		"reason_code":                    nil,
		"regional_unobserved_retained":   regionalUnobsRetained,
		"removed_addresses":              res.UnobservedIPv6Mask.V6.Count(),
		"removed_addresses_by_rir_group": map[string]string{},
		"removed_cidrs":                  p11V6C,
		"removed_cidrs_by_rir_group":     map[string]int{},
		"role":                           "ipv6-whole-cidr-only",
		"status":                         unobsStatus,
		"status_code":                    unobsStatusCode,
	}
	unobsJSON, _ := json.Marshal(unobsRecord)

	globalGuardRecord := map[string]any{
		"schema":            2,
		"mode":              "DENY_GEOIP_ONLY",
		"registry_sha256":   fileSHA(dataDir, "v41-global-infrastructure-asns.tsv"),
		"ipverse_sha256":    fileSHA(opts.InputsDir, "as-ip-blocks.tar.gz"),
		"ris_inputs_sha256": fileSHA(opts.InputsDir, "v41-riswhois-inputs.tar.gz"),
		"mask_sha256":       p10SHA,
		"removed_addresses": map[string]string{"ipv4": res.GlobalGuardMask.V4.Count(), "ipv6": res.GlobalGuardMask.V6.Count()},
		"removed_cidrs":     map[string]int{"ipv4": p10V4C, "ipv6": p10V6C},
	}
	if !core {
		globalGuardRecord["mode"] = "DENY_GEOIP_OR_HYDRA_DIRECT_ONLY"
		globalGuardRecord["hydra_direct_audit"] = hydraAudit
	}
	if risSources != nil {
		globalGuardRecord["ris_sources"] = risSources
	}

	// 8. geoip_RU_v37_base_quality_report.txt (compat marker for validate_v41_base_artifacts.py, >=1600 bytes)
	var baseQualBuf strings.Builder
	baseQualBuf.WriteString("Normalized v42 input audit\n")
	baseQualBuf.WriteString("\n=== CURATED RUSSIAN-COMPANY ASN ALLOWLIST ===\n")
	baseQualBuf.WriteString("Selection source: curated Russian-company ASN allowlist from geoip_RU_company_asns.txt.\n")
	baseQualBuf.WriteString("Inclusion policy: CORE_CORPORATE and LOCAL_CLOUD retain admission; ordinary SHARED_INFRA is classification-only.\n")
	baseQualBuf.WriteString("Country metadata policy: ipverse countryCode is audit-only and is never an inclusion filter for allowlisted company-ASN origins.\n")
	baseQualBuf.WriteString("Per-ASN evidence and prefix counts: geoip_RU_company_asn_manifest.tsv\n\n")
	if b, rerr := os.ReadFile(filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_asn_stats.txt")); rerr == nil {
		baseQualBuf.WriteString(strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	baseQualBuf.WriteString("\n=== BLOCKED SOURCE INGESTION AUDIT ===\n")
	baseQualBuf.WriteString("Approved exclusions: geoip_RU_blocked_ip_exclusions.txt\n")
	baseQualBuf.WriteString("Review-only candidates (never carved): geoip_RU_blocked_review_candidates.tsv\n")
	baseQualBuf.WriteString("Source counters: geoip_RU_blocked_source_stats.txt\n")
	if b, rerr := os.ReadFile(filepath.Join(opts.OutDir, "geoip_RU_blocked_source_stats.txt")); rerr == nil {
		baseQualBuf.WriteString(strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	baseQualBuf.WriteString("\nSource snapshots and normalized checksum manifest: geoip_RU_blocked_sources.sha256\n")
	if b, rerr := os.ReadFile(filepath.Join(opts.OutDir, "geoip_RU_blocked_sources.sha256")); rerr == nil {
		baseQualBuf.WriteString(strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	baseQualBuf.WriteString("\nApproved blocked-prefix SHA256: " + fileSHA(opts.OutDir, "geoip_RU_blocked_ip_exclusions.txt") + "\n")
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_v37_base_quality_report.txt"), []byte(baseQualBuf.String())); err != nil {
		return err
	}

	// 9. geoip_RU_quality_report.txt
	ipsumReport := "Antifilter ipsum REVIEW-ONLY IPv4 /24 prefixes: 0"
	blockBaseReport := fmt.Sprintf("Original v37 approved blocked CIDRs: %d", blockedBaseCnt)
	if res.CoreBlocks {
		ipsumReport = "Antifilter ipsum REVIEW-ONLY IPv4 /24 prefixes: UNAVAILABLE (not measured)"
		blockBaseReport = fmt.Sprintf("Current Core approved blocked CIDRs: %d", blockedBaseCnt)
	}
	qualLines := []string{
		"GeoIP DIRECT RU+BY+KZ CLIENT v41 — provenance-aware IP exclusions",
		"Generated UTC: " + genUTC,
		"Virtual pre-overlay SHA-256: " + preOverlaySHA,
		"v41 GeoIP SHA-256: " + opts.DatSHA256,
		"",
		"POLICY",
		"- PRIVATE has absolute precedence.",
		"- CORE_CORPORATE and reviewed BYOIP are protected from external and geographic masks; mandatory exclusions still apply.",
		"- Ordinary SHARED_INFRA is classification-only; LOCAL_CLOUD retains existing admission and external subnet protection.",
		"- Official Telegram CIDRs are non-exempt in DIRECT. HXEHEX evidence does not participate in service protection.",
		"- Regional registration alone does not imply corporate ownership.",
		"",
		"V41 FINAL",
		fmt.Sprintf("RU CIDRs: %d", ruV4+ruV6),
		"RU IPv4 addresses: " + res.RU.V4.Count(),
		"RU IPv6 addresses: " + res.RU.V6.Count(),
		"PRIVATE IPv4 addresses: " + res.PRIVATE.V4.Count(),
		"PRIVATE IPv6 addresses: " + res.PRIVATE.V6.Count(),
		"",
		"RKN BLOCKS AND CORPORATE COMPANY-ASN EXCEPTION",
		blockBaseReport,
		fmt.Sprintf("Effective v41 blocked CIDRs after class-aware exceptions: %d", effV4C+effV6C),
		fmt.Sprintf("All company origin prefixes: %d; IPv4 addresses=%s; IPv6 addresses=%s", allCompCnt, allCompSp.V4.Count(), allCompSp.V6.Count()),
		fmt.Sprintf("CORE_CORPORATE origin prefixes: %d; SHARED_INFRA origin prefixes: %d", coreFileCnt, sharedFileCnt),
		ipsumReport,
		"",
		"SHA-256 output: " + opts.DatSHA256,
		"UNOBSERVED_NON_REGIONAL_IPV6_GUARD: " + string(unobsJSON),
	}
	if err := writeLF(filepath.Join(opts.OutDir, "geoip_RU_quality_report.txt"), []byte(strings.Join(qualLines, "\n")+"\n")); err != nil {
		return err
	}

	emptyConflictBucket := func() map[string]any {
		return map[string]any{"addresses": "0", "cidrs": []string{}}
	}
	emptyConflictFam := func() map[string]any {
		return map[string]any{
			"external":             emptyConflictBucket(),
			"geography":            emptyConflictBucket(),
			"local_cloud_external": emptyConflictBucket(),
			"mandatory":            emptyConflictBucket(),
			"private":              emptyConflictBucket(),
		}
	}
	vsoMap := map[string]any{
		"schema":            1,
		"role":              "curated-foreign-asn-bgp-service-overlay",
		"precedence":        "PRIVATE > mandatory blocks > external subnet & geographic exclusions > Verified Service Overlay > Global/IPv6 Guards",
		"input_sha256":      fileSHA(dataDir, "v42-verified-service-overlay.tsv"),
		"ipverse_sha256":    fileSHA(opts.InputsDir, "as-ip-blocks.tar.gz"),
		"ris_inputs_sha256": fileSHA(opts.InputsDir, "v41-riswhois-inputs.tar.gz"),
		"records":           vsoRecords,
		"per_asn":           vsoPerASN,
		"unique_cidrs":      ovV4C + ovV6C,
		"address_space":     addrCountsMap(overlaySp),
		"prefixes_sha256":   maskCIDRsSHA256(overlaySp),
	}
	if risSources != nil {
		vsoMap["ris_sources"] = risSources
	}
	// 10. geoip_RU_v41_manifest.json (schema 2, exact JSON types)
	manifest := map[string]any{
		"schema":                     2,
		"generated_at":               genUTC,
		"source_profile":             res.Profile,
		"pipeline_contract":          "v42-normalized-v1",
		"normalized_manifest_sha256": normManSHA,
		"pre_overlay_sha256":         preOverlaySHA,
		"output_sha256":              opts.DatSHA256,
		"output_bytes":               opts.DatBytes,
		"input_provenance_sha256":    inputProvSHA,
		"review_as_of":               res.AsOf,
		"telegram_official": map[string]any{
			"cidrs":        teleCnt,
			"input_sha256": fileSHA(opts.InputsDir, "telegram-official-cidrs.txt"),
		},
		"regional_admission_exclusions": map[string]any{
			"role":                       "exact-foreign-admission-review",
			"records":                    readTSVRecords(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv")),
			"removed_after_block_policy": map[string]int64{"ipv4": regRemV4, "ipv6": 0},
		},
		"reviewed_ipv6_admission_exclusions": map[string]any{
			"role":                       "exact-foreign-admission-review",
			"records":                    readTSVRecords(filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv")),
			"removed_after_block_policy": map[string]json.Number{"ipv6": json.Number(revRemV6Str)},
		},
		"reviewed_unreachable": map[string]any{
			"core_protection":            "regional resources, selected regional origins, company ASNs and reviewed operators",
			"effective_cidrs":            0,
			"records":                    readTSVRecords(filepath.Join(dataDir, "v41-reviewed-unreachable.tsv")),
			"removed_after_other_policy": map[string]int64{"ipv4": unreachRemV4, "ipv6": unreachRemV6},
		},
		"reviewed_reachable_cdn": map[string]any{
			"records": readTSVRecords(filepath.Join(dataDir, "v41-reviewed-reachable-cdn.tsv")),
		},
		"temporary_release_retention": map[string]any{
			"input_sha256":        fileSHA(dataDir, "v41-temporary-release-retention.tsv"),
			"precedence":          "after existing admission, effective blocks and PRIVATE",
			"records":             readTSVRecords(filepath.Join(dataDir, "v41-temporary-release-retention.tsv")),
			"review_on_is_manual": false,
			"scope":               "exact release retention, not origin or reachability evidence",
		},
		"corporate_priority_conflicts": map[string]any{
			"ipv4": emptyConflictFam(),
			"ipv6": emptyConflictFam(),
		},
		"diagnostic_sources": map[string]any{
			"antifilter-ipsum": ipsumStats,
			"hxehex-mobile-hosts": map[string]any{
				"direct_overlap": map[string]int{"ipv4": 0, "ipv6": 0},
				"raw_files":      []string{},
				"role":           "diagnostic-only",
				"status":         "RETIRED",
				"unique_cidrs":   0,
			},
		},
		"service_sources": map[string]any{
			"verified-service-overlay": map[string]any{
				"raw_files":    []string{"v42-verified-service-overlay.tsv"},
				"valid_rows":   len(vsoRecords),
				"unique_cidrs": ovV4C + ovV6C,
				"input_sha256": fileSHA(dataDir, "v42-verified-service-overlay.tsv"),
			},
		},
		"shared_infra_admission": map[string]any{
			"role": "classification-only-v1",
			"input_sha256": map[string]string{
				"selected_origins": fileSHA(opts.OutDir, "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"),
				"rir_ru_asns":      fileSHA(opts.OutDir, "geoip_RU_registered_asns.txt"),
				"rir_by_kz_asns":   fileSHA(opts.OutDir, "geoip_BY_KZ_registered_asns.txt"),
				"company_registry": fileSHA(dataDir, "geoip_RU_company_asns.tsv"),
				"company_policy":   fileSHA(dataDir, "geoip_RU_company_asn_policy.tsv"),
				"static_overrides": fileSHA(dataDir, "v41-static-overrides.tsv"),
			},
		},
		"corporate_company_asn_prefixes": map[string]any{
			"unique_prefixes": allCompCnt,
			"address_space":   addrCountsMap(allCompSp),
			"input_sha256":    fileSHA(opts.OutDir, "geoip_RU_company_asn_bgp_prefixes.txt"),
		},
		"regional_origin_prefixes": map[string]any{
			"selected_origin_input_sha256": fileSHA(opts.OutDir, "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"),
			"protection":                   "resolver_only",
		},
		"corporate_core_prefixes": map[string]any{
			"unique_prefixes": coreFileCnt,
			"address_space":   addrCountsMap(coreFileSp),
			"input_sha256":    fileSHA(opts.OutDir, "geoip_RU_company_asn_core_bgp_prefixes.txt"),
		},
		"shared_infrastructure_prefixes": map[string]any{
			"unique_prefixes": sharedFileCnt,
			"address_space":   addrCountsMap(sharedFileSp),
			"input_sha256":    fileSHA(opts.OutDir, "geoip_RU_shared_infrastructure_bgp_prefixes.txt"),
		},
		"blocked": map[string]any{
			"approved_union_original_unique":                    blockedBaseCnt,
			"exact_and_legacy_hard_unique":                      blockedExactCnt,
			"resolver_only_unique":                              blockedResCnt,
			"v41_effective_after_class_aware_exceptions_unique": effV4C + effV6C,
			"ipsum_auto_carved":                                 false,
			"ipsum_sha256":                                      ipsumSHA,
		},
		"final_v41_address_space":            addrCountsMap(res.RU),
		"base_v37_address_space":             addrCountsMap(res.Stages["P05"]),
		"global_infrastructure_guard":        globalGuardRecord,
		"unobserved_non_regional_ipv6_guard": unobsRecord,
		"verified_service_overlay":           vsoMap,
		"safety": map[string]any{
			"this_builder_modifies_production_main":                          false,
			"this_builder_publishes_release":                                 false,
			"release_workflow_is_main_only":                                  true,
			"bulk_country_geolocation_used_as_admission_gate":                false,
			"private_precedence_applied":                                     true,
			"rkn_exact_ip_and_subnet_blocks_apply_to_shared_infrastructure":  false,
			"confirmed_ip_subnet_precedes_all_direct_exceptions":             true,
			"official_telegram_precedes_all_direct_exceptions":               true,
			"shared_infrastructure_prefixes_exempt_from_resolver_layer_only": false,
			"legacy_v38_reclassification_preserves_approved_union":           !res.CoreBlocks,
			"rir_rukzby_selected_origin_resolver_protected":                  true,
			"all_direct_protection_masks_are_resolver_only":                  false,
			"private_precedence_over_all_exceptions":                         true,
			"ipsum_24_auto_carved":                                           false,
			"hydra_direct_whitelist_added_without_block_exemption":           false,
			"candidate_status":                                               "REVIEW",
		},
		"input_sha256": map[string]string{
			"reviewed_corporate_byoip":              fileSHA(dataDir, "v41-reviewed-corporate-byoip.tsv"),
			"corporate_asn_policy":                  fileSHA(dataDir, "geoip_RU_company_asn_policy.tsv"),
			"routing_fixtures":                      fileSHA(dataDir, "v41-routing-fixtures.tsv"),
			"regional_rir_inventory":                fileSHA(opts.OutDir, "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"),
			"regional_admission_exclusions":         fileSHA(dataDir, "v41-regional-admission-exclusions.tsv"),
			"reviewed_ipv6_admission_exclusions":    fileSHA(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"),
			"reviewed_unreachable":                  fileSHA(dataDir, "v41-reviewed-unreachable.tsv"),
			"reviewed_reachable_cdn":                fileSHA(dataDir, "v41-reviewed-reachable-cdn.tsv"),
			"reviewed_operator_prefixes":            fileSHA(dataDir, "v41-reviewed-operator-prefixes.tsv"),
			"verified_service_overlay":              fileSHA(dataDir, "v42-verified-service-overlay.tsv"),
			"v37_blocked_base":                      fileSHA(opts.OutDir, "geoip_RU_blocked_ip_exclusions.txt"),
			"corporate_company_asn_origin_prefixes": fileSHA(opts.OutDir, "geoip_RU_company_asn_bgp_prefixes.txt"),
			"corporate_core_prefixes":               fileSHA(opts.OutDir, "geoip_RU_company_asn_core_bgp_prefixes.txt"),
			"shared_infrastructure_prefixes":        fileSHA(opts.OutDir, "geoip_RU_shared_infrastructure_bgp_prefixes.txt"),
			"regional_origin_prefixes":              fileSHA(opts.OutDir, "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"),
			"blocked_exact_and_legacy":              fileSHA(opts.OutDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"),
			"blocked_resolver_only":                 fileSHA(opts.OutDir, "geoip_RU_blocked_ipresolve_resolver_only.txt"),
			"antifilter_ipsum":                      ipsumSHA,
		},
	}
	if res.CoreBlocks {
		manifest["core_blocks"] = true
		delete(manifest["input_sha256"].(map[string]string), "antifilter_ipsum")
	}
	if core {
		raw, err := os.ReadFile(filepath.Join(opts.NormalizedDir, "manifest.json"))
		if err != nil {
			return err
		}
		var normalized struct {
			Schema string `json:"schema_version"`
		}
		if err := json.Unmarshal(raw, &normalized); err != nil {
			return err
		}
		if normalized.Schema != "v42-core-v1" && normalized.Schema != "v42-core-v2" {
			return fmt.Errorf("unsupported Core normalized schema %q", normalized.Schema)
		}
		manifest["pipeline_contract"] = normalized.Schema
	} else {
		manifest["hydra_routing_intent"] = hydraRouting
		manifest["service_sources"].(map[string]any)["w1zardz-service-direct"] = computeW1zardzStats(
			filepath.Join(opts.InputsDir, "w1zardz-ru-ipv4.txt"),
			filepath.Join(dataDir, "v41-w1zardz-gaming-exclusions.txt"),
			fileSHA(dataDir, "v41-w1zardz-gaming-exclusions.txt"))
		inputSHA := manifest["input_sha256"].(map[string]string)
		inputSHA["hydra_geoip"] = fileSHA(opts.InputsDir, "hydra-geoip.dat")
		inputSHA["w1zardz_direct"] = fileSHA(opts.InputsDir, "w1zardz-ru-ipv4.txt")
		inputSHA["w1zardz_gaming_exclusions"] = fileSHA(dataDir, "v41-w1zardz-gaming-exclusions.txt")
	}
	if res.HoldReport != nil {
		manifest["temporary_hold"] = res.HoldReport
	}
	manBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeLF(filepath.Join(opts.OutDir, "geoip_RU_v41_manifest.json"), append(manBytes, '\n'))
}

// emitHydraAttribution is deliberately separate from the native guard mask.
// Historical compatibility callers retain the same report and attribution fields.
func emitHydraAttribution(res *BuildResult, opts CompatReportOptions, dataDir, replayDir string, risRoutes map[int][]netip.Prefix) (map[string]any, map[string]any, error) {
	// 5. v41-hydra-direct-global-audit.tsv + .json
	hydraDirect, hydraWhitelist, hydraDirectCnt, hydraWhitelistCnt, _ := parseHydraGeoIP(filepath.Join(opts.InputsDir, "hydra-geoip.dat"))
	hydraProviders := computeGlobalGuardProviders(dataDir, replayDir, hydraDirect, hydraWhitelist, res.PreGuardRU, res.GlobalGuardMask, risRoutes)
	if err := writeLF(filepath.Join(opts.OutDir, "v41-hydra-direct-global-audit.tsv"), []byte("provider\tfamily\tcidr\taddresses\tdecision\n")); err != nil {
		return nil, nil, err
	}
	hydraStats := func(sp ipset.Space) map[string]any {
		v4c, v6c := countCIDRs(sp)
		return map[string]any{
			"ipv4": map[string]any{"addresses": sp.V4.Count(), "cidrs": v4c},
			"ipv6": map[string]any{"addresses": sp.V6.Count(), "cidrs": v6c},
		}
	}
	hydraMarginal := res.GlobalGuardMask.Intersect(hydraDirect)
	hydraOld := res.PreGuardRU.Subtract(res.GlobalGuardMask.Subtract(hydraMarginal))
	hydraAfter := res.PreGuardRU.Subtract(res.GlobalGuardMask)
	apnsPrefixes := []netip.Prefix{
		netip.MustParsePrefix("17.0.0.0/8"),
		netip.MustParsePrefix("2620:149:a44::/48"),
		netip.MustParsePrefix("2403:300:a42::/48"),
		netip.MustParsePrefix("2403:300:a51::/48"),
		netip.MustParsePrefix("2a01:b740:a42::/48"),
	}
	apnsSp, _ := ipset.FromPrefixes(apnsPrefixes)
	hydraAudit := map[string]any{
		"whitelist_role":        "advisory-no-admission",
		"apns_removed":          hydraStats(hydraMarginal.Intersect(apnsSp)),
		"golden_direct_removed": map[string]any{"ipv4": map[string]any{"addresses": "0", "cidrs": 0}, "ipv6": map[string]any{"addresses": "0", "cidrs": 0}},
		"before_ru":             hydraStats(hydraOld),
		"after_ru":              hydraStats(hydraAfter),
		"marginal_removed":      hydraStats(hydraMarginal),
		"providers":             hydraProviders,
	}
	haBytes, err := json.MarshalIndent(hydraAudit, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := writeLF(filepath.Join(opts.OutDir, "v41-hydra-direct-global-audit.json"), append(haBytes, '\n')); err != nil {
		return nil, nil, err
	}

	hydraRawCombined := hydraDirect.Union(hydraWhitelist)
	hydraSHA, _ := readFileSHA(filepath.Join(opts.InputsDir, "hydra-geoip.dat"))
	routing := map[string]any{
		"added_without_block_exemption":   false,
		"combined_admitted_address_space": map[string]int{"ipv4": 0, "ipv6": 0},
		"combined_eligible_address_space": map[string]int{"ipv4": 0, "ipv6": 0},
		"combined_raw_address_space":      addrCountsMap(hydraRawCombined),
		"direct_cidrs":                    hydraDirectCnt,
		"direct_role":                     "advisory-only",
		"effective_direct_cidrs":          0,
		"effective_whitelist_cidrs":       0,
		"input_sha256":                    hydraSHA,
		"precedence":                      "advisory-only in v42 Authoritative Core; contributes zero DIRECT routes or exemptions",
		"profile":                         res.Profile,
		"whitelist_cidrs":                 hydraWhitelistCnt,
		"whitelist_role":                  "advisory-only",
	}
	return hydraAudit, routing, nil
}

func readTSVRecords(path string) []map[string]string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return []map[string]string{}
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(strings.TrimPrefix(string(raw), "\ufeff"), "\r\n", "\n"), "\n"), "\n")
	if len(lines) < 2 {
		return []map[string]string{}
	}
	header := strings.Split(lines[0], "\t")
	records := make([]map[string]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != len(header) {
			continue
		}
		row := make(map[string]string, len(header))
		for i, k := range header {
			row[k] = cols[i]
		}
		records = append(records, row)
	}
	return records
}
