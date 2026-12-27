package golden

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

// Manifest mirrors testdata/golden/<snapshot_id>/manifest.v1.json from PR #190.
type Manifest struct {
	Schema                string `json:"schema"`
	SnapshotID            string `json:"snapshot_id"`
	ReviewAsOf            string `json:"review_as_of"`
	ReleaseSHA            string `json:"release_sha"`
	ReleaseManifestSHA256 string `json:"release_manifest_sha256"`
	DatSHA256             string `json:"dat_sha256"`
	ExpectedLOOSHA256     string `json:"expected_loo_sha256"`
	RunID                 int64  `json:"run_id"`
}

// VerifyOptions configures fail-closed golden verification.
type VerifyOptions struct {
	GoldenDir          string
	ReportPath         string
	ReleaseManifest    string
	CompareIntervals   string
	ActualIntervalsDir string
}

// VerifyResult summarizes the outcome of verify-golden.
type VerifyResult struct {
	Status             string             `json:"status"`
	SnapshotID         string             `json:"snapshot_id"`
	CheckedRows        int                `json:"checked_rows"`
	ComparedFiles      int                `json:"compared_files,omitempty"`
	IPv4RangesCompared int                `json:"ipv4_ranges_compared,omitempty"`
	IPv6RangesCompared int                `json:"ipv6_ranges_compared,omitempty"`
	SymDiffIPv4        int                `json:"symdiff_ipv4,omitempty"`
	SymDiffIPv6        int                `json:"symdiff_ipv6,omitempty"`
	MismatchedCases    []string           `json:"mismatched_cases,omitempty"`
	IntervalMismatches []IntervalMismatch `json:"interval_mismatches,omitempty"`
	Reason             string             `json:"reason,omitempty"`
}

// IntervalComparisonResult holds explicit counters and mismatches from CompareIntervalDirs.
type IntervalComparisonResult struct {
	ComparedFiles      int                `json:"compared_files"`
	IPv4RangesCompared int                `json:"ipv4_ranges_compared"`
	IPv6RangesCompared int                `json:"ipv6_ranges_compared"`
	SymDiffIPv4        int                `json:"symdiff_ipv4"`
	SymDiffIPv6        int                `json:"symdiff_ipv6"`
	Mismatches         []IntervalMismatch `json:"interval_mismatches,omitempty"`
}

// IntervalMismatch records bidirectional SymDiff discrepancies for one file.
type IntervalMismatch struct {
	File       string   `json:"file"`
	ExtraV4    []string `json:"extra_v4,omitempty"`
	MissingV4  []string `json:"missing_v4,omitempty"`
	ExtraV6    []string `json:"extra_v6,omitempty"`
	MissingV6  []string `json:"missing_v6,omitempty"`
	ExtraV4Cnt int      `json:"extra_v4_total"`
	MissV4Cnt  int      `json:"missing_v4_total"`
	ExtraV6Cnt int      `json:"extra_v6_total"`
	MissV6Cnt  int      `json:"missing_v6_total"`
}

func sha256Bytes(b []byte) string {
	return fileutil.SHA256BytesHex(b)
}

// CanonicalJSONPython encodes an arbitrary JSON value identically to Python's
// json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).
func CanonicalJSONPython(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else if r < 0x80 {
				buf.WriteByte(byte(r))
			} else if r <= 0xffff {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(buf, `\u%04x\u%04x`, r1, r2)
			}
		}
	}
	buf.WriteByte('"')
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(x.String())
	case string:
		writeCanonicalString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
	return nil
}

// Verify runs all fail-closed checks against unchanged PR #190 golden files.
func Verify(opts VerifyOptions) (*VerifyResult, error) {
	res := &VerifyResult{Status: "FAIL"}
	manPath := filepath.Join(opts.GoldenDir, "manifest.v1.json")
	manBytes, err := os.ReadFile(manPath)
	if err != nil {
		res.Reason = fmt.Sprintf("missing golden manifest: %v", err)
		return res, fmt.Errorf("%s", res.Reason)
	}
	var man Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		res.Reason = fmt.Sprintf("invalid golden manifest: %v", err)
		return res, fmt.Errorf("%s", res.Reason)
	}
	if man.Schema != "v42-loo-golden-v1" {
		res.Reason = fmt.Sprintf("unsupported golden schema %q", man.Schema)
		return res, fmt.Errorf("%s", res.Reason)
	}
	res.SnapshotID = man.SnapshotID

	// Optional release manifest identity binding
	if opts.ReleaseManifest != "" {
		rmBytes, err := os.ReadFile(opts.ReleaseManifest)
		if err != nil {
			res.Reason = fmt.Sprintf("missing release manifest: %v", err)
			return res, fmt.Errorf("%s", res.Reason)
		}
		if sha256Bytes(rmBytes) != strings.ToLower(man.ReleaseManifestSHA256) {
			res.Reason = "release manifest SHA-256 mismatch against golden manifest"
			return res, fmt.Errorf("%s", res.Reason)
		}
	}

	// Step 1: Verify SHA-256 of expected_loo.tsv against manifest.v1.json
	tsvPath := filepath.Join(opts.GoldenDir, "expected_loo.tsv")
	tsvBytes, err := os.ReadFile(tsvPath)
	if err != nil {
		res.Reason = fmt.Sprintf("missing expected_loo.tsv: %v", err)
		return res, fmt.Errorf("%s", res.Reason)
	}
	if sha256Bytes(tsvBytes) != strings.ToLower(man.ExpectedLOOSHA256) {
		res.Reason = fmt.Sprintf("golden expected_loo.tsv SHA-256 mismatch: got %s, want %s", sha256Bytes(tsvBytes), man.ExpectedLOOSHA256)
		return res, fmt.Errorf("%s", res.Reason)
	}

	// Parse expected_loo.tsv (detect header, duplicates, malformed rows)
	tsvLines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(tsvBytes), "\r\n", "\n"), "\n"), "\n")
	if len(tsvLines) < 2 || tsvLines[0] != "case\trow_sha256" {
		res.Reason = "invalid expected_loo.tsv header"
		return res, fmt.Errorf("%s", res.Reason)
	}
	want := make(map[string]string, len(tsvLines)-1)
	for _, line := range tsvLines[1:] {
		parts := strings.Split(line, "\t")
		if len(parts) != 2 || parts[0] == "" || len(parts[1]) != 64 {
			res.Reason = fmt.Sprintf("malformed expected_loo.tsv row: %q", line)
			return res, fmt.Errorf("%s", res.Reason)
		}
		if _, dup := want[parts[0]]; dup {
			res.Reason = fmt.Sprintf("duplicate case in expected_loo.tsv: %s", parts[0])
			return res, fmt.Errorf("%s", res.Reason)
		}
		want[parts[0]] = strings.ToLower(parts[1])
	}

	// Step 2: Load report JSON and verify exact row count (all rows, no missing/duplicates)
	reportBytes, err := os.ReadFile(opts.ReportPath)
	if err != nil {
		res.Reason = fmt.Sprintf("missing report JSON: %v", err)
		return res, fmt.Errorf("%s", res.Reason)
	}
	var rawReport struct {
		Schema    string            `json:"schema"`
		Status    string            `json:"status"`
		Baseline  json.RawMessage   `json:"baseline"`
		Scenarios []json.RawMessage `json:"scenarios"`
	}
	if err := json.Unmarshal(reportBytes, &rawReport); err != nil {
		res.Reason = fmt.Sprintf("invalid report JSON: %v", err)
		return res, fmt.Errorf("%s", res.Reason)
	}
	if rawReport.Schema != "v42-policy-shadow-materialized-v1" || rawReport.Status != "measured" {
		res.Reason = fmt.Sprintf("incomplete or unsuccessful report: schema=%q status=%q", rawReport.Schema, rawReport.Status)
		return res, fmt.Errorf("%s", res.Reason)
	}

	allRawRows := make([]json.RawMessage, 0, 1+len(rawReport.Scenarios))
	allRawRows = append(allRawRows, rawReport.Baseline)
	allRawRows = append(allRawRows, rawReport.Scenarios...)

	got := make(map[string]string, len(allRawRows))
	for _, rawRow := range allRawRows {
		var meta struct {
			Case   string `json:"case"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(rawRow, &meta); err != nil || meta.Case == "" {
			res.Reason = "invalid row object in report JSON"
			return res, fmt.Errorf("%s", res.Reason)
		}
		if meta.Status != "measured" && meta.Status != "retired" && meta.Status != "requires_builder_hook" {
			res.Reason = fmt.Sprintf("row %s has non-terminal status %q", meta.Case, meta.Status)
			return res, fmt.Errorf("%s", res.Reason)
		}
		if _, dup := got[meta.Case]; dup {
			res.Reason = fmt.Sprintf("duplicate case in report JSON: %s", meta.Case)
			return res, fmt.Errorf("%s", res.Reason)
		}
		canon, err := CanonicalJSONPython(rawRow)
		if err != nil {
			res.Reason = fmt.Sprintf("failed to canonicalize row %s: %v", meta.Case, err)
			return res, fmt.Errorf("%s", res.Reason)
		}
		got[meta.Case] = sha256Bytes(canon)
	}

	// Step 3: Compare row count & every canonical SHA-256 (report up to 20 mismatches)
	allKeys := make(map[string]bool, len(want)+len(got))
	for k := range want {
		allKeys[k] = true
	}
	for k := range got {
		allKeys[k] = true
	}
	sortedKeys := make([]string, 0, len(allKeys))
	for k := range allKeys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	var mismatched []string
	for _, k := range sortedKeys {
		w, wok := want[k]
		g, gok := got[k]
		if !wok || !gok || w != g {
			mismatched = append(mismatched, k)
		}
	}
	res.CheckedRows = len(want)
	if len(want) != len(got) || len(mismatched) > 0 {
		if len(mismatched) > 20 {
			res.MismatchedCases = mismatched[:20]
		} else {
			res.MismatchedCases = mismatched
		}
		res.Reason = fmt.Sprintf("golden LOO mismatch (want=%d got=%d diff=%d): %s", len(want), len(got), len(mismatched), strings.Join(res.MismatchedCases, ", "))
		return res, fmt.Errorf("%s", res.Reason)
	}

	// Step 4: Optional --compare-intervals bidirectional SymDiff
	if opts.CompareIntervals != "" {
		if opts.ActualIntervalsDir == "" {
			res.Reason = "--compare-intervals requires actual intervals directory (--out-dir)"
			return res, fmt.Errorf("%s", res.Reason)
		}
		comp, err := CompareIntervalDirs(opts.CompareIntervals, opts.ActualIntervalsDir)
		if comp != nil {
			res.ComparedFiles = comp.ComparedFiles
			res.IPv4RangesCompared = comp.IPv4RangesCompared
			res.IPv6RangesCompared = comp.IPv6RangesCompared
			res.SymDiffIPv4 = comp.SymDiffIPv4
			res.SymDiffIPv6 = comp.SymDiffIPv6
			res.IntervalMismatches = comp.Mismatches
		}
		if err != nil {
			res.Reason = err.Error()
			return res, err
		}
	}

	res.Status = "PASS"
	return res, nil
}

// RequiredIntervalFiles is the explicit list of interval/CIDR output files
// that must exist in both expected and actual replay directories.
var RequiredIntervalFiles = []string{
	"geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
	"geoip_RU_global_bgp_prefixes.txt",
	"geoip_RU_company_asn_bgp_prefixes.txt",
	"geoip_RU_company_asn_core_bgp_prefixes.txt",
	"geoip_RU_shared_infrastructure_bgp_prefixes.txt",
	"geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt",
	"geoip_RU_rir_registered_prefixes.txt",
	"geoip_RU_BY_KZ_rir_registered_prefixes.tsv",
	"geoip_RU_iana_non_global_prefixes.txt",
	"geoip_RU_iana_global_exceptions.txt",
	"geoip_RU_blocked_ip_exclusions.txt",
	"geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
	"geoip_RU_blocked_ipresolve_resolver_only.txt",
}

func loadIntervalSpaceFromFile(path string) (ipset.Space, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, err
	}
	var prefixes []netip.Prefix
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	regional := filepath.Base(path) == "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"
	if regional {
		if len(lines) == 0 || lines[0] != "country\tprefix\tregistry\tstatus" {
			return ipset.Space{}, fmt.Errorf("invalid regional RIR header")
		}
	}
	for i, raw := range lines {
		if regional && i == 0 {
			continue
		}
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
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
		token := fields[0]
		if regional {
			columns := strings.Split(line, "\t")
			if len(columns) != 4 || columns[0] == "" || columns[2] == "" || columns[3] == "" {
				return ipset.Space{}, fmt.Errorf("line %d: invalid regional RIR row", i+1)
			}
			token = columns[1]
		}
		if strings.Contains(token, "/") {
			p, err := netip.ParsePrefix(token)
			if err != nil || p != p.Masked() {
				return ipset.Space{}, fmt.Errorf("line %d: invalid or non-canonical CIDR %q", i+1, token)
			}
			prefixes = append(prefixes, p)
		} else if a, err := netip.ParseAddr(token); err == nil && a.Zone() == "" && !regional {
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		} else {
			return ipset.Space{}, fmt.Errorf("line %d: invalid address/prefix %q", i+1, token)
		}
	}
	return ipset.FromPrefixes(prefixes)
}

func samplePrefixes(list []netip.Prefix, limit int) []string {
	n := len(list)
	if n > limit {
		n = limit
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = list[i].String()
	}
	return out
}

func isUnaccountedIntervalFile(dir, name string) bool {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	if ext != ".txt" && ext != ".lst" && ext != ".cidr" {
		return false
	}
	if strings.HasSuffix(lower, "_asns.txt") ||
		strings.HasSuffix(lower, "_stats.txt") ||
		strings.HasSuffix(lower, "_manifest.txt") {
		return false
	}
	for _, kw := range []string{"prefix", "exclusion", "exception", "cidr", "blocked_ip", "interval"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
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
		token := fields[0]
		if _, err := netip.ParsePrefix(token); err == nil {
			return true
		}
		if _, err := netip.ParseAddr(token); err == nil {
			return true
		}
	}
	return false
}

// CompareIntervalDirs fails closed unless every file in RequiredIntervalFiles is present in
// both expectedDir and actualDir, no unaccounted interval files exist in only one directory,
// compared_files > 0, and bidirectional SymDiff is empty for both IPv4 and IPv6.
func CompareIntervalDirs(expectedDir, actualDir string) (*IntervalComparisonResult, error) {
	if expectedDir == "" || actualDir == "" {
		return nil, fmt.Errorf("expectedDir and actualDir are required")
	}
	expInfo, expErr := os.Stat(expectedDir)
	actInfo, actErr := os.Stat(actualDir)
	if expErr != nil || actErr != nil || !expInfo.IsDir() || !actInfo.IsDir() || os.SameFile(expInfo, actInfo) {
		return nil, fmt.Errorf("interval comparison requires distinct existing directories")
	}
	expEntries, err := os.ReadDir(expectedDir)
	if err != nil {
		return nil, fmt.Errorf("read expected dir %s: %w", expectedDir, err)
	}
	actEntries, err := os.ReadDir(actualDir)
	if err != nil {
		return nil, fmt.Errorf("read actual dir %s: %w", actualDir, err)
	}
	expFiles := make(map[string]bool, len(expEntries))
	for _, e := range expEntries {
		if e.Type().IsRegular() {
			expFiles[e.Name()] = true
		}
	}
	actFiles := make(map[string]bool, len(actEntries))
	for _, e := range actEntries {
		if e.Type().IsRegular() {
			actFiles[e.Name()] = true
		}
	}

	requiredSet := make(map[string]bool, len(RequiredIntervalFiles))
	for _, name := range RequiredIntervalFiles {
		requiredSet[name] = true
		inExp := expFiles[name]
		inAct := actFiles[name]
		if !inExp && !inAct {
			return nil, fmt.Errorf("required interval file %s missing in both directories", name)
		}
		if !inExp {
			return nil, fmt.Errorf("required interval file %s missing in expected directory", name)
		}
		if !inAct {
			return nil, fmt.Errorf("required interval file %s missing in actual directory", name)
		}
	}

	extraBoth := make([]string, 0)
	for name := range expFiles {
		if requiredSet[name] || !isUnaccountedIntervalFile(expectedDir, name) {
			continue
		}
		if !actFiles[name] {
			return nil, fmt.Errorf("unaccounted interval file %s present only in expected directory", name)
		}
		extraBoth = append(extraBoth, name)
	}
	for name := range actFiles {
		if requiredSet[name] || !isUnaccountedIntervalFile(actualDir, name) {
			continue
		}
		if !expFiles[name] {
			return nil, fmt.Errorf("unaccounted interval file %s present only in actual directory", name)
		}
		if !isUnaccountedIntervalFile(expectedDir, name) {
			extraBoth = append(extraBoth, name)
		}
	}
	sort.Strings(extraBoth)

	filesToCompare := make([]string, 0, len(RequiredIntervalFiles)+len(extraBoth))
	filesToCompare = append(filesToCompare, RequiredIntervalFiles...)
	filesToCompare = append(filesToCompare, extraBoth...)

	res := &IntervalComparisonResult{}
	for _, name := range filesToCompare {
		expPath := filepath.Join(expectedDir, name)
		actPath := filepath.Join(actualDir, name)
		expSp, err := loadIntervalSpaceFromFile(expPath)
		if err != nil {
			return res, fmt.Errorf("read expected %s: %w", name, err)
		}
		actSp, err := loadIntervalSpaceFromFile(actPath)
		if err != nil {
			return res, fmt.Errorf("read actual %s: %w", name, err)
		}
		res.ComparedFiles++
		if n := max(expSp.V4.Len(), actSp.V4.Len()); n > 0 {
			res.IPv4RangesCompared += n
		}
		if n := max(expSp.V6.Len(), actSp.V6.Len()); n > 0 {
			res.IPv6RangesCompared += n
		}
		extra, missing := actSp.Diff(expSp)
		if extra.IsEmpty() && missing.IsEmpty() {
			continue
		}
		ev4, mv4 := extra.V4.ToCIDRs(), missing.V4.ToCIDRs()
		ev6, mv6 := extra.V6.ToCIDRs(), missing.V6.ToCIDRs()
		res.SymDiffIPv4 += len(ev4) + len(mv4)
		res.SymDiffIPv6 += len(ev6) + len(mv6)
		res.Mismatches = append(res.Mismatches, IntervalMismatch{
			File:       name,
			ExtraV4:    samplePrefixes(ev4, 20),
			MissingV4:  samplePrefixes(mv4, 20),
			ExtraV6:    samplePrefixes(ev6, 20),
			MissingV6:  samplePrefixes(mv6, 20),
			ExtraV4Cnt: len(ev4),
			MissV4Cnt:  len(mv4),
			ExtraV6Cnt: len(ev6),
			MissV6Cnt:  len(mv6),
		})
	}
	if res.ComparedFiles == 0 || res.IPv4RangesCompared == 0 || res.IPv6RangesCompared == 0 {
		return res, fmt.Errorf("incomplete interval comparison: both address families must have coverage")
	}
	if len(res.Mismatches) > 0 {
		m := res.Mismatches[0]
		return res, fmt.Errorf(
			"interval SymDiff non-zero for %d file(s) (symdiff_ipv4=%d symdiff_ipv6=%d); first=%s extra_v4=%v missing_v4=%v extra_v6=%v missing_v6=%v",
			len(res.Mismatches), res.SymDiffIPv4, res.SymDiffIPv6,
			m.File, m.ExtraV4, m.MissingV4, m.ExtraV6, m.MissingV6,
		)
	}
	return res, nil
}

// ClientArtifactFiles is the exact 14-file sorted parity contract.
var ClientArtifactFiles = []string{
	"geoip_PRIVATE.srs",
	"geoip_PRIVATE.srs.sha256sum",
	"geoip_RU.dat",
	"geoip_RU.dat.sha256sum",
	"geoip_RU.mrs",
	"geoip_RU.mrs.sha256sum",
	"geoip_RU.srs",
	"geoip_RU.srs.sha256sum",
	"geoip_RU.txt",
	"geoip_RU.txt.sha256sum",
	"geoip_RU_v4.txt",
	"geoip_RU_v4.txt.sha256sum",
	"geoip_RU_v6.txt",
	"geoip_RU_v6.txt.sha256sum",
}

// VerifyArtifactsSHA256 verifies that shaPath is strictly LF-formatted, sorted by filename,
// binds every file it lists to the actual file bytes inside artifactsDir, and (when
// expectedDatSHA256 is non-empty) matches geoip_RU.dat against the golden manifest.
func VerifyArtifactsSHA256(shaPath, artifactsDir, expectedDatSHA256 string) (int, error) {
	raw, err := os.ReadFile(shaPath)
	if err != nil {
		return 0, fmt.Errorf("read artifacts.sha256: %w", err)
	}
	if bytes.Contains(raw, []byte("\r\n")) {
		return 0, fmt.Errorf("artifacts.sha256 contains CRLF line endings")
	}
	content := strings.TrimSuffix(string(raw), "\n")
	if content == "" {
		return 0, fmt.Errorf("artifacts.sha256 is empty")
	}
	lines := strings.Split(content, "\n")
	prevName := ""
	seen := make(map[string]string, len(lines))
	for i, line := range lines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || len(parts[0]) != 64 || parts[1] == "" {
			return 0, fmt.Errorf("artifacts.sha256 line %d: malformed entry %q", i+1, line)
		}
		want := strings.ToLower(parts[0])
		name := parts[1]
		if prevName != "" && name <= prevName {
			return 0, fmt.Errorf("artifacts.sha256 line %d: entries not strictly sorted (%q after %q)", i+1, name, prevName)
		}
		prevName = name
		if strings.Contains(name, "..") || strings.Contains(name, "\\") || filepath.IsAbs(name) {
			return 0, fmt.Errorf("artifacts.sha256 line %d: unsafe path %q", i+1, name)
		}
		target := filepath.Join(artifactsDir, filepath.FromSlash(name))
		data, err := os.ReadFile(target)
		if err != nil {
			return 0, fmt.Errorf("artifacts.sha256 line %d: missing file %s: %w", i+1, name, err)
		}
		got := sha256Bytes(data)
		if got != want || len(data) == 0 {
			return 0, fmt.Errorf("artifacts.sha256 mismatch or empty file for %s: got %s, want %s", name, got, want)
		}
		seen[name] = got
	}
	if len(seen) != len(emit.ClientArtifactFiles) {
		return len(seen), fmt.Errorf("artifacts.sha256 must contain exactly %d client files", len(emit.ClientArtifactFiles))
	}
	for _, name := range emit.ClientArtifactFiles {
		if _, ok := seen[name]; !ok {
			return len(seen), fmt.Errorf("artifacts.sha256 missing %s", name)
		}
		if strings.HasSuffix(name, ".sha256sum") {
			binaryName := strings.TrimSuffix(name, ".sha256sum")
			sidecar, err := os.ReadFile(filepath.Join(artifactsDir, name))
			if err != nil || string(sidecar) != seen[binaryName]+"  "+binaryName+"\n" {
				return len(seen), fmt.Errorf("invalid checksum sidecar %s", name)
			}
		}
	}
	if expectedDatSHA256 != "" {
		gotDat, ok := seen["geoip_RU.dat"]
		if !ok {
			return len(seen), fmt.Errorf("artifacts.sha256 missing geoip_RU.dat")
		}
		if gotDat != strings.ToLower(expectedDatSHA256) {
			return len(seen), fmt.Errorf("artifacts.sha256 geoip_RU.dat mismatch vs golden manifest: got %s, want %s", gotDat, expectedDatSHA256)
		}
	}
	return len(seen), nil
}

// VerifyBuildManifest verifies build-manifest.json (v42-build-manifest-v1), all
// self_checks == true, artifact SHA-256s against artifactsDir, and (when reportPath
// is non-empty) all 13 stage BinaryDigests against loo-report.json baseline.stages.
func VerifyBuildManifest(manifestPath, artifactsDir, reportPath string) (int, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return 0, fmt.Errorf("read build-manifest.json: %w", err)
	}
	if bytes.Contains(raw, []byte("\r\n")) {
		return 0, fmt.Errorf("build-manifest.json contains CRLF line endings")
	}
	var doc struct {
		Schema          string                 `json:"schema"`
		SelfChecks      policy.BuildSelfChecks `json:"self_checks"`
		ArtifactsSHA256 string                 `json:"artifacts_sha256"`
		Artifacts       map[string]struct {
			Bytes  int    `json:"bytes"`
			SHA256 string `json:"sha256"`
		} `json:"artifacts"`
		Stages map[string]struct {
			IntervalSHA256 string `json:"interval_sha256"`
		} `json:"stages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("parse build-manifest.json: %w", err)
	}
	if doc.Schema != "v42-build-manifest-v1" {
		return 0, fmt.Errorf("unsupported build-manifest schema %q", doc.Schema)
	}
	checks := doc.SelfChecks
	if !checks.AllPassed || !checks.MandatoryNonEmpty || !checks.CoreCorporateNonEmpty ||
		!checks.PrivateNonEmptyBothFam || !checks.FinalRUNonEmptyBothFam ||
		!checks.FinalDisjointPrivate || !checks.FinalDisjointHardBlocks ||
		!checks.FinalDisjointMandatory || !checks.FinalDisjointAdmission || !checks.StageDigestsMatchSummary {
		return 0, fmt.Errorf("build-manifest missing or failed self-check")
	}
	shaPath := filepath.Join(artifactsDir, "artifacts.sha256")
	shaRaw, err := os.ReadFile(shaPath)
	if err != nil || sha256Bytes(shaRaw) != doc.ArtifactsSHA256 {
		return 0, fmt.Errorf("build-manifest artifacts.sha256 binding mismatch")
	}
	if _, err := VerifyArtifactsSHA256(shaPath, artifactsDir, ""); err != nil {
		return 0, err
	}
	if len(doc.Artifacts) != len(emit.ClientArtifactFiles) {
		return 0, fmt.Errorf("build-manifest incomplete client artifact inventory")
	}
	for _, name := range emit.ClientArtifactFiles {
		spec, ok := doc.Artifacts[name]
		if !ok || spec.Bytes <= 0 {
			return 0, fmt.Errorf("build-manifest missing or empty artifact %s", name)
		}
		target := filepath.Join(artifactsDir, filepath.FromSlash(name))
		data, err := os.ReadFile(target)
		if err != nil {
			return 0, fmt.Errorf("build-manifest missing artifact %s: %w", name, err)
		}
		if len(data) != spec.Bytes || sha256Bytes(data) != strings.ToLower(spec.SHA256) {
			return 0, fmt.Errorf("build-manifest artifact mismatch for %s", name)
		}
	}
	stageNames := policy.StageNames()
	if len(doc.Stages) != len(stageNames) {
		return 0, fmt.Errorf("build-manifest incomplete policy stage inventory")
	}
	for _, name := range stageNames {
		stage, ok := doc.Stages[name]
		digest, err := hex.DecodeString(stage.IntervalSHA256)
		if !ok || err != nil || len(digest) != sha256.Size {
			return 0, fmt.Errorf("build-manifest missing or invalid stage %s", name)
		}
	}
	checkedStages := 0
	if reportPath != "" {
		repRaw, err := os.ReadFile(reportPath)
		if err != nil {
			return 0, fmt.Errorf("read loo report for build-manifest check: %w", err)
		}
		var rep struct {
			Baseline struct {
				Stages map[string]struct {
					IntervalSHA256 string `json:"interval_sha256"`
				} `json:"stages"`
			} `json:"baseline"`
		}
		if err := json.Unmarshal(repRaw, &rep); err != nil {
			return 0, fmt.Errorf("parse loo report: %w", err)
		}
		if len(rep.Baseline.Stages) != len(stageNames) {
			return 0, fmt.Errorf("loo report incomplete baseline.stages")
		}
		for _, sname := range stageNames {
			want, ok := rep.Baseline.Stages[sname]
			got := doc.Stages[sname]
			if !ok {
				return checkedStages, fmt.Errorf("loo report missing stage %s", sname)
			}
			if strings.ToLower(got.IntervalSHA256) != strings.ToLower(want.IntervalSHA256) {
				return checkedStages, fmt.Errorf("build-manifest stage %s digest mismatch: got %s, want %s", sname, got.IntervalSHA256, want.IntervalSHA256)
			}
			checkedStages++
		}
	} else {
		checkedStages = len(doc.Stages)
	}
	return checkedStages, nil
}
