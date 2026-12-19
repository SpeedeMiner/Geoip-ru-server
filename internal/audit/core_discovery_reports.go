package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/upstream"
	"google.golang.org/protobuf/proto"
)

const (
	CoreReportSchema      = "v42-core-report-v1"
	DiscoveryReportSchema = "v42-discovery-report-v1"
)

var (
	coreRawFiles = map[string]string{
		"iana-global-exceptions": "geoip_RU_iana_global_exceptions.txt",
		"iana-non-global":        "geoip_RU_iana_non_global_prefixes.txt",
		"loyalsoldier-private":   "loyalsoldier-private.dat",
	}
	coreCategories = map[string]string{
		"iana-global-exceptions": "text",
		"iana-non-global":        "text",
		"loyalsoldier-private":   "PRIVATE",
	}
	discoveryRequiredDAT = map[string][]string{
		"hydra-geoip.dat":     {"RU"},
		"loyalsoldier-by.dat": {"BY"},
		"loyalsoldier-ru.dat": {"RU"},
		"v2fly-geoip.dat":     {"RU", "PRIVATE"},
	}
	discoveryFiles = map[string]bool{
		"hydra-geoip.dat":           true,
		"loyalsoldier-by.dat":       true,
		"loyalsoldier-ru.dat":       true,
		"v2fly-geoip.dat":           true,
		"v2fly-geoip.dat.sha256sum": true,
		"w1zardz-ru-ipv4.txt":       true,
	}
	reportHex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reportUintRe  = regexp.MustCompile(`^[0-9]+$`)
)

// FamilyStats records CIDR count and total address count for one address family.
type FamilyStats struct {
	CIDRs     int    `json:"cidrs"`
	Addresses string `json:"addresses"`
}

// DualFamilyStats records IPv4 and IPv6 stats separately.
type DualFamilyStats struct {
	IPv4 FamilyStats `json:"ipv4"`
	IPv6 FamilyStats `json:"ipv6"`
}

// CoreSourceReport records reconciled metrics for one Core normalized source.
type CoreSourceReport struct {
	SourceID         string          `json:"source_id"`
	Category         string          `json:"category"`
	RawFilename      string          `json:"raw_filename"`
	InputSHA256      string          `json:"input_sha256"`
	InputBytes       int64           `json:"input_bytes"`
	NormalizedSHA256 string          `json:"normalized_sha256"`
	NormalizedBytes  int64           `json:"normalized_bytes"`
	Skipped          int             `json:"skipped"`
	Invalid          int             `json:"invalid"`
	MinBits32        int             `json:"min_bits_32"`
	MinBits128       int             `json:"min_bits_128"`
	Before           DualFamilyStats `json:"before"`
	After            DualFamilyStats `json:"after"`
}

// CoreRecordTotals sums per-source Core metrics without conflating them with union coverage.
type CoreRecordTotals struct {
	Sources         int             `json:"sources"`
	Categories      int             `json:"categories"`
	InputBytes      int64           `json:"input_bytes"`
	NormalizedBytes int64           `json:"normalized_bytes"`
	Skipped         int             `json:"skipped"`
	Invalid         int             `json:"invalid"`
	Before          DualFamilyStats `json:"before"`
	After           DualFamilyStats `json:"after"`
}

// CorePrivateReport records the reconciled final PRIVATE set after IANA carve-outs.
type CorePrivateReport struct {
	SourceID         string          `json:"source_id"`
	RawCategory      string          `json:"raw_category"`
	Path             string          `json:"path"`
	NormalizedSHA256 string          `json:"normalized_sha256"`
	NormalizedBytes  int64           `json:"normalized_bytes"`
	Before           DualFamilyStats `json:"before"`
	After            DualFamilyStats `json:"after"`
}

// CoreReport is the standalone diagnostic reconciliation report for v42-core-v1.
type CoreReport struct {
	SchemaVersion      string             `json:"schema_version"`
	SourceProfile      string             `json:"source_profile"`
	Sources            []CoreSourceReport `json:"sources"`
	SourceRecordTotals CoreRecordTotals   `json:"source_record_totals"`
	Private            CorePrivateReport  `json:"private"`
}

// DiscoverySourceReport records typed availability, identity and category stats for one Discovery source.
type DiscoverySourceReport struct {
	Availability string                     `json:"availability"`
	SHA256       *string                    `json:"sha256"`
	Bytes        *int64                     `json:"bytes"`
	URL          string                     `json:"url"`
	Categories   map[string]DualFamilyStats `json:"categories"`
}

// DiscoveryReport is the standalone diagnostic report for discovery-v42 inputs.
type DiscoveryReport struct {
	SchemaVersion string                           `json:"schema_version"`
	SourceProfile string                           `json:"source_profile"`
	Sources       map[string]DiscoverySourceReport `json:"sources"`
}

type coreManifestDoc struct {
	SchemaVersion string `json:"schema_version"`
	SourceProfile string `json:"source_profile"`
	Inputs        []struct {
		SourceID    string `json:"source_id"`
		RawFilename string `json:"raw_filename"`
		RawBytes    int64  `json:"raw_bytes"`
		InputSHA256 string `json:"input_sha256"`
		Status      string `json:"status"`
		Skipped     int    `json:"skipped"`
		Invalid     int    `json:"invalid"`
	} `json:"inputs"`
	Sets []struct {
		SourceID         string          `json:"source_id"`
		RawCategory      string          `json:"raw_category"`
		Path             string          `json:"path"`
		NormalizedSHA256 string          `json:"normalized_sha256"`
		NormalizedBytes  int64           `json:"normalized_bytes"`
		MinBits32        int             `json:"min_bits_32"`
		MinBits128       int             `json:"min_bits_128"`
		Before           DualFamilyStats `json:"before"`
		After            DualFamilyStats `json:"after"`
	} `json:"sets"`
}

func integrityErr(format string, args ...any) error {
	return &replay.ExitCodeError{Code: 2, Err: fmt.Errorf(format, args...)}
}

func computeDualStats(prefixes []netip.Prefix) DualFamilyStats {
	v4Count, v6Count := 0, 0
	v4Addrs, v6Addrs := new(big.Int), new(big.Int)
	one := big.NewInt(1)
	tmp := new(big.Int)
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4Count++
			tmp.Lsh(one, uint(32-p.Bits()))
			v4Addrs.Add(v4Addrs, tmp)
		} else {
			v6Count++
			tmp.Lsh(one, uint(128-p.Bits()))
			v6Addrs.Add(v6Addrs, tmp)
		}
	}
	return DualFamilyStats{
		IPv4: FamilyStats{CIDRs: v4Count, Addresses: v4Addrs.String()},
		IPv6: FamilyStats{CIDRs: v6Count, Addresses: v6Addrs.String()},
	}
}

func minBitsForFamily(prefixes []netip.Prefix, familyBits int) int {
	minBits := familyBits + 1
	for _, p := range prefixes {
		if p.Addr().BitLen() == familyBits && p.Bits() < minBits {
			minBits = p.Bits()
		}
	}
	return minBits
}

func readGzipPrefixes(path string) ([]netip.Prefix, string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "", 0, integrityErr("missing or non-regular normalized set %s", filepath.Base(path))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", 0, integrityErr("read normalized set %s: %v", filepath.Base(path), err)
	}
	sum := sha256.Sum256(raw)
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, "", 0, integrityErr("invalid gzip normalized set %s: %v", filepath.Base(path), err)
	}
	defer gz.Close()
	var prefixes []netip.Prefix
	sc := bufio.NewScanner(gz)
	sc.Buffer(nil, 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		p, err := bgpindex.ParseStrictPrefix(line)
		if err != nil || p.Bits() == 0 {
			return nil, "", 0, integrityErr("invalid prefix %q in %s", line, filepath.Base(path))
		}
		prefixes = append(prefixes, p)
	}
	if err := sc.Err(); err != nil {
		return nil, "", 0, integrityErr("scan normalized set %s: %v", filepath.Base(path), err)
	}
	return prefixes, hex.EncodeToString(sum[:]), int64(len(raw)), nil
}

func parseStrictDATCategories(data []byte, required []string) (map[string][]netip.Prefix, error) {
	if len(data) == 0 {
		return nil, integrityErr("empty GeoIP DAT")
	}
	if bytes.HasPrefix(data, []byte("# Optional source unavailable during this build: ")) {
		return nil, integrityErr("placeholder file is not a valid GeoIP DAT")
	}
	list := new(router.GeoIPList)
	if err := proto.Unmarshal(data, list); err != nil {
		return nil, integrityErr("invalid GeoIP DAT protobuf: %v", err)
	}
	if len(list.Entry) == 0 {
		return nil, integrityErr("GeoIP DAT contains no categories")
	}
	out := make(map[string][]netip.Prefix, len(list.Entry))
	for _, entry := range list.Entry {
		if entry.InverseMatch {
			return nil, integrityErr("GeoIP DAT contains inverse_match category %q", entry.CountryCode)
		}
		cat := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		if cat == "" {
			return nil, integrityErr("GeoIP DAT contains empty category code")
		}
		if _, dup := out[cat]; dup {
			return nil, integrityErr("GeoIP DAT contains duplicate category %q", cat)
		}
		prefixes := make([]netip.Prefix, 0, len(entry.Cidr))
		for _, c := range entry.Cidr {
			addr, ok := netip.AddrFromSlice(c.Ip)
			if !ok {
				return nil, integrityErr("GeoIP DAT category %q contains invalid IP bytes", cat)
			}
			bits := int(c.Prefix)
			if bits <= 0 || bits > addr.BitLen() {
				return nil, integrityErr("GeoIP DAT category %q contains invalid or default prefix length %d", cat, bits)
			}
			p := netip.PrefixFrom(addr, bits)
			if p != p.Masked() {
				return nil, integrityErr("GeoIP DAT category %q contains non-canonical prefix %s", cat, p)
			}
			prefixes = append(prefixes, p)
		}
		out[cat] = prefixes
	}
	for _, req := range required {
		if len(out[req]) == 0 {
			return nil, integrityErr("GeoIP DAT missing or empty required category %q", req)
		}
	}
	return out, nil
}

func parseStrictCoreTextFile(path string) ([]netip.Prefix, int, string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, "", 0, integrityErr("missing or non-regular Core raw file %s", filepath.Base(path))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, "", 0, integrityErr("read Core raw file %s: %v", filepath.Base(path), err)
	}
	sum := sha256.Sum256(raw)
	content := strings.TrimPrefix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\ufeff")
	var prefixes []netip.Prefix
	skipped := 0
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			skipped++
			continue
		}
		p, err := bgpindex.ParseStrictPrefix(trimmed)
		if err != nil || p.Bits() == 0 {
			return nil, 0, "", 0, integrityErr("invalid Core IANA CIDR %q in %s", trimmed, filepath.Base(path))
		}
		prefixes = append(prefixes, p)
	}
	// Match bufio.Scanner line count: trailing newline does not produce an extra empty line.
	if strings.HasSuffix(content, "\n") && skipped > 0 {
		skipped--
	}
	if len(prefixes) == 0 {
		return nil, 0, "", 0, integrityErr("empty Core IANA file %s", filepath.Base(path))
	}
	return prefixes, skipped, hex.EncodeToString(sum[:]), int64(len(raw)), nil
}

// BuildCoreReport independently reconciles a v42-core-v1 normalized directory
// against its isolated Core raw directory. Diagnostic-only; never used
// by production admission, HOLD, or publication.
func BuildCoreReport(normDir, rawDir string) (*CoreReport, error) {
	if normDir == "" || rawDir == "" {
		return nil, integrityErr("Core report requires both normalized and isolated raw directories")
	}
	if _, err := replay.ReadDiagnosticNormalized(normDir, rawDir); err != nil {
		return nil, err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(normDir, "manifest.json"))
	if err != nil {
		return nil, integrityErr("read Core manifest: %v", err)
	}
	var manifest coreManifestDoc
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, integrityErr("parse Core manifest: %v", err)
	}
	if (manifest.SchemaVersion != "v42-core-v1" && manifest.SchemaVersion != "v42-core-v2") || manifest.SourceProfile != upstream.CoreProfile {
		return nil, integrityErr("unexpected Core manifest schema %q / profile %q", manifest.SchemaVersion, manifest.SourceProfile)
	}
	if (manifest.SchemaVersion == "v42-core-v1" && len(manifest.Inputs) != 3) || (manifest.SchemaVersion == "v42-core-v2" && len(manifest.Inputs) != 2) || len(manifest.Sets) != len(manifest.Inputs)+1 {
		return nil, integrityErr("unexpected Core manifest inventory counts (inputs=%d, sets=%d)", len(manifest.Inputs), len(manifest.Sets))
	}

	inputByID := make(map[string]int, len(manifest.Inputs))
	for i, inp := range manifest.Inputs {
		if _, dup := inputByID[inp.SourceID]; dup {
			return nil, integrityErr("duplicate Core input %q", inp.SourceID)
		}
		inputByID[inp.SourceID] = i
	}
	type setKey struct{ id, cat string }
	setByKey := make(map[setKey]int, len(manifest.Sets))
	for i, s := range manifest.Sets {
		k := setKey{s.SourceID, s.RawCategory}
		if _, dup := setByKey[k]; dup {
			return nil, integrityErr("duplicate Core set %q/%q", s.SourceID, s.RawCategory)
		}
		setByKey[k] = i
	}

	sourceIDs := []string{"iana-global-exceptions", "iana-non-global"}
	if _, historical := inputByID["loyalsoldier-private"]; historical {
		sourceIDs = append(sourceIDs, "loyalsoldier-private")
	}
	rawSets := make(map[string][]netip.Prefix, 3)
	var countsBuf, auditBuf strings.Builder
	countsBuf.WriteString("source_id\tcategories\tcidrs\tskipped\tinvalid\n")
	auditBuf.WriteString("source_id\traw_category_json\tbefore\tafter\n")

	rows := make([]CoreSourceReport, 0, 3)
	var totals CoreRecordTotals
	beforeV4Addrs, beforeV6Addrs := new(big.Int), new(big.Int)
	afterV4Addrs, afterV6Addrs := new(big.Int), new(big.Int)

	for _, id := range sourceIDs {
		filename := coreRawFiles[id]
		cat := coreCategories[id]
		inIdx, okIn := inputByID[id]
		setIdx, okSet := setByKey[setKey{id, cat}]
		if !okIn || !okSet {
			return nil, integrityErr("missing Core manifest entry for %s", id)
		}
		inp := manifest.Inputs[inIdx]
		setRow := manifest.Sets[setIdx]
		if inp.Status != "ok" || inp.Invalid != 0 || inp.RawFilename != filename {
			return nil, integrityErr("invalid Core manifest input metadata for %s", id)
		}

		var rawPrefixes []netip.Prefix
		var skipped int
		var inputSHA string
		var inputBytes int64

		rawPath := filepath.Join(rawDir, filename)
		if id == "loyalsoldier-private" {
			info, err := os.Lstat(rawPath)
			if err != nil || !info.Mode().IsRegular() {
				return nil, integrityErr("missing or non-regular Core raw file %s", filename)
			}
			data, err := os.ReadFile(rawPath)
			if err != nil {
				return nil, integrityErr("read Core raw file %s: %v", filename, err)
			}
			sum := sha256.Sum256(data)
			inputSHA = hex.EncodeToString(sum[:])
			inputBytes = int64(len(data))
			cats, err := parseStrictDATCategories(data, []string{"PRIVATE"})
			if err != nil {
				return nil, err
			}
			if len(cats) != 1 {
				return nil, integrityErr("unexpected extra categories in Core %s", filename)
			}
			rawPrefixes = cats["PRIVATE"]
		} else {
			var err error
			rawPrefixes, skipped, inputSHA, inputBytes, err = parseStrictCoreTextFile(rawPath)
			if err != nil {
				return nil, err
			}
		}
		if inp.InputSHA256 != inputSHA || inp.RawBytes != inputBytes || inp.Skipped != skipped {
			return nil, integrityErr("Core raw metadata mismatch for %s", id)
		}
		rawSets[id] = rawPrefixes

		expectedSpace, err := ipset.FromPrefixes(rawPrefixes)
		if err != nil {
			return nil, integrityErr("build canonical space for %s: %v", id, err)
		}
		expectedCIDRs := expectedSpace.ToCIDRs()

		normPrefixes, normSHA, normBytes, err := readGzipPrefixes(filepath.Join(normDir, filepath.FromSlash(setRow.Path)))
		if err != nil {
			return nil, err
		}
		actualSpace, err := ipset.FromPrefixes(normPrefixes)
		if err != nil {
			return nil, integrityErr("parse normalized space for %s: %v", id, err)
		}
		if !actualSpace.Equal(expectedSpace) || len(normPrefixes) != len(expectedCIDRs) {
			return nil, integrityErr("Core raw/normalized interval reconciliation failed for %s", id)
		}
		beforeStats := computeDualStats(rawPrefixes)
		afterStats := computeDualStats(expectedCIDRs)
		min32 := minBitsForFamily(rawPrefixes, 32)
		min128 := minBitsForFamily(rawPrefixes, 128)
		if setRow.NormalizedSHA256 != normSHA || setRow.NormalizedBytes != normBytes ||
			setRow.Before != beforeStats || setRow.After != afterStats ||
			setRow.MinBits32 != min32 || setRow.MinBits128 != min128 {
			return nil, integrityErr("Core normalized metrics reconciliation failed for %s", id)
		}

		fmt.Fprintf(&countsBuf, "%s\t1\t%d\t%d\t0\n", id, len(rawPrefixes), skipped)
		catJSON, _ := json.Marshal(cat)
		fmt.Fprintf(&auditBuf, "%s\t%s\t%d\t%d\n", id, catJSON, len(rawPrefixes), len(expectedCIDRs))

		rows = append(rows, CoreSourceReport{
			SourceID:         id,
			Category:         cat,
			RawFilename:      filename,
			InputSHA256:      inputSHA,
			InputBytes:       inputBytes,
			NormalizedSHA256: normSHA,
			NormalizedBytes:  normBytes,
			Skipped:          skipped,
			Invalid:          0,
			MinBits32:        min32,
			MinBits128:       min128,
			Before:           beforeStats,
			After:            afterStats,
		})

		totals.Sources++
		totals.Categories++
		totals.InputBytes += inputBytes
		totals.NormalizedBytes += normBytes
		totals.Skipped += skipped
		totals.Before.IPv4.CIDRs += beforeStats.IPv4.CIDRs
		totals.Before.IPv6.CIDRs += beforeStats.IPv6.CIDRs
		totals.After.IPv4.CIDRs += afterStats.IPv4.CIDRs
		totals.After.IPv6.CIDRs += afterStats.IPv6.CIDRs
		addDecimal(beforeV4Addrs, beforeStats.IPv4.Addresses)
		addDecimal(beforeV6Addrs, beforeStats.IPv6.Addresses)
		addDecimal(afterV4Addrs, afterStats.IPv4.Addresses)
		addDecimal(afterV6Addrs, afterStats.IPv6.Addresses)
	}
	totals.Before.IPv4.Addresses = beforeV4Addrs.String()
	totals.Before.IPv6.Addresses = beforeV6Addrs.String()
	totals.After.IPv4.Addresses = afterV4Addrs.String()
	totals.After.IPv6.Addresses = afterV6Addrs.String()

	for name, want := range map[string]string{
		"source-counts.tsv":  countsBuf.String(),
		"category-audit.tsv": auditBuf.String(),
	} {
		p := filepath.Join(normDir, name)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() {
			return nil, integrityErr("missing or non-regular Core audit table %s", name)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			return nil, integrityErr("inconsistent Core audit table %s", name)
		}
	}

	// Independently reconcile final PRIVATE using ipset (independent of bgpindex trie).
	var builtIn []netip.Prefix
	for _, raw := range bgpindex.BuiltInPrivatePrefixes() {
		if manifest.SchemaVersion == "v42-core-v1" && raw == "192.88.99.0/24" {
			continue
		}
		p, err := bgpindex.ParseStrictPrefix(raw)
		if err != nil {
			return nil, integrityErr("invalid built-in private prefix %q: %v", raw, err)
		}
		builtIn = append(builtIn, p)
	}
	privateRaw := make([]netip.Prefix, 0, len(builtIn)+len(rawSets["iana-non-global"])+len(rawSets["loyalsoldier-private"]))
	privateRaw = append(privateRaw, builtIn...)
	privateRaw = append(privateRaw, rawSets["iana-non-global"]...)
	privateRaw = append(privateRaw, rawSets["loyalsoldier-private"]...)

	privUnion, err := ipset.FromPrefixes(privateRaw)
	if err != nil {
		return nil, integrityErr("build PRIVATE union: %v", err)
	}
	excSpace, err := ipset.FromPrefixes(rawSets["iana-global-exceptions"])
	if err != nil {
		return nil, integrityErr("build IANA exceptions space: %v", err)
	}
	expectedPrivate := privUnion.Subtract(excSpace)
	if expectedPrivate.V4.IsEmpty() || expectedPrivate.V6.IsEmpty() {
		return nil, integrityErr("incomplete expected Core PRIVATE coverage")
	}

	privIdx, okPriv := setByKey[setKey{"private", "PRIVATE"}]
	if !okPriv {
		return nil, integrityErr("missing PRIVATE set in Core manifest")
	}
	privRow := manifest.Sets[privIdx]
	actualPrivPrefixes, privSHA, privBytes, err := readGzipPrefixes(filepath.Join(normDir, filepath.FromSlash(privRow.Path)))
	if err != nil {
		return nil, err
	}
	actualPrivate, err := ipset.FromPrefixes(actualPrivPrefixes)
	if err != nil {
		return nil, integrityErr("parse normalized PRIVATE set: %v", err)
	}
	if !actualPrivate.Equal(expectedPrivate) {
		return nil, integrityErr("Core PRIVATE interval reconciliation failed")
	}
	privBefore := computeDualStats(privateRaw)
	privAfter := computeDualStats(expectedPrivate.ToCIDRs())
	if privRow.Path != "private.cidr.gz" || privRow.NormalizedSHA256 != privSHA ||
		privRow.NormalizedBytes != privBytes || privRow.Before != privBefore || privRow.After != privAfter {
		return nil, integrityErr("Core PRIVATE manifest metrics mismatch")
	}

	return &CoreReport{
		SchemaVersion:      CoreReportSchema,
		SourceProfile:      upstream.CoreProfile,
		Sources:            rows,
		SourceRecordTotals: totals,
		Private: CorePrivateReport{
			SourceID:         privRow.SourceID,
			RawCategory:      privRow.RawCategory,
			Path:             privRow.Path,
			NormalizedSHA256: privSHA,
			NormalizedBytes:  privBytes,
			Before:           privBefore,
			After:            privAfter,
		},
	}, nil
}

func addDecimal(dst *big.Int, dec string) {
	v, ok := new(big.Int).SetString(dec, 10)
	if ok {
		dst.Add(dst, v)
	}
}

// BuildDiscoveryReport validates an isolated discovery-v42 inventory and its
// provenance TSV. Missing or unavailable Discovery sources are typed as
// "unavailable" with no files on disk; fictitious empty DATs or downloaded
// placeholders are rejected. Never participates in admission or HOLD.
func BuildDiscoveryReport(rawDir, provenancePath string) (*DiscoveryReport, error) {
	if rawDir == "" || provenancePath == "" {
		return nil, integrityErr("Discovery report requires raw directory and provenance path")
	}
	provInfo, err := os.Lstat(provenancePath)
	if err != nil || !provInfo.Mode().IsRegular() {
		return nil, integrityErr("missing or non-regular Discovery provenance %s", provenancePath)
	}
	provRaw, err := os.ReadFile(provenancePath)
	if err != nil {
		return nil, integrityErr("read Discovery provenance: %v", err)
	}
	content := strings.TrimPrefix(strings.ReplaceAll(string(provRaw), "\r\n", "\n"), "\ufeff")
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	if len(lines) == 0 || lines[0] != "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS" {
		return nil, integrityErr("unexpected Discovery provenance schema")
	}

	rows := make(map[string]DiscoverySourceReport, len(discoveryFiles))
	for i, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			return nil, integrityErr("malformed Discovery provenance line %d", i+2)
		}
		source, name, fetchURL, shaStr, bytesStr, status := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]
		if !discoveryFiles[name] || source != "ROLLING "+name || !strings.HasPrefix(fetchURL, "https://") {
			return nil, integrityErr("invalid Discovery provenance entry %q", name)
		}
		if _, dup := rows[name]; dup {
			return nil, integrityErr("duplicate Discovery provenance entry %q", name)
		}
		target := filepath.Join(rawDir, name)
		if status == upstream.DiscoveryUnavailableStatus {
			if bytesStr != "0" || shaStr != "-" {
				return nil, integrityErr("unavailable Discovery source %s must have bytes=0 and sha256=-", name)
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				return nil, integrityErr("unavailable Discovery source %s must not exist on disk", name)
			}
			rows[name] = DiscoverySourceReport{
				Availability: "unavailable",
				SHA256:       nil,
				Bytes:        nil,
				URL:          fetchURL,
				Categories:   nil,
			}
			continue
		}
		if status != "downloaded" || !reportHex64Re.MatchString(shaStr) || !reportUintRe.MatchString(bytesStr) {
			return nil, integrityErr("invalid Discovery source status or identity for %s", name)
		}
		wantBytes, err := strconv.ParseInt(bytesStr, 10, 64)
		if err != nil || wantBytes <= 0 || wantBytes > upstream.AssetCap {
			return nil, integrityErr("invalid Discovery byte size for %s", name)
		}
		info, err := os.Lstat(target)
		if err != nil || !info.Mode().IsRegular() || info.Size() != wantBytes {
			return nil, integrityErr("Discovery file missing, non-regular or size mismatch: %s", name)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			return nil, integrityErr("read Discovery file %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		gotSHA := hex.EncodeToString(sum[:])
		if int64(len(data)) != wantBytes || gotSHA != shaStr {
			return nil, integrityErr("Discovery SHA-256 mismatch for %s", name)
		}

		categories := map[string]DualFamilyStats{}
		if reqCats, isDAT := discoveryRequiredDAT[name]; isDAT {
			cats, err := parseStrictDATCategories(data, reqCats)
			if err != nil {
				return nil, fmt.Errorf("Discovery DAT %s: %w", name, err)
			}
			for cat, prefixes := range cats {
				sp, err := ipset.FromPrefixes(prefixes)
				if err != nil {
					return nil, integrityErr("Discovery DAT %s category %s: %v", name, cat, err)
				}
				categories[cat] = computeDualStats(sp.ToCIDRs())
			}
		} else if name == "w1zardz-ru-ipv4.txt" {
			if _, _, err := upstream.ValidateTextPrefixFeed(name, data); err != nil {
				return nil, integrityErr("Discovery text feed %s: %v", name, err)
			}
			var prefixes []netip.Prefix
			text := strings.TrimPrefix(strings.ReplaceAll(string(data), "\r\n", "\n"), "\ufeff")
			for _, rawLine := range strings.Split(text, "\n") {
				token := rawLine
				if idx := strings.IndexByte(token, '#'); idx >= 0 {
					token = token[:idx]
				}
				token = strings.TrimSpace(token)
				if token == "" {
					continue
				}
				p, err := bgpindex.ParseStrictPrefix(token)
				if err != nil {
					return nil, integrityErr("Discovery text feed %s: %v", name, err)
				}
				prefixes = append(prefixes, p)
			}
			sp, err := ipset.FromPrefixes(prefixes)
			if err != nil {
				return nil, integrityErr("Discovery text feed %s: %v", name, err)
			}
			categories["text"] = computeDualStats(sp.ToCIDRs())
		}

		shaCopy := gotSHA
		bytesCopy := int64(len(data))
		rows[name] = DiscoverySourceReport{
			Availability: "available",
			SHA256:       &shaCopy,
			Bytes:        &bytesCopy,
			URL:          fetchURL,
			Categories:   categories,
		}
	}

	if len(rows) != len(discoveryFiles) {
		var missing []string
		for name := range discoveryFiles {
			if _, ok := rows[name]; !ok {
				missing = append(missing, name)
			}
		}
		sort.Strings(missing)
		return nil, integrityErr("incomplete Discovery provenance, missing: %s", strings.Join(missing, ", "))
	}

	dat := rows["v2fly-geoip.dat"]
	checksum := rows["v2fly-geoip.dat.sha256sum"]
	if dat.Availability != checksum.Availability {
		return nil, integrityErr("partial Discovery v2fly pair")
	}
	if dat.Availability == "available" {
		sidecarRaw, err := os.ReadFile(filepath.Join(rawDir, "v2fly-geoip.dat.sha256sum"))
		if err != nil {
			return nil, integrityErr("read Discovery v2fly checksum sidecar: %v", err)
		}
		fields := strings.Fields(string(sidecarRaw))
		if len(fields) != 2 || fields[0] != *dat.SHA256 || (fields[1] != "geoip.dat" && fields[1] != "*geoip.dat") ||
			!strings.HasSuffix(dat.URL, "/geoip.dat") || checksum.URL != dat.URL+".sha256sum" {
			return nil, integrityErr("Discovery v2fly pair mismatch")
		}
	}

	return &DiscoveryReport{
		SchemaVersion: DiscoveryReportSchema,
		SourceProfile: upstream.DiscoveryProfile,
		Sources:       rows,
	}, nil
}
