package replay

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BundleScope selects which provenance member set a bundle covers.
type BundleScope string

const (
	BundleScopeRegistry       BundleScope = "registry"
	BundleScopeUpstream       BundleScope = "upstream"
	BundleScopeBlock          BundleScope = "block"
	BundleScopeCoreBlock      BundleScope = "core-block"
	BundleScopeCoreUpstream   BundleScope = "core-upstream"
	BundleScopeNativeUpstream BundleScope = "native-upstream"
)

const (
	BundleManifestName    = "registry-inputs.json"
	MaxBundleMemberBytes  = 32 << 20
	MaxBundlePayloadBytes = 128 << 20
	MaxProvenanceBytes    = 1 << 20
	tarRecordSize         = 10240
)

var (
	RegistryBundleMembers = []string{
		"delegated-afrinic-latest",
		"delegated-apnic-latest",
		"delegated-arin-extended-latest",
		"delegated-lacnic-latest",
		"delegated-ripencc-latest",
		"iana-ipv4-special-registry.csv",
		"iana-ipv6-special-registry.csv",
	}
	BlockBundleMembers = []string{
		"antifilter-ip.lst",
		"antifilter-ipresolve.lst",
		"antifilter-subnet.lst",
		"antifilter-ipsum.lst",
		"antifilter-community.lst",
		"refilter-ipsum.lst",
		"geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst",
		"geoip_RU_v38_pinned_antifilter-ipresolve.lst",
		"geoip_RU_v38_pinned_antifilter-subnet.lst",
	}
	optionalBlockSet = map[string]bool{
		"antifilter-ipresolve.lst": true,
		"antifilter-community.lst": true,
		"refilter-ipsum.lst":       true,
	}
	retiredUpstreamSet = map[string]bool{
		"davoyan-geoip.dat":              true,
		"digne-geoip.dat":                true,
		"escapingworm-operator-cidr.txt": true,
		"golukon-geoip.dat":              true,
		"grimbird-geoip.dat":             true,
		"hxehex-cidrwhitelist.txt":       true,
		"hxehex-ipwhitelist.txt":         true,
		"kirill-geoip.dat":               true,
		"kyoresuas-ru-standard-ipv4.txt": true,
		"kyoresuas-ru-standard-ipv6.txt": true,
		"kyoresuas-services.json":        true,
	}
	advisoryDATURLs = map[string]string{
		"digne-geoip.dat":   "https://api.github.com/repos/DigneZzZ/routing/branches/main",
		"golukon-geoip.dat": "https://api.github.com/repos/golukon/russia-only-geoip/branches/release",
		"kirill-geoip.dat":  "https://api.github.com/repos/kirilllavrov/RU-domain-list-for-whitelist/releases/latest",
	}
	hxehexFiles = map[string]string{
		"hxehex-cidrwhitelist.txt": "cidrwhitelist.txt",
		"hxehex-ipwhitelist.txt":   "ipwhitelist.txt",
	}
	bundleMemberNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	bundleSizeRe       = regexp.MustCompile(`^[0-9]{1,8}$`)
	bundleHTTPSRe      = regexp.MustCompile(`^https://\S+$`)
	hxehexAPIURLRe     = regexp.MustCompile(`^https://api\.github\.com/repos/hxehex/russia-mobile-internet-whitelist/(?:branches/main|git/trees/[0-9a-f]{40})$`)
	hxehexRawURLRe     = map[string]*regexp.Regexp{
		"hxehex-cidrwhitelist.txt": regexp.MustCompile(`^https://raw\.githubusercontent\.com/hxehex/russia-mobile-internet-whitelist/[0-9a-f]{40}/cidrwhitelist\.txt$`),
		"hxehex-ipwhitelist.txt":   regexp.MustCompile(`^https://raw\.githubusercontent\.com/hxehex/russia-mobile-internet-whitelist/[0-9a-f]{40}/ipwhitelist\.txt$`),
	}
)

var provenanceHeader = []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}

// BundleFileSpec describes one file inside registry-inputs.json.
type BundleFileSpec struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Status string `json:"status,omitempty"`
}

// BundleMetadata is the canonical JSON document stored in registry-inputs.json.
type BundleMetadata struct {
	Files            map[string]BundleFileSpec `json:"files"`
	ProvenanceSHA256 string                    `json:"provenance_sha256"`
	Schema           int                       `json:"schema"`
}

// BundleResult is the summary returned by CreateBundle, VerifyBundle, and RestoreBundle.
type BundleResult struct {
	BundleBytes      int64                     `json:"bundle_bytes"`
	BundleSHA256     string                    `json:"bundle_sha256"`
	Files            map[string]BundleFileSpec `json:"files"`
	InputBytes       int64                     `json:"input_bytes"`
	ProvenanceSHA256 string                    `json:"provenance_sha256"`
	Schema           int                       `json:"schema"`
}

// LoadUpstreamCatalogMembers parses v41-upstream-sources.json and returns the
// sorted catalog member filenames followed by telegram-official-cidrs.txt.
func LoadUpstreamCatalogMembers(catalogPath string) ([]string, error) {
	raw, err := os.ReadFile(catalogPath)
	if err != nil {
		return nil, err
	}
	return ParseUpstreamCatalogMembers(raw)
}

// ParseUpstreamCatalogMembers parses raw v41-upstream-sources.json bytes.
func ParseUpstreamCatalogMembers(raw []byte) ([]string, error) {
	var groups []struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil, fmt.Errorf("parse upstream catalog: %w", err)
	}
	var members []string
	for _, g := range groups {
		for name := range g.Files {
			members = append(members, name)
		}
	}
	sort.Strings(members)
	members = append(members, "telegram-official-cidrs.txt")
	seen := make(map[string]bool, len(members))
	for _, name := range members {
		if seen[name] || !bundleMemberNameRe.MatchString(name) || name == "." || name == ".." || name == BundleManifestName {
			return nil, fmt.Errorf("invalid or duplicate rolling source member: %q", name)
		}
		seen[name] = true
	}
	return members, nil
}

// BlockBundleScopeForPolicy selects the archive profile from release-bound policy bytes.
func BlockBundleScopeForPolicy(path string, expected ReleaseAsset) (BundleScope, error) {
	raw, err := readFileBounded(path, MaxAssetBytes)
	if err != nil {
		return "", err
	}
	if int64(len(raw)) != expected.Bytes || snapshotHash(raw) != expected.SHA256 {
		return "", errors.New("block profile policy does not match release manifest")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", errors.New("invalid block profile policy")
	}
	switch string(doc["core_blocks"]) {
	case "", "false":
		return BundleScopeBlock, nil
	case "true":
		return BundleScopeCoreBlock, nil
	default:
		return "", errors.New("invalid core_blocks policy marker")
	}
}

// UpstreamBundleScopeForPolicy selects the upstream inventory from authenticated
// policy bytes. Historical normalized generations can already use Core blocks;
// that does not make their upstream archive a Core archive.
func UpstreamBundleScopeForPolicy(path string, expected ReleaseAsset) (BundleScope, error) {
	raw, err := readFileBounded(path, MaxAssetBytes)
	if err != nil {
		return "", err
	}
	if int64(len(raw)) != expected.Bytes || snapshotHash(raw) != expected.SHA256 {
		return "", errors.New("upstream profile policy does not match release manifest")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", errors.New("invalid upstream profile policy")
	}
	contract, profile := string(doc["pipeline_contract"]), string(doc["source_profile"])
	switch {
	case contract == "" && profile == "":
		return BundleScopeUpstream, nil
	case contract == `"v42-normalized-v1"` && profile == `"v42-authoritative-core"`:
		return BundleScopeUpstream, nil
	case (contract == `"v42-core-v1"` || contract == `"v42-core-v2"`) && profile == `"v42-authoritative-core"`:
		var digest string
		var schema int
		var inputs map[string]string
		if json.Unmarshal(doc["schema"], &schema) != nil || schema != 2 ||
			string(doc["core_blocks"]) != "true" ||
			json.Unmarshal(doc["normalized_manifest_sha256"], &digest) != nil || !isValidSHA256Hex(digest) ||
			json.Unmarshal(doc["input_sha256"], &inputs) != nil || inputs == nil {
			return "", errors.New("Core upstream requires a bound Core normalization and block profile")
		}
		for _, key := range []string{"hydra_geoip", "w1zardz_direct", "w1zardz_gaming_exclusions"} {
			if _, ok := inputs[key]; ok {
				return "", fmt.Errorf("mixed Core upstream policy input: %s", key)
			}
		}
		if contract == `"v42-core-v2"` {
			return BundleScopeNativeUpstream, nil
		}
		return BundleScopeCoreUpstream, nil
	default:
		return "", errors.New("unsupported or mixed upstream generation profile")
	}
}

// coreUpstreamMembers is the exact generation inventory established by the
// accepted core-v42 catalog projection, plus the official Telegram feed.
func coreUpstreamMembers() []string {
	return []string{"loyalsoldier-private.dat", "telegram-official-cidrs.txt"}
}

// ResolveBundleMembers returns the ordered member list for a bundle scope.
func ResolveBundleMembers(scope BundleScope, catalogPath string) ([]string, bool, error) {
	switch scope {
	case BundleScopeRegistry:
		return slices.Clone(RegistryBundleMembers), false, nil
	case BundleScopeBlock:
		return slices.Clone(BlockBundleMembers), true, nil
	case BundleScopeCoreBlock:
		// No historical aliases or optional placeholders in the Core archive.
		return []string{"antifilter-subnet.lst"}, false, nil
	case BundleScopeNativeUpstream:
		return []string{"telegram-official-cidrs.txt"}, false, nil
	case BundleScopeCoreUpstream:
		raw, err := readFileBounded(catalogPath, MaxProvenanceBytes)
		if err != nil {
			return nil, false, err
		}
		// Keep replay below the acquisition package in the dependency graph.
		// The only selected catalog member is the pinned PRIVATE identity;
		// historical and retired names may occur in the source catalog, not
		// in the Core provenance or archive.
		names, err := ParseUpstreamCatalogMembers(raw)
		if err != nil {
			return nil, false, err
		}
		for _, name := range names {
			if !slices.Contains(snapshotMembers["v41-upstream-inputs.tar.gz"], name) && !retiredUpstreamSet[name] {
				return nil, false, fmt.Errorf("unknown Core catalog member: %s", name)
			}
		}
		var groups []struct {
			Repo    string            `json:"repository"`
			Branch  string            `json:"branch"`
			Release string            `json:"release"`
			Files   map[string]string `json:"files"`
		}
		if err := json.Unmarshal(raw, &groups); err != nil {
			return nil, false, err
		}
		for _, group := range groups {
			if path, ok := group.Files["loyalsoldier-private.dat"]; ok {
				if group.Repo != "Loyalsoldier/geoip" || group.Branch != "release" || group.Release != "" || path != "dat/private.dat" {
					return nil, false, errors.New("unexpected PRIVATE catalog identity")
				}
				return coreUpstreamMembers(), false, nil
			}
		}
		return nil, false, errors.New("missing PRIVATE catalog member")
	case BundleScopeUpstream:
		if catalogPath == "" {
			return nil, false, errors.New("upstream catalog path is required")
		}
		m, err := LoadUpstreamCatalogMembers(catalogPath)
		if err != nil {
			return nil, false, err
		}
		return m, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported bundle scope %q", scope)
	}
}

func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds limit", filepath.Base(path))
	}
	return data, nil
}

// SelectedMembers matches v42_sources.RETIRED filtering: if any member is
// retired and provenance contains zero rows for retired feeds, exclude them.
func SelectedMembers(provenancePath string, members []string) ([]string, error) {
	hasRetired := false
	for _, m := range members {
		if retiredUpstreamSet[m] {
			hasRetired = true
			break
		}
	}
	if !hasRetired {
		return slices.Clone(members), nil
	}
	raw, err := readFileBounded(provenancePath, MaxProvenanceBytes)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	fileIdx := -1
	for i, h := range header {
		if h == "LOCAL_FILE" {
			fileIdx = i
			break
		}
	}
	if fileIdx < 0 {
		return nil, errors.New("unexpected input provenance header")
	}
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if fileIdx < len(row) && retiredUpstreamSet[row[fileIdx]] {
			return slices.Clone(members), nil
		}
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if !retiredUpstreamSet[m] {
			out = append(out, m)
		}
	}
	return out, nil
}

func diagnosticUnavailablePlaceholder(name, source, fetchURL, digest, sizeStr string) ([]byte, error) {
	allowed := false
	switch {
	case name == "antifilter-ipsum.lst":
		allowed = source == "ANTIFILTER IPSUM IPV4 /24 SUMMARY" && fetchURL == "https://antifilter.download/list/ipsum.lst"
	case advisoryDATURLs[name] != "":
		allowed = source == "ROLLING "+name && fetchURL == advisoryDATURLs[name]
	case hxehexFiles[name] != "" && fetchURL != "":
		allowed = source == "ROLLING "+name && (hxehexAPIURLRe.MatchString(fetchURL) || hxehexRawURLRe[name].MatchString(fetchURL))
	}
	if !allowed || digest != "-" || sizeStr != "0" {
		return nil, fmt.Errorf("unexpected unavailable diagnostic input: %s", name)
	}
	return []byte("# Optional source unavailable during this build: " + fetchURL + "\n"), nil
}

// ParseBundleMetadata parses geoip_RU_input_provenance.tsv for the requested
// member set, matching bundle_v41_registry_inputs.py:metadata().
func ParseBundleMetadata(provenancePath string, members []string, isBlock bool) (*BundleMetadata, bool, error) {
	raw, err := readFileBounded(provenancePath, MaxProvenanceBytes)
	if err != nil {
		return nil, false, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil || !slices.Equal(header, provenanceHeader) {
		return nil, false, errors.New("unexpected input provenance header")
	}
	memberSet := make(map[string]bool, len(members))
	for _, m := range members {
		memberSet[m] = true
	}
	rows := make(map[string]BundleFileSpec, len(members))
	alias := false
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if len(row) != 6 {
			return nil, false, errors.New("malformed input provenance row")
		}
		src, name, fetchURL, digest, sizeStr, status := row[0], row[1], row[2], row[3], row[4], row[5]
		if name == historicalResolver && src == "PINNED V38 RESOLVER SOURCE (alias)" {
			alias = true
		}
		if !memberSet[name] {
			continue
		}
		if _, dup := rows[name]; dup {
			return nil, false, fmt.Errorf("duplicate or malformed input: %s", name)
		}
		if status == "unavailable" && isBlock && optionalBlockSet[name] {
			if digest != "-" || sizeStr != "0" || !bundleHTTPSRe.MatchString(fetchURL) {
				return nil, false, fmt.Errorf("invalid unavailable input provenance: %s", name)
			}
			placeholder := []byte("# Optional source unavailable during this build: " + fetchURL + "\n")
			rows[name] = BundleFileSpec{
				Size:   int64(len(placeholder)),
				SHA256: snapshotHash(placeholder),
				Status: "unavailable",
			}
			continue
		}
		if status == "diagnostic-unavailable" {
			data, derr := diagnosticUnavailablePlaceholder(name, src, fetchURL, digest, sizeStr)
			if derr != nil {
				return nil, false, derr
			}
			rows[name] = BundleFileSpec{
				Size:   int64(len(data)),
				SHA256: snapshotHash(data),
			}
			continue
		}
		if status != "downloaded" {
			return nil, false, fmt.Errorf("required input unavailable: %s", name)
		}
		if !isValidSHA256Hex(digest) || !bundleSizeRe.MatchString(sizeStr) {
			return nil, false, fmt.Errorf("invalid size or digest for %s", name)
		}
		size, serr := strconv.ParseInt(sizeStr, 10, 64)
		if serr != nil || size <= 0 || size > MaxBundleMemberBytes {
			return nil, false, fmt.Errorf("out-of-bounds size for %s", name)
		}
		rows[name] = BundleFileSpec{Size: size, SHA256: digest}
	}
	if len(rows) != len(memberSet) {
		return nil, false, errors.New("registry inputs missing or too large")
	}
	var total int64
	for _, spec := range rows {
		total += spec.Size
	}
	if total > MaxBundlePayloadBytes {
		return nil, false, errors.New("registry inputs missing or too large")
	}
	if alias && isBlock {
		hist, okH := rows[historicalResolver]
		live, okL := rows[liveResolver]
		if !okH || !okL || hist != live || live.SHA256 != resolverAliasSHA {
			return nil, false, errors.New("unverified historical resolver alias")
		}
		delete(rows, historicalResolver)
	}
	return &BundleMetadata{
		Files:            rows,
		ProvenanceSHA256: snapshotHash(raw),
		Schema:           1,
	}, alias, nil
}

// canonicalBundleManifestBytes encodes BundleMetadata identically to
// json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n".
func canonicalBundleManifestBytes(meta *BundleMetadata) ([]byte, error) {
	// Go encoding/json sorts struct fields as declared and map keys lexicographically.
	type canonicalMeta struct {
		Files            map[string]BundleFileSpec `json:"files"`
		ProvenanceSHA256 string                    `json:"provenance_sha256"`
		Schema           int                       `json:"schema"`
	}
	// BundleFileSpec needs keys sorted: sha256, size, status (omitempty).
	data, err := json.Marshal(canonicalMeta{
		Files:            meta.Files,
		ProvenanceSHA256: meta.ProvenanceSHA256,
		Schema:           meta.Schema,
	})
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Resolve the Core bundle only for a complete Core generation provenance.
// The historical scopes retain their original per-bundle behavior.
func resolveGenerationBundleMembers(scope BundleScope, catalogPath, provenancePath string) ([]string, bool, error) {
	members, isBlock, err := ResolveBundleMembers(scope, catalogPath)
	if err != nil || (scope != BundleScopeCoreUpstream && scope != BundleScopeNativeUpstream) {
		return members, isBlock, err
	}
	raw, err := readFileBounded(provenancePath, MaxProvenanceBytes)
	if err != nil {
		return nil, false, err
	}
	if _, _, err := snapshotProvenance(raw, BundleScopeCoreBlock, scope); err != nil {
		return nil, false, err
	}
	return members, isBlock, nil
}

// CreateBundle writes a deterministic gzipped USTAR tar archive (padded to
// 10240-byte tar record blocks) and self-verifies it before linking exclusively
// to outPath. Pre-existing outPath is never overwritten.
func CreateBundle(provenancePath, sourceDir, outPath string, scope BundleScope, catalogPath string) (*BundleResult, error) {
	baseMembers, isBlock, err := resolveGenerationBundleMembers(scope, catalogPath, provenancePath)
	if err != nil {
		return nil, err
	}
	return CreateBundleMembers(provenancePath, sourceDir, outPath, baseMembers, isBlock)
}

// CreateBundleMembers builds a bundle for an explicit ordered member list.
func CreateBundleMembers(provenancePath, sourceDir, outPath string, baseMembers []string, isBlock bool) (*BundleResult, error) {
	selected, err := SelectedMembers(provenancePath, baseMembers)
	if err != nil {
		return nil, err
	}
	meta, _, err := ParseBundleMetadata(provenancePath, selected, isBlock)
	if err != nil {
		return nil, err
	}
	ordered := make([]string, 0, len(selected))
	for _, name := range selected {
		if _, ok := meta.Files[name]; ok {
			ordered = append(ordered, name)
		}
	}
	manifestData, err := canonicalBundleManifestBytes(meta)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), filepath.Base(outPath)+".*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	gz, err := gzip.NewWriterLevel(tmp, 6)
	if err != nil {
		_ = tmp.Close()
		return nil, err
	}
	gz.ModTime = time.Time{}
	gz.Name = ""
	gz.OS = 255

	cw := &countingWriter{w: gz}
	tw := tar.NewWriter(cw)

	writeMember := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0),
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeMember(BundleManifestName, manifestData); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return nil, err
	}
	for _, key := range ordered {
		spec := meta.Files[key]
		srcPath := filepath.Join(sourceDir, key)
		info, lerr := os.Lstat(srcPath)
		if lerr != nil || !info.Mode().IsRegular() {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return nil, fmt.Errorf("not a plain source file: %s", key)
		}
		data, rerr := readFileBounded(srcPath, spec.Size)
		if rerr != nil || int64(len(data)) != spec.Size || snapshotHash(data) != spec.SHA256 {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return nil, fmt.Errorf("original registry input mismatch: %s", key)
		}
		if err := writeMember(key, data); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		return nil, err
	}
	// Pad uncompressed tar stream to a 10240-byte record boundary to match Python tarfile.
	if rem := cw.n % tarRecordSize; rem != 0 {
		pad := make([]byte, tarRecordSize-rem)
		if _, err := cw.Write(pad); err != nil {
			_ = gz.Close()
			_ = tmp.Close()
			return nil, err
		}
	}
	if err := errors.Join(gz.Close(), tmp.Close()); err != nil {
		return nil, err
	}

	verifyMembers := baseMembers
	if slices.Contains(ordered, liveResolver) {
		verifyMembers = BlockBundleMembers
		isBlock = true
	}
	res, _, err := checkedBundleMembers(provenancePath, tmpName, verifyMembers, isBlock, false)
	if err != nil {
		return nil, err
	}
	if _, lerr := os.Lstat(outPath); lerr == nil {
		return nil, fmt.Errorf("output already exists: %s", outPath)
	}
	if err := os.Link(tmpName, outPath); err != nil {
		return nil, err
	}
	return res, nil
}

// CheckedBlockBundleMembers verifies a block-inputs bundle against provenance and returns its raw member bytes.
func CheckedBlockBundleMembers(provenancePath, archivePath string) (*BundleResult, map[string][]byte, error) {
	baseMembers, isBlock, err := ResolveBundleMembers(BundleScopeBlock, "")
	if err != nil {
		return nil, nil, err
	}
	return checkedBundleMembers(provenancePath, archivePath, baseMembers, isBlock, true)
}

// VerifyBundle strictly validates a bundle archive against provenance.
func VerifyBundle(provenancePath, archivePath string, scope BundleScope, catalogPath string) (*BundleResult, error) {
	baseMembers, isBlock, err := resolveGenerationBundleMembers(scope, catalogPath, provenancePath)
	if err != nil {
		return nil, err
	}
	res, _, err := checkedBundleMembers(provenancePath, archivePath, baseMembers, isBlock, false)
	return res, err
}

// RestoreBundle verifies every byte of archivePath before creating outDir and
// writing extracted member files. Never modifies a pre-existing outDir.
func RestoreBundle(provenancePath, archivePath, outDir string, scope BundleScope, catalogPath string) (*BundleResult, error) {
	return restoreBundle(provenancePath, archivePath, outDir, scope, catalogPath, false)
}

// RestoreHistoricalBlockSubnet verifies the original historical archive but
// materializes only the mandatory subnet needed by a Core successor.
func RestoreHistoricalBlockSubnet(provenancePath, archivePath, outDir string) (*BundleResult, error) {
	return restoreBundle(provenancePath, archivePath, outDir, BundleScopeBlock, "", true)
}

func restoreBundle(provenancePath, archivePath, outDir string, scope BundleScope, catalogPath string, subnetOnly bool) (*BundleResult, error) {
	baseMembers, isBlock, err := resolveGenerationBundleMembers(scope, catalogPath, provenancePath)
	if err != nil {
		return nil, err
	}
	selected, err := SelectedMembers(provenancePath, baseMembers)
	if err != nil {
		return nil, err
	}
	res, files, err := checkedBundleMembers(provenancePath, archivePath, baseMembers, isBlock, true)
	if err != nil {
		return nil, err
	}
	if subnetOnly {
		const subnet = "antifilter-subnet.lst"
		if len(files[subnet]) == 0 {
			return nil, errors.New("historical archive missing mandatory subnet")
		}
		selected = []string{subnet}
	}
	if err := os.Mkdir(outDir, 0o755); err != nil {
		return nil, err
	}
	for _, name := range selected {
		data, ok := files[name]
		if name == historicalResolver && !ok {
			if err := os.Link(filepath.Join(outDir, liveResolver), filepath.Join(outDir, name)); err != nil {
				_ = os.RemoveAll(outDir)
				return nil, err
			}
			continue
		}
		target := filepath.Join(outDir, name)
		f, oerr := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if oerr != nil {
			_ = os.RemoveAll(outDir)
			return nil, oerr
		}
		_, werr := f.Write(data)
		if err := errors.Join(werr, f.Close()); err != nil {
			_ = os.RemoveAll(outDir)
			return nil, err
		}
	}
	return res, nil
}

func checkedBundleMembers(provenancePath, archivePath string, baseMembers []string, isBlock, keepBytes bool) (*BundleResult, map[string][]byte, error) {
	selected, err := SelectedMembers(provenancePath, baseMembers)
	if err != nil {
		return nil, nil, err
	}
	meta, _, err := ParseBundleMetadata(provenancePath, selected, isBlock)
	if err != nil {
		return nil, nil, err
	}
	ordered := make([]string, 0, len(selected))
	var inputBytes int64
	for _, name := range selected {
		if spec, ok := meta.Files[name]; ok {
			ordered = append(ordered, name)
			inputBytes += spec.Size
		}
	}
	expectedManifest, err := canonicalBundleManifestBytes(meta)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, 1+len(ordered))
	names = append(names, BundleManifestName)
	names = append(names, ordered...)

	expectedPayload := inputBytes + int64(len(expectedManifest))
	unpackedCap := expectedPayload + int64(len(names))*1024 + tarRecordSize
	compressedCap := unpackedCap + (1 << 20)
	if compressedCap > MaxBundlePayloadBytes {
		compressedCap = MaxBundlePayloadBytes
	}
	compressed, err := readFileBounded(archivePath, compressedCap)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReader(bytes.NewReader(compressed))
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid or overlong gzip envelope: %w", err)
	}
	defer gz.Close()
	gz.Multistream(false)

	unpacked, err := io.ReadAll(io.LimitReader(gz, unpackedCap+1))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid or overlong gzip envelope: %w", err)
	}
	if int64(len(unpacked)) > unpackedCap {
		return nil, nil, errors.New("invalid or overlong gzip envelope")
	}
	if _, err := br.Peek(1); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("invalid or overlong gzip envelope")
	}
	if len(unpacked)%tarRecordSize != 0 {
		return nil, nil, errors.New("invalid tar terminator or extra data")
	}

	var files map[string][]byte
	if keepBytes {
		files = make(map[string][]byte, len(ordered))
	}
	tr := tar.NewReader(bytes.NewReader(unpacked))
	offset := 0
	for i, wantName := range names {
		hdr, err := tr.Next()
		if err != nil {
			return nil, nil, errors.New("bundle missing registry inputs")
		}
		if hdr.Name != wantName || !canonicalBundleMember(hdr) {
			return nil, nil, fmt.Errorf("unexpected archive member: %s", hdr.Name)
		}
		var wantSize int64
		var wantSHA string
		if i == 0 {
			wantSize = int64(len(expectedManifest))
			wantSHA = snapshotHash(expectedManifest)
		} else {
			spec := meta.Files[wantName]
			wantSize = spec.Size
			wantSHA = spec.SHA256
		}
		if hdr.Size != wantSize {
			return nil, nil, fmt.Errorf("archive member size mismatch: %s", hdr.Name)
		}
		dataStart := offset + 512
		dataEnd := dataStart + int(hdr.Size)
		paddedEnd := ((dataEnd + 511) / 512) * 512
		if paddedEnd > len(unpacked) {
			return nil, nil, fmt.Errorf("archive member size mismatch: %s", hdr.Name)
		}
		// Drain tar.Reader to advance consistently with raw slice validation.
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return nil, nil, fmt.Errorf("archive member read error: %s: %w", hdr.Name, err)
		}
		data := unpacked[dataStart:dataEnd]
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != wantSHA {
			return nil, nil, fmt.Errorf("archive member digest mismatch: %s", hdr.Name)
		}
		for _, b := range unpacked[dataEnd:paddedEnd] {
			if b != 0 {
				return nil, nil, fmt.Errorf("archive member digest mismatch: %s", hdr.Name)
			}
		}
		if keepBytes && i > 0 {
			cp := make([]byte, len(data))
			copy(cp, data)
			files[wantName] = cp
		}
		offset = paddedEnd
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("unexpected archive member: extra entry")
	}
	if len(unpacked)-offset < 1024 {
		return nil, nil, errors.New("invalid tar terminator or extra data")
	}
	for _, b := range unpacked[offset:] {
		if b != 0 {
			return nil, nil, errors.New("invalid tar terminator or extra data")
		}
	}
	res := &BundleResult{
		BundleSHA256:     snapshotHash(compressed),
		BundleBytes:      int64(len(compressed)),
		InputBytes:       inputBytes,
		Schema:           meta.Schema,
		ProvenanceSHA256: meta.ProvenanceSHA256,
		Files:            meta.Files,
	}
	return res, files, nil
}
