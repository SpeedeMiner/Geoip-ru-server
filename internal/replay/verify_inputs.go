package replay

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

// ExitCodeError carries a deterministic geoip-ctl exit code:
// 1 = I/O or input syntax, 2 = integrity/SHA-256/parity, 3 = drift/guard gate.
type ExitCodeError struct {
	Code int
	Err  error
}

func (e *ExitCodeError) Error() string { return e.Err.Error() }
func (e *ExitCodeError) Unwrap() error { return e.Err }

func errSyntax(format string, args ...any) error {
	return &ExitCodeError{Code: 1, Err: fmt.Errorf(format, args...)}
}

func errIntegrity(format string, args ...any) error {
	return &ExitCodeError{Code: 2, Err: fmt.Errorf(format, args...)}
}

func errGuard(format string, args ...any) error {
	return &ExitCodeError{Code: 3, Err: fmt.Errorf(format, args...)}
}

// SHA256File returns the lowercase hex SHA-256 digest of path.
func SHA256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// VerifyLockedInputs validates all entries of inputs.lock.json (if present) or
// explicit lockPath inside inputsDir, failing closed with exit code 2.
func VerifyLockedInputs(inputsDir, lockPath string, strict bool, required ...string) (int, error) {
	return verifyLockedInputsSelected(inputsDir, lockPath, strict, nil, required...)
}

// A non-nil selection limits the physical reads to the named inventory entries.
// The historical verifier always passes nil and still verifies the full inventory.
func verifyLockedInputsSelected(inputsDir, lockPath string, strict bool, selected map[string]bool, required ...string) (int, error) {
	return verifyLockedInputsProfile(inputsDir, lockPath, strict, selected, false, required...)
}

func verifyLockedInputsProfile(inputsDir, lockPath string, strict bool, selected map[string]bool, coreBlocks bool, required ...string) (int, error) {
	if lockPath == "" {
		candidate := filepath.Join(inputsDir, "inputs.lock.json")
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			lockPath = candidate
		}
	}
	if lockPath == "" {
		if strict {
			return verifyProvenanceTSVProfile(inputsDir, selected, coreBlocks, required...)
		}
		return 0, nil
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return 0, errIntegrity("failed to read lock file %s: %w", filepath.ToSlash(lockPath), err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, errIntegrity("invalid lock JSON %s: %w", filepath.ToSlash(lockPath), err)
	}
	var entries map[string]any
	if m, ok := doc["files"].(map[string]any); ok {
		entries = m
	} else if m, ok := doc["inputs"].(map[string]any); ok {
		entries = m
	} else if strict {
		return 0, errIntegrity("lock file %s missing files/inputs mapping", filepath.ToSlash(lockPath))
	}
	checked := 0
	verified := make(map[string]bool, len(entries))
	keys := make([]string, 0, len(entries))
	for rel := range entries {
		keys = append(keys, rel)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		spec := entries[rel]
		normRel := filepath.ToSlash(rel)
		if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(normRel, "/") || strings.Contains(normRel, "..") || strings.ContainsRune(rel, ':') {
			return checked, errIntegrity("unsafe relative path in lock file: %s", normRel)
		}
		if (selected != nil && !selected[normRel]) || (coreBlocks && blockAdvisoryInput(normRel)) {
			continue
		}
		want := ""
		switch v := spec.(type) {
		case string:
			want = strings.ToLower(strings.TrimSpace(v))
		case map[string]any:
			if s, ok := v["sha256"].(string); ok {
				want = strings.ToLower(strings.TrimSpace(s))
			}
		}
		if !isValidSHA256Hex(want) {
			if strict {
				return checked, errIntegrity("invalid or missing sha256 for %s in lock file", normRel)
			}
			continue
		}
		target := filepath.Join(inputsDir, filepath.FromSlash(normRel))
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			return checked, errIntegrity("missing or non-regular locked input %s", normRel)
		}
		got, _, err := SHA256File(target)
		if err != nil {
			return checked, errIntegrity("missing locked input %s: %w", normRel, err)
		}
		if got != want {
			return checked, errIntegrity("SHA-256 mismatch for %s: got %s, want %s", normRel, got, want)
		}
		verified[filepath.ToSlash(filepath.Clean(normRel))] = true
		checked++
	}
	if strict {
		if err := requireVerifiedInputs(verified, required); err != nil {
			return checked, err
		}
	}
	if strict && checked == 0 {
		return 0, errIntegrity("lock file %s verified 0 inputs", filepath.ToSlash(lockPath))
	}
	return checked, nil
}

func requireVerifiedInputs(verified map[string]bool, required []string) error {
	for _, name := range required {
		if !verified[name] {
			return errIntegrity("required replay input is not bound by inventory: %s", name)
		}
	}
	return nil
}

func verifyProvenanceTSV(inputsDir string, required ...string) (int, error) {
	return verifyProvenanceTSVSelected(inputsDir, nil, required...)
}

func verifyProvenanceTSVSelected(inputsDir string, selected map[string]bool, required ...string) (int, error) {
	return verifyProvenanceTSVProfile(inputsDir, selected, false, required...)
}

func verifyProvenanceTSVProfile(inputsDir string, selected map[string]bool, coreBlocks bool, required ...string) (int, error) {
	provPath := filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv")
	raw, err := os.ReadFile(provPath)
	if err != nil {
		return 0, errIntegrity("missing or unreadable input provenance %s: %w", filepath.ToSlash(provPath), err)
	}
	content := strings.TrimPrefix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\ufeff")
	if strings.TrimSpace(content) == "" {
		return 0, errIntegrity("empty input provenance %s", filepath.ToSlash(provPath))
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	if len(lines) == 0 {
		return 0, errIntegrity("empty input provenance %s", filepath.ToSlash(provPath))
	}
	header := strings.Split(lines[0], "\t")
	fileCol, shaCol, sourceCol, statusCol := -1, -1, -1, -1
	for i, h := range header {
		switch strings.ToUpper(strings.TrimSpace(h)) {
		case "FILE", "PATH", "LOCAL_FILE", "FILENAME":
			if fileCol == -1 {
				fileCol = i
			}
		case "SHA256":
			if shaCol == -1 {
				shaCol = i
			}
		case "SOURCE":
			if sourceCol == -1 {
				sourceCol = i
			}
		case "STATUS":
			if statusCol == -1 {
				statusCol = i
			}
		}
	}
	if fileCol == -1 || shaCol == -1 {
		return 0, errIntegrity("input provenance %s missing required file or SHA256 column", filepath.ToSlash(provPath))
	}
	allowedUnavailable := map[string]bool{
		"ANTIFILTER COMMUNITY CANDIDATES": true,
		"RE-FILTER CANDIDATES":            true,
		"ANTIFILTER IPRESOLVE LIST":       true,
	}
	checked := 0
	verified := make(map[string]bool)
	for i, line := range lines[1:] {
		lineNum := i + 2
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(header) || len(fields) <= fileCol || len(fields) <= shaCol {
			return checked, errIntegrity("provenance %s line %d: malformed row (got %d columns, want %d)", filepath.ToSlash(provPath), lineNum, len(fields), len(header))
		}
		rawName := strings.TrimSpace(fields[fileCol])
		want := strings.ToLower(strings.TrimSpace(fields[shaCol]))
		if rawName == "" {
			return checked, errIntegrity("provenance %s line %d: empty filename", filepath.ToSlash(provPath), lineNum)
		}
		name := filepath.ToSlash(rawName)
		if filepath.IsAbs(rawName) || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.ContainsRune(rawName, ':') {
			return checked, errIntegrity("provenance %s line %d: unsafe relative path %q", filepath.ToSlash(provPath), lineNum, rawName)
		}
		if (selected != nil && !selected[name]) || (coreBlocks && blockAdvisoryInput(name)) {
			continue
		}
		if statusCol != -1 && sourceCol != -1 {
			status := strings.ToLower(strings.TrimSpace(fields[statusCol]))
			source := strings.ToUpper(strings.TrimSpace(fields[sourceCol]))
			if status == "unavailable" && want == "-" && allowedUnavailable[source] {
				// Optional advisory feed explicitly recorded as unavailable; do not mark verified.
				continue
			}
		}
		if !isValidSHA256Hex(want) {
			return checked, errIntegrity("provenance %s line %d: invalid SHA-256 %q for %s", filepath.ToSlash(provPath), lineNum, want, name)
		}
		target := filepath.Join(inputsDir, filepath.FromSlash(name))
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			return checked, errIntegrity("provenance %s line %d: missing or non-regular file %s", filepath.ToSlash(provPath), lineNum, name)
		}
		got, _, err := SHA256File(target)
		if err != nil {
			return checked, errIntegrity("failed reading %s: %w", name, err)
		}
		if got != want {
			return checked, errIntegrity("provenance SHA-256 mismatch for %s: got %s, want %s", name, got, want)
		}
		verified[filepath.ToSlash(filepath.Clean(name))] = true
		checked++
	}
	if err := requireVerifiedInputs(verified, required); err != nil {
		return checked, err
	}
	if checked == 0 {
		return 0, errIntegrity("input provenance %s verified 0 entries (empty inventory)", filepath.ToSlash(provPath))
	}
	return checked, nil
}

// blockAdvisoryInput names only the block feeds excluded from Core preparation.
// Other inventory entries retain their existing verification requirements.
func blockAdvisoryInput(name string) bool {
	switch name {
	case "antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-ipsum.lst",
		"antifilter-community.lst", "refilter-ipsum.lst",
		"geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst", "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
		"geoip_RU_v38_pinned_antifilter-subnet.lst":
		return true
	}
	return false
}

func replayRequiredInputs(extractNorm, coreBlocks bool) []string {
	required := requiredReplayInputs(extractNorm)
	if !coreBlocks {
		return required
	}
	out := required[:0]
	for _, name := range required {
		if !blockAdvisoryInput(name) {
			out = append(out, name)
		}
	}
	if !extractNorm {
		out = append(out, "telegram-official-cidrs.txt")
	}
	return out
}

func requiredReplayInputs(extractNorm bool) []string {
	required := []string{
		"as-ip-blocks.tar.gz", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv",
		"antifilter-ip.lst", "antifilter-subnet.lst",
		"geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst", "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
		"geoip_RU_v38_pinned_antifilter-subnet.lst",
	}
	for _, name := range rirNames {
		required = append(required, rirFileNames[name])
	}
	if extractNorm {
		required = append(required, "loyalsoldier-private.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat",
			"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "hydra-geoip.dat", "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt")
	}
	return required
}

var buildRegistryFiles = []string{
	"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv",
	"v42-verified-service-overlay.tsv", "v41-global-infrastructure-asns.tsv",
	"v41-static-overrides.tsv", "v41-reviewed-rkn-ip-records.tsv",
}

var buildReplayRootFiles = []string{
	"geoip_RU_registered_asns.txt", "geoip_BY_KZ_registered_asns.txt",
	"geoip_RU_company_asns.txt", "geoip_RU_company_asn_policy.tsv",
	"geoip_RU_rir_registered_prefixes.txt", "geoip_RU_rir_stats.txt",
	"geoip_RU_BY_KZ_rir_registered_prefixes.tsv", "geoip_RU_BY_KZ_rir_stats.txt",
	"geoip_RU_iana_non_global_prefixes.txt", "geoip_RU_iana_global_exceptions.txt",
	"geoip_RU_BY_KZ_asn_bgp_prefixes.txt", "geoip_RU_global_bgp_prefixes.txt",
	"geoip_RU_BY_KZ_asn_manifest.txt", "geoip_RU_company_asn_manifest.tsv",
	"geoip_RU_BY_KZ_asn_stats.txt", "geoip_RU_company_asn_bgp_prefixes.txt",
	"geoip_RU_company_asn_core_bgp_prefixes.txt", "geoip_RU_shared_infrastructure_bgp_prefixes.txt",
	"geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt", "geoip_RU_blocked_ip_exclusions.txt",
	"geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "geoip_RU_blocked_ipresolve_resolver_only.txt",
	"geoip_RU_blocked_ip_review_candidates.tsv", "geoip_RU_blocked_ip_stats.txt",
	"geoip_RU_blocked_ip_checksums.sha256sum",
}

var buildReplaySets = map[string]string{
	"rir_ru":                    "geoip_RU_rir_registered_prefixes.txt",
	"iana_non_global":           "geoip_RU_iana_non_global_prefixes.txt",
	"iana_global_exceptions":    "geoip_RU_iana_global_exceptions.txt",
	"selected_asn_bgp":          "geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
	"global_bgp":                "geoip_RU_global_bgp_prefixes.txt",
	"company_asn":               "geoip_RU_company_asn_bgp_prefixes.txt",
	"core_company":              "geoip_RU_company_asn_core_bgp_prefixes.txt",
	"shared_infra":              "geoip_RU_shared_infrastructure_bgp_prefixes.txt",
	"regional_origin":           "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt",
	"blocked_approved":          "geoip_RU_blocked_ip_exclusions.txt",
	"blocked_exact_hard":        "geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
	"blocked_resolved_advisory": "geoip_RU_blocked_ipresolve_resolver_only.txt",
}

func bindBuildFile(dst map[string]string, key, path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errIntegrity("missing or non-regular build input/output: %s", key)
	}
	digest, _, err := SHA256File(path)
	if err != nil {
		return errIntegrity("hash build input/output %s: %v", key, err)
	}
	dst[key] = digest
	return nil
}

// Bind the verified lock/provenance, replay-affecting registries and restored RIS
// members. A RIS family explicitly declared unknown must have no restored bytes.
func buildInputBindings(inputsDir, dataDir, lockPath string) (map[string]string, error) {
	return buildInputBindingsProfile(inputsDir, dataDir, lockPath, false)
}

func buildInputBindingsProfile(inputsDir, dataDir, lockPath string, coreBlocks bool) (map[string]string, error) {
	out := make(map[string]string)
	if lockPath == "" {
		lockPath = filepath.Join(inputsDir, "inputs.lock.json")
		if _, err := os.Lstat(lockPath); os.IsNotExist(err) {
			lockPath = filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv")
		}
	}
	if err := bindBuildFile(out, "inventory", lockPath); err != nil {
		return nil, err
	}
	for _, name := range buildRegistryFiles {
		if err := bindBuildFile(out, "registry/"+name, filepath.Join(dataDir, name)); err != nil {
			return nil, err
		}
	}
	// Bind optional feed bytes or absence as well, including unavailable placeholders.
	for _, name := range []string{"antifilter-ipresolve.lst", "antifilter-community.lst", "refilter-ipsum.lst", "antifilter-ipsum.lst"} {
		if coreBlocks {
			continue
		}
		path := filepath.Join(inputsDir, name)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		}
		if err := bindBuildFile(out, "raw/"+name, path); err != nil {
			return nil, err
		}
	}
	bundle := filepath.Join(inputsDir, "v41-riswhois-inputs.tar.gz")
	risManifest := filepath.Join(inputsDir, "ris", "riswhois-manifest.json")
	if err := bindBuildFile(out, "raw/v41-riswhois-inputs.tar.gz", bundle); err != nil {
		return nil, err
	}
	if err := bindBuildFile(out, "ris/riswhois-manifest.json", risManifest); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(risManifest)
	if err != nil {
		return nil, errIntegrity("read RIS manifest: %v", err)
	}
	var ris struct {
		Schema   int `json:"schema"`
		MinPeers int `json:"min_peers_seeing"`
		Sources  map[string]struct {
			Status string `json:"status"`
			SHA256 string `json:"sha256"`
			Bytes  int64  `json:"bytes"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(raw, &ris); err != nil || ris.Schema != 1 || ris.MinPeers != 5 || len(ris.Sources) != 2 {
		return nil, errIntegrity("invalid RIS manifest")
	}
	wanted := map[string]string{"riswhois-manifest.json": out["ris/riswhois-manifest.json"]}
	for _, family := range []string{"4", "6"} {
		row, ok := ris.Sources[family]
		name := "riswhoisdump.IPv" + family + ".gz"
		path := filepath.Join(inputsDir, "ris", name)
		if ok && row.Status == "unknown" {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				return nil, errIntegrity("unexpected RIS bytes for unknown IPv%s", family)
			}
			continue
		}
		if !ok || row.Status != "available" || row.Bytes <= 0 || !isValidSHA256Hex(row.SHA256) {
			return nil, errIntegrity("invalid RIS status or digest for IPv%s", family)
		}
		key := "ris/" + name
		if err := bindBuildFile(out, key, path); err != nil {
			return nil, err
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() != row.Bytes || out[key] != row.SHA256 {
			return nil, errIntegrity("RIS member differs from manifest: %s", name)
		}
		wanted[name] = out[key]
	}
	if err := verifyBuildRISBundle(bundle, wanted); err != nil {
		return nil, errIntegrity("RIS bundle binding: %v", err)
	}
	return out, nil
}

func verifyBuildRISBundle(path string, wanted map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer z.Close()
	tr := tar.NewReader(z)
	seen := make(map[string]bool)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		want, ok := wanted[header.Name]
		if !ok || seen[header.Name] || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) || header.Size <= 0 {
			return fmt.Errorf("unexpected RIS archive member %q", header.Name)
		}
		hash := sha256.New()
		n, err := io.Copy(hash, tr)
		if err != nil || n != header.Size || hex.EncodeToString(hash.Sum(nil)) != want {
			return fmt.Errorf("RIS archive member differs: %s", header.Name)
		}
		seen[header.Name] = true
	}
	if len(seen) != len(wanted) {
		return fmt.Errorf("incomplete RIS archive")
	}
	_, err = io.Copy(io.Discard, z)
	return err
}

func buildReplayFiles(replayDir string, inputs map[string]string) (map[string]string, error) {
	return buildReplayFilesInventory(replayDir, inputs, false)
}

func buildReplayFilesInventory(replayDir string, inputs map[string]string, coreUpstream bool) (map[string]string, error) {
	out := make(map[string]string)
	for _, name := range buildReplayRootFiles {
		if err := bindBuildFile(out, name, filepath.Join(replayDir, name)); err != nil {
			return nil, err
		}
	}
	if err := bindReplayIndexFiles(out, replayDir, inputs); err != nil {
		return nil, err
	}
	coreRaw := ""
	if coreUpstream {
		coreRaw = filepath.Join(replayDir, CoreNormalizedRawDir)
		if err := bindCoreNormalizedRaw(out, inputs, coreRaw); err != nil {
			return nil, err
		}
	}
	if err := bindNormalizedFiles(out, filepath.Join(replayDir, "normalized"), coreRaw); err != nil {
		return nil, err
	}
	return out, nil
}

func bindReplayIndexFiles(out map[string]string, replayDir string, inputs map[string]string) error {
	indexFiles := []string{"index-manifest.json", "global_bgp_prefixes.txt", "regional_asn_observations.jsonl",
		"global_asn_ipverse.jsonl", "ipverse_conflicts.tsv", "exact_moas.tsv",
		"global_asns.txt", "target_asns.txt", "ipv6_guard_ipverse_prefixes.txt"}
	if inputs["ris/riswhoisdump.IPv4.gz"] != "" {
		indexFiles = append(indexFiles, "ris_routes_v4.tsv")
	}
	if inputs["ris/riswhoisdump.IPv6.gz"] != "" {
		indexFiles = append(indexFiles, "ris_routes_v6.tsv", "ipv6_guard_ris_strong_prefixes.txt", "ipv6_guard_ris_weak_prefixes.txt")
	}
	indexDir := filepath.Join(replayDir, "loo-bgp-index")
	entries, err := os.ReadDir(indexDir)
	if err != nil || len(entries) != len(indexFiles) {
		return errIntegrity("incomplete or unexpected BGP index inventory")
	}
	for _, name := range indexFiles {
		if err := bindBuildFile(out, "loo-bgp-index/"+name, filepath.Join(indexDir, name)); err != nil {
			return err
		}
	}
	return nil
}

// VerifyCoreGuardReplay revalidates the authoritative raw inputs, provider
// registry, RIS bundle and index against a strict, externally selected replay.
// Unlike VerifyBuildReplay, it never reads the historical normalized sets or
// hashes the Hydra/W1ZARDZ DAT/text inputs. The replay manifest is an integrity
// binding, not a signature; callers must select the trusted replay generation.
func VerifyCoreGuardReplay(inputsDir, dataDir, replayDir, asOf string) error {
	_, err := VerifiedCoreGuardReplayProfile(inputsDir, dataDir, replayDir, asOf)
	return err
}

// VerifiedCoreGuardReplayProfile returns the blocked-source profile only after
// verifying the selected replay's routing-critical inputs and derived evidence.
func VerifiedCoreGuardReplayProfile(inputsDir, dataDir, replayDir, asOf string) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(replayDir, "replay-digests.json"))
	if err != nil {
		return false, errIntegrity("missing replay digest manifest: %v", err)
	}
	var manifest DigestsManifest
	if err := json.Unmarshal(raw, &manifest); err != nil || manifest.Schema != "v42-replay-digests-v1" ||
		!manifest.StrictSHA256 || manifest.AsOf != asOf || manifest.VerifiedInputs <= 0 {
		return false, errIntegrity("invalid, non-strict or stale Core guard replay digest manifest")
	}
	if manifest.CoreUpstream || manifest.NativeUpstream {
		if err := VerifyBuildReplayInventory(inputsDir, dataDir, replayDir, "", asOf, true, manifest.CoreUpstream, manifest.NativeUpstream); err != nil {
			return false, err
		}
		return true, nil
	}
	required := append(replayRequiredInputs(false, manifest.CoreBlocks), "loyalsoldier-private.dat")
	if !manifest.CoreBlocks {
		required = append(required, "telegram-official-cidrs.txt")
	}
	selected := make(map[string]bool, len(required))
	for _, name := range required {
		selected[name] = true
	}
	if _, err := verifyLockedInputsProfile(inputsDir, "", true, selected, manifest.CoreBlocks, required...); err != nil {
		return false, err
	}
	inputs, err := buildInputBindingsProfile(inputsDir, dataDir, "", manifest.CoreBlocks)
	if err != nil {
		return false, err
	}
	if !maps.Equal(inputs, manifest.BuildInputs) {
		return false, errIntegrity("Core guard replay input binding mismatch")
	}
	index := make(map[string]string)
	if err := bindReplayIndexFiles(index, replayDir, inputs); err != nil {
		return false, err
	}
	if !maps.Equal(index, manifest.BGPIndexFiles) {
		return false, errIntegrity("Core guard BGP index binding mismatch")
	}
	for name, digest := range index {
		if manifest.BuildFiles[name] != digest {
			return false, errIntegrity("Core guard BGP output binding mismatch: %s", name)
		}
	}
	hard := "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
	digest, _, err := SHA256File(filepath.Join(replayDir, hard))
	if err != nil || manifest.BuildFiles[hard] != digest {
		return false, errIntegrity("Core guard hard evidence binding mismatch")
	}
	return manifest.CoreBlocks, nil
}

// ReadDiagnosticNormalized binds normalized files for a read-only diagnostic.
// Core requires its isolated raw directory.
func ReadDiagnosticNormalized(normDir, coreRawDir string) (map[string]string, error) {
	out := make(map[string]string)
	if err := bindNormalizedFiles(out, normDir, coreRawDir); err != nil {
		return nil, err
	}
	return out, nil
}

func bindNormalizedFiles(out map[string]string, normDir, coreRawDir string) error {
	for _, name := range []string{"manifest.json", "source-counts.tsv", "category-audit.tsv", "private.cidr.gz"} {
		if err := bindBuildFile(out, "normalized/"+name, filepath.Join(normDir, name)); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(filepath.Join(normDir, "manifest.json"))
	if err != nil {
		return errIntegrity("read normalized manifest: %v", err)
	}
	var norm struct {
		Schema string `json:"schema_version"`
		Sets   []struct {
			Path   string `json:"path"`
			SHA256 string `json:"normalized_sha256"`
		} `json:"sets"`
	}
	if err := json.Unmarshal(raw, &norm); err != nil || len(norm.Sets) == 0 {
		return errIntegrity("invalid normalized manifest")
	}
	switch norm.Schema {
	case "v42-normalized-v1":
		// Historical path retains the existing checks and representation.
		if coreRawDir != "" {
			return errIntegrity("expected Core normalized manifest")
		}
	case "v42-core-v1", "v42-core-v2":
		if coreRawDir == "" {
			return errIntegrity("Core normalized manifest requires isolated raw inputs")
		}
		if err := bgpindex.VerifyCoreNormalized(coreRawDir, normDir); err != nil {
			return errIntegrity("verify Core normalized manifest: %v", err)
		}
	default:
		return errIntegrity("invalid normalized manifest")
	}
	seen := make(map[string]bool)
	for _, entry := range norm.Sets {
		name := entry.Path
		if name == "" || strings.ContainsAny(name, "\\:") || filepath.IsAbs(name) ||
			filepath.ToSlash(filepath.Clean(name)) != name || strings.HasPrefix(name, "../") ||
			!strings.HasSuffix(name, ".cidr.gz") || seen[name] {
			return errIntegrity("invalid normalized set path: %q", name)
		}
		seen[name] = true
		key := "normalized/" + name
		if err := bindBuildFile(out, key, filepath.Join(normDir, filepath.FromSlash(name))); err != nil {
			return err
		}
		if out[key] != entry.SHA256 {
			return errIntegrity("normalized set digest mismatch: %s", name)
		}
	}
	if !seen["private.cidr.gz"] {
		return errIntegrity("normalized PRIVATE set missing")
	}
	return nil
}

// VerifyBuildReplay revalidates the supplied replay before policy execution. Its
// manifest is a local integrity binding, not a signature or a replacement for CAS.
func VerifyBuildReplay(inputsDir, dataDir, replayDir, lockPath, asOf string) error {
	return VerifyBuildReplayProfile(inputsDir, dataDir, replayDir, lockPath, asOf, false)
}

// VerifyBuildReplayProfile requires the caller to select the same prep profile
// that generated the replay. Historical callers cannot accept a Core-only replay.
func VerifyBuildReplayProfile(inputsDir, dataDir, replayDir, lockPath, asOf string, coreBlocks bool) error {
	return VerifyBuildReplayInventory(inputsDir, dataDir, replayDir, lockPath, asOf, coreBlocks, false)
}

// VerifyBuildReplayInventory requires the explicitly selected generation inventory.
func VerifyBuildReplayInventory(inputsDir, dataDir, replayDir, lockPath, asOf string, coreBlocks, coreUpstream bool, nativeOpt ...bool) error {
	native := len(nativeOpt) != 0 && nativeOpt[0]
	raw, err := os.ReadFile(filepath.Join(replayDir, "replay-digests.json"))
	if err != nil {
		return errIntegrity("missing replay digest manifest: %v", err)
	}
	var manifest DigestsManifest
	if err := json.Unmarshal(raw, &manifest); err != nil || manifest.Schema != "v42-replay-digests-v1" ||
		!manifest.StrictSHA256 || manifest.AsOf != asOf || manifest.VerifiedInputs <= 0 {
		return errIntegrity("invalid, non-strict or stale replay digest manifest")
	}
	if manifest.CoreBlocks != coreBlocks || manifest.CoreUpstream != coreUpstream || manifest.NativeUpstream != native || (native && coreUpstream) || ((coreUpstream || native) && !coreBlocks) {
		return errIntegrity("replay source profile mismatch")
	}
	n, err := verifyReplayInventory(inputsDir, lockPath, true, true, coreBlocks, coreUpstream, native)
	if err != nil {
		return err
	}
	inputs, err := buildInputBindingsInventory(inputsDir, dataDir, lockPath, coreBlocks, coreUpstream, native)
	if err != nil {
		return err
	}
	if n != manifest.VerifiedInputs || !maps.Equal(inputs, manifest.BuildInputs) {
		return errIntegrity("replay input binding mismatch")
	}
	files, err := buildReplayFilesInventory(replayDir, inputs, coreUpstream || native)
	if err != nil {
		return err
	}
	if !maps.Equal(files, manifest.BuildFiles) {
		return errIntegrity("replay output binding mismatch")
	}
	indexCount := 0
	for name, digest := range files {
		if strings.HasPrefix(name, "loo-bgp-index/") {
			indexCount++
			if manifest.BGPIndexFiles[name] != digest {
				return errIntegrity("replay BGP digest mismatch: %s", name)
			}
		}
	}
	if len(manifest.BGPIndexFiles) != indexCount || len(manifest.Sets) != len(buildReplaySets) {
		return errIntegrity("incomplete replay digest inventory")
	}
	for key, name := range buildReplaySets {
		entry, ok := manifest.Sets[key]
		if !ok || entry.File != name || files[name] == "" || files[name] != entry.FileSHA256 {
			return errIntegrity("replay interval file digest mismatch: %s", name)
		}
	}
	return nil
}
