package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
)

const (
	ReleaseManifestName = "geoip_RU_v41_release_manifest.json"
	SchemaV1Legacy      = 1
	SchemaV2            = 2
	SchemaRIS           = 3
	RISInputsName       = "v41-riswhois-inputs.tar.gz"
	RUMRSName           = "geoip_RU.mrs"
	MaxAssetBytes       = 128 << 20
	MaxManifestBytes    = 16384
)

var (
	PrivateMRSAssets = []string{"geoip_PRIVATE.mrs", "geoip_PRIVATE.mrs.sha256sum"}
	LegacyCoreAssets = []string{
		"geoip_RU.dat", "geoip_RU.dat.sha256sum",
		"geoip_RU.srs", "geoip_RU.srs.sha256sum",
		"geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum",
	}
	LegacyCoreAssetsWithMRS   = append(slices.Clone(LegacyCoreAssets), RUMRSName, RUMRSName+".sha256sum")
	LegacyPlaintextCoreAssets = append(slices.Clone(LegacyCoreAssetsWithMRS), "geoip_RU.txt", "geoip_RU.txt.sha256sum")
	SplitPlaintextCoreAssets  = append(slices.Clone(LegacyPlaintextCoreAssets), "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum")
	CoreAssets                = slices.Clone(SplitPlaintextCoreAssets)
	InputAndAuditAssets       = []string{
		"geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt", "geoip_RU_input_provenance.tsv",
		"as-ip-blocks.tar.gz", "v41-registry-inputs.tar.gz", "v41-upstream-inputs.tar.gz",
		"v41-block-inputs.tar.gz",
	}
	LegacySnapshotAssets             = append(slices.Clone(LegacyCoreAssets), InputAndAuditAssets...)
	LegacySnapshotAssetsV2           = append(slices.Clone(LegacyCoreAssetsWithMRS), InputAndAuditAssets...)
	LegacyPlaintextSnapshotAssets    = append(slices.Clone(LegacyPlaintextCoreAssets), InputAndAuditAssets...)
	SnapshotAssets                   = append(slices.Clone(CoreAssets), InputAndAuditAssets...)
	LegacyRISSnapshotAssets          = append(slices.Clone(LegacySnapshotAssetsV2), RISInputsName)
	LegacyPlaintextRISSnapshotAssets = append(slices.Clone(LegacyPlaintextSnapshotAssets), RISInputsName)
	RISSnapshotAssets                = append(slices.Clone(SnapshotAssets), RISInputsName)

	releaseRepoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseRunIDRe   = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	releaseAttemptRe = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
)

// ReleaseAsset describes a single asset inside geoip_RU_v41_release_manifest.json.
type ReleaseAsset struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// ReleaseManifest mirrors geoip_RU_v41_release_manifest.json.
type ReleaseManifest struct {
	Assets       map[string]ReleaseAsset `json:"assets"`
	RunAttempt   int                     `json:"run_attempt"`
	Schema       int                     `json:"schema"`
	SourceCommit string                  `json:"source_commit"`
	WorkflowRun  string                  `json:"workflow_run"`
}

// RejectPrivateMRS fails if forbidden geoip_PRIVATE.mrs artifacts exist in dir.
func RejectPrivateMRS(dir string) error {
	for _, name := range PrivateMRSAssets {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("Forbidden v41 artifact: %s", name)
		}
	}
	return nil
}

// DescribeAsset computes size and SHA-256 for a non-empty file bounded by cap.
func DescribeAsset(path string, cap int64) (ReleaseAsset, error) {
	f, err := os.Open(path)
	if err != nil {
		return ReleaseAsset{}, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var size int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			size += int64(n)
			if size > cap {
				return ReleaseAsset{}, fmt.Errorf("oversize asset: %s", filepath.Base(path))
			}
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return ReleaseAsset{}, rerr
		}
	}
	if size == 0 {
		return ReleaseAsset{}, fmt.Errorf("empty asset: %s", filepath.Base(path))
	}
	return ReleaseAsset{
		Bytes:  size,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

// ExpectedInventory returns the exact asset filenames required for a schema version.
func ExpectedInventory(schema int, allowLegacy bool) ([]string, error) {
	switch schema {
	case SchemaV2:
		return SnapshotAssets, nil
	case SchemaRIS:
		return RISSnapshotAssets, nil
	case SchemaV1Legacy:
		if allowLegacy {
			return LegacySnapshotAssets, nil
		}
	}
	return nil, errors.New("invalid release manifest")
}

// BuildReleaseManifest constructs and validates a ReleaseManifest for dir without writing it.
func BuildReleaseManifest(dir, sourceSHA, repository, runID, runAttempt string) (*ReleaseManifest, []byte, error) {
	if err := RejectPrivateMRS(dir); err != nil {
		return nil, nil, err
	}
	if !commitSHA.MatchString(sourceSHA) || !releaseRepoRe.MatchString(repository) ||
		!releaseRunIDRe.MatchString(runID) || !releaseAttemptRe.MatchString(runAttempt) {
		return nil, nil, errors.New("invalid workflow build identity")
	}
	attempt, err := strconv.Atoi(runAttempt)
	if err != nil || attempt < 1 {
		return nil, nil, errors.New("invalid workflow build identity")
	}
	policyRaw, err := os.ReadFile(filepath.Join(dir, "geoip_RU_v41_manifest.json"))
	if err != nil {
		return nil, nil, err
	}
	var policyDoc map[string]json.RawMessage
	if err := json.Unmarshal(policyRaw, &policyDoc); err != nil {
		return nil, nil, fmt.Errorf("parse policy manifest: %w", err)
	}
	_, guarded := policyDoc["global_infrastructure_guard"]
	inventory := SnapshotAssets
	schema := SchemaV2
	if guarded {
		inventory = RISSnapshotAssets
		schema = SchemaRIS
	}
	files := make(map[string]ReleaseAsset, len(inventory))
	for _, name := range inventory {
		spec, derr := DescribeAsset(filepath.Join(dir, name), MaxAssetBytes)
		if derr != nil {
			return nil, nil, derr
		}
		files[name] = spec
	}
	if guarded {
		var guard struct {
			RISInputsSHA256 string `json:"ris_inputs_sha256"`
		}
		if err := json.Unmarshal(policyDoc["global_infrastructure_guard"], &guard); err != nil {
			return nil, nil, errors.New("policy manifest does not bind RIS snapshot")
		}
		if guard.RISInputsSHA256 != files[RISInputsName].SHA256 {
			return nil, nil, errors.New("policy manifest does not bind RIS snapshot")
		}
		tmpDir, terr := os.MkdirTemp("", "ris-verify-*")
		if terr != nil {
			return nil, nil, terr
		}
		defer os.RemoveAll(tmpDir)
		if err := RestoreRIS(filepath.Join(dir, RISInputsName), files[RISInputsName].SHA256, filepath.Join(tmpDir, "ris")); err != nil {
			return nil, nil, err
		}
	} else {
		if _, statErr := os.Lstat(filepath.Join(dir, RISInputsName)); statErr == nil {
			return nil, nil, errors.New("unbound RIS snapshot is forbidden")
		}
	}
	for i := 0; i < len(CoreAssets); i += 2 {
		name := CoreAssets[i]
		sidecar, rerr := os.ReadFile(filepath.Join(dir, name+".sha256sum"))
		if rerr != nil {
			return nil, nil, rerr
		}
		want := files[name].SHA256 + "  " + name + "\n"
		if string(sidecar) != want {
			return nil, nil, fmt.Errorf("checksum sidecar does not match %s", name)
		}
	}
	var outSHA, provSHA string
	_ = json.Unmarshal(policyDoc["output_sha256"], &outSHA)
	_ = json.Unmarshal(policyDoc["input_provenance_sha256"], &provSHA)
	if outSHA != files["geoip_RU.dat"].SHA256 || provSHA != files["geoip_RU_input_provenance.tsv"].SHA256 {
		return nil, nil, errors.New("policy manifest does not bind the DAT and input provenance")
	}
	manifest := &ReleaseManifest{
		Assets:       files,
		RunAttempt:   attempt,
		Schema:       schema,
		SourceCommit: sourceSHA,
		WorkflowRun:  fmt.Sprintf("https://github.com/%s/actions/runs/%s", repository, runID),
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	encoded = append(encoded, '\n')
	return manifest, encoded, nil
}

// CreateReleaseManifest creates and exclusively writes geoip_RU_v41_release_manifest.json in dir.
func CreateReleaseManifest(dir, sourceSHA, repository, runID, runAttempt string) ([]byte, error) {
	_, encoded, err := BuildReleaseManifest(dir, sourceSHA, repository, runID, runAttempt)
	if err != nil {
		return nil, err
	}
	dest := filepath.Join(dir, ReleaseManifestName)
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	_, werr := f.Write(encoded)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(dest)
		return nil, err
	}
	return encoded, nil
}

// ParseAndValidateReleaseManifest reads and validates a release manifest file
// against expected schema inventory and optional pinned SHA-256.
func ParseAndValidateReleaseManifest(manifestPath, expectedSHA string, allowLegacy bool) (*ReleaseManifest, error) {
	raw, err := readFileBounded(manifestPath, MaxManifestBytes)
	if err != nil {
		if err.Error() == fmt.Sprintf("%s exceeds limit", filepath.Base(manifestPath)) {
			return nil, errors.New("oversized release manifest")
		}
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("invalid release manifest")
	}
	if expectedSHA != "" && snapshotHash(raw) != expectedSHA {
		return nil, errors.New("release manifest SHA-256 mismatch")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, errors.New("invalid release manifest")
	}
	var schemaNum json.Number
	if err := json.Unmarshal(rawMap["schema"], &schemaNum); err != nil {
		return nil, errors.New("invalid release manifest")
	}
	schemaInt, err := strconv.Atoi(schemaNum.String())
	if err != nil {
		return nil, errors.New("invalid release manifest")
	}
	inventory, err := ExpectedInventory(schemaInt, allowLegacy)
	if err != nil {
		return nil, err
	}
	var m ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("invalid release manifest")
	}
	m.Schema = schemaInt
	if !releaseInventoryMatches(schemaInt, allowLegacy, inventory, m.Assets) {
		return nil, errors.New("invalid release manifest")
	}
	for name := range m.Assets {
		spec, ok := m.Assets[name]
		if !ok || spec.Bytes <= 0 || spec.Bytes > MaxAssetBytes || !isValidSHA256Hex(spec.SHA256) {
			return nil, errors.New("invalid release manifest")
		}
	}
	return &m, nil
}

func releaseInventoryMatches(schema int, allowLegacy bool, current []string, assets map[string]ReleaseAsset) bool {
	if inventoryHasAll(current, assets) {
		return true
	}
	var legacy [][]string
	switch schema {
	case SchemaV2:
		legacy = [][]string{LegacyPlaintextSnapshotAssets, LegacySnapshotAssetsV2}
	case SchemaRIS:
		legacy = [][]string{LegacyPlaintextRISSnapshotAssets, LegacyRISSnapshotAssets}
	case SchemaV1Legacy:
		if allowLegacy {
			legacy = [][]string{LegacySnapshotAssets}
		}
	}
	for _, inv := range legacy {
		if inventoryHasAll(inv, assets) {
			return true
		}
	}
	return false
}

func inventoryHasAll(inventory []string, assets map[string]ReleaseAsset) bool {
	if len(inventory) != len(assets) {
		return false
	}
	for _, name := range inventory {
		if _, ok := assets[name]; !ok {
			return false
		}
	}
	return true
}

// VerifyReleaseManifest checks dir contents against manifestPath.
func VerifyReleaseManifest(dir, manifestPath string, coreOnly, allowLegacy bool) (*ReleaseManifest, error) {
	if err := RejectPrivateMRS(dir); err != nil {
		return nil, err
	}
	m, err := ParseAndValidateReleaseManifest(manifestPath, "", allowLegacy)
	if err != nil {
		return nil, err
	}
	names := SnapshotAssets
	if coreOnly {
		names = CoreAssets
		if m.Schema == SchemaV1Legacy {
			names = LegacyCoreAssets
		} else if _, hasSplit := m.Assets["geoip_RU_v4.txt"]; !hasSplit {
			if _, hasText := m.Assets["geoip_RU.txt"]; hasText {
				names = LegacyPlaintextCoreAssets
			} else {
				names = LegacyCoreAssetsWithMRS
			}
		}
	} else if m.Schema == SchemaRIS {
		names = RISSnapshotAssets
		if _, hasSplit := m.Assets["geoip_RU_v4.txt"]; !hasSplit {
			if _, hasText := m.Assets["geoip_RU.txt"]; hasText {
				names = LegacyPlaintextRISSnapshotAssets
			} else {
				names = LegacyRISSnapshotAssets
			}
		}
	} else if m.Schema == SchemaV1Legacy {
		names = LegacySnapshotAssets
	} else if m.Schema == SchemaV2 {
		if _, hasSplit := m.Assets["geoip_RU_v4.txt"]; !hasSplit {
			if _, hasText := m.Assets["geoip_RU.txt"]; hasText {
				names = LegacyPlaintextSnapshotAssets
			} else {
				names = LegacySnapshotAssetsV2
			}
		}
	}
	checkRIS := false
	for _, name := range names {
		expected, ok := m.Assets[name]
		if !ok || expected.Bytes <= 0 || expected.Bytes > MaxAssetBytes {
			return nil, fmt.Errorf("invalid byte count for %s", name)
		}
		actual, derr := DescribeAsset(filepath.Join(dir, name), expected.Bytes)
		if derr != nil || actual != expected {
			return nil, fmt.Errorf("release asset mismatch: %s", name)
		}
		if name == RISInputsName {
			checkRIS = true
		}
	}
	if m.Schema == SchemaRIS && checkRIS {
		tmpDir, terr := os.MkdirTemp("", "ris-verify-*")
		if terr != nil {
			return nil, terr
		}
		defer os.RemoveAll(tmpDir)
		if err := RestoreRIS(filepath.Join(dir, RISInputsName), m.Assets[RISInputsName].SHA256, filepath.Join(tmpDir, "ris")); err != nil {
			return nil, err
		}
		policyRaw, rerr := os.ReadFile(filepath.Join(dir, "geoip_RU_v41_manifest.json"))
		if rerr != nil {
			return nil, rerr
		}
		var policyDoc struct {
			Guard struct {
				RISInputsSHA256 string `json:"ris_inputs_sha256"`
			} `json:"global_infrastructure_guard"`
		}
		if err := json.Unmarshal(policyRaw, &policyDoc); err != nil || policyDoc.Guard.RISInputsSHA256 != m.Assets[RISInputsName].SHA256 {
			return nil, errors.New("RIS asset not bound to policy manifest")
		}
	}
	return m, nil
}
