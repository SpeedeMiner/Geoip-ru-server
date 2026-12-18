package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	historicalBlockManifestSHA = "d85566c3e15ab92efca739aed02054b35a33462e4bf87eed5afd30c98951e00e"
	historicalBlockSource      = "ca264d5c053e0f0eae85c352c7ec29b954ad8062"
	blockControlProvenance     = "geoip_RU_input_provenance.tsv"
	blockControlArchive        = "v41-block-inputs.tar.gz"
	blockControlSubnet         = "antifilter-subnet.lst"
)

// addHistoricalBlockControl restores authenticated historical advisory bytes only
// into the isolated PR comparator. The candidate's subnet remains common.
func addHistoricalBlockControl(control, inputs, work, coreRows, manifestSHA, source string) (map[string]any, error) {
	manifest, err := replay.ParseAndValidateReleaseManifest(filepath.Join(control, replay.ReleaseManifestName), manifestSHA, false)
	if err != nil {
		return nil, err
	}
	if manifest.SourceCommit != source {
		return nil, integrityErr("historical block control source mismatch")
	}
	for _, name := range []string{blockControlProvenance, blockControlArchive} {
		expected, ok := manifest.Assets[name]
		if !ok {
			return nil, integrityErr("historical block control asset missing: %s", name)
		}
		actual, err := replay.DescribeAsset(filepath.Join(control, name), expected.Bytes)
		if err != nil || actual != expected {
			return nil, integrityErr("historical block control asset mismatch: %s", name)
		}
	}
	restored := filepath.Join(work, "historical-block")
	if _, err := replay.RestoreBundle(filepath.Join(control, blockControlProvenance), filepath.Join(control, blockControlArchive), restored, replay.BundleScopeBlock, ""); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(control, blockControlProvenance))
	if err != nil {
		return nil, err
	}
	rows := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(rows) < 2 || !strings.HasPrefix(coreRows, rows[0]+"\n") {
		return nil, integrityErr("historical block control provenance header mismatch")
	}
	members := make(map[string]bool)
	for _, name := range replay.BlockBundleMembers {
		if name != blockControlSubnet {
			members[name] = true
		}
	}
	var appended strings.Builder
	seen := make(map[string]bool)
	for _, row := range rows[1:] {
		fields := strings.Split(row, "\t")
		if len(fields) != 6 {
			return nil, integrityErr("malformed historical block provenance")
		}
		name := fields[1]
		if !members[name] {
			continue
		}
		if seen[name] || strings.Contains(coreRows, "\t"+name+"\t") {
			return nil, integrityErr("duplicate historical block control member: %s", name)
		}
		seen[name] = true
		if err := copyFile(filepath.Join(restored, name), filepath.Join(inputs, name)); err != nil {
			return nil, err
		}
		appended.WriteString(row + "\n")
	}
	if len(seen) != len(members) {
		return nil, integrityErr("incomplete historical block control inventory: %d/%d", len(seen), len(members))
	}
	return map[string]any{
		"release_manifest_sha256": manifestSHA,
		"source_commit":           source,
		"archive_sha256":          manifest.Assets[blockControlArchive].SHA256,
		"provenance_sha256":       manifest.Assets[blockControlProvenance].SHA256,
		"rows":                    appended.String(),
	}, nil
}

func historicalBlockRows(controlReport map[string]any) (string, error) {
	rows, ok := controlReport["rows"].(string)
	if !ok || rows == "" {
		return "", fmt.Errorf("missing historical block control rows")
	}
	delete(controlReport, "rows")
	return rows, nil
}
