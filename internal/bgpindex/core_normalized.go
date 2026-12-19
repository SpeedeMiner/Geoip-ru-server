package bgpindex

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func isCoreID(id string) bool {
	switch id {
	case "iana-global-exceptions", "iana-non-global", "loyalsoldier-private":
		return true
	}
	return false
}

func checkCoreInventory(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 2 && len(entries) != 3 {
		return fmt.Errorf("Core requires two IANA files and optionally one historical PRIVATE file")
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || (entry.Name() != normalizedFiles["iana-global-exceptions"] && entry.Name() != normalizedFiles["iana-non-global"] && entry.Name() != normalizedFiles["loyalsoldier-private"]) {
			return fmt.Errorf("unexpected Core raw entry %q", entry.Name())
		}
	}
	return nil
}

// ExtractCoreNormalized requires an isolated raw directory containing only
// the two IANA files and, for historical replay, the legacy PRIVATE file.
func ExtractCoreNormalized(inDir, outDir string) error {
	return extractNormalized(inDir, outDir, true)
}

// VerifyCoreNormalized verifies the canonical v42-core-v1 representation against
// its raw inputs. Reconstructing the expected small Core tree checks every key,
// category, path, byte count, digest, statistic and PRIVATE interval. It never
// follows paths from an untrusted manifest. This is not a replacement for
// external verification of the pinned raw inputs.
func VerifyCoreNormalized(inDir, outDir string) error {
	tmp, err := os.MkdirTemp("", "geoip-core-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	expected := filepath.Join(tmp, "normalized")
	if err := ExtractCoreNormalized(inDir, expected); err != nil {
		return err
	}
	return filepath.WalkDir(outDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(outDir, path)
		if err != nil {
			return err
		}
		wantPath := filepath.Join(expected, rel)
		want, err := os.Lstat(wantPath)
		if err != nil || entry.Type() != want.Mode().Type() {
			return fmt.Errorf("unexpected normalized entry %q", rel)
		}
		if entry.IsDir() {
			gotEntries, err := os.ReadDir(path)
			if err != nil {
				return err
			}
			wantEntries, err := os.ReadDir(wantPath)
			if err != nil || len(gotEntries) != len(wantEntries) {
				return fmt.Errorf("incomplete normalized directory %q", rel)
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("non-regular normalized entry %q", rel)
		}
		info, err := entry.Info()
		if err != nil || info.Size() != want.Size() {
			return fmt.Errorf("normalized size mismatch %q", rel)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(wantPath)
		if err != nil || !bytes.Equal(got, body) {
			return fmt.Errorf("normalized bytes mismatch %q", rel)
		}
		return nil
	})
}
