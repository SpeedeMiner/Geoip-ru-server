package maint

import (
	"fmt"
	"os"
	"path/filepath"
)

// copyManagedState validates all available authoritative files before copying any.
func copyManagedState(srcDir, dstDir string, files []string) error {
	staged := make(map[string][]byte)
	for _, name := range files {
		src := filepath.Join(srcDir, name)
		b, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read state %s: %w", name, err)
		}
		if _, err := DecodeStateJSONStrict(b); err != nil {
			return fmt.Errorf("corrupt state %s: %w", name, err)
		}
		staged[name] = b
	}
	for name, b := range staged {
		dst := filepath.Join(dstDir, name)
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
	}
	return nil
}
