package replay

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

func ensureParentDir(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0755)
}

func writeBytesAtomicLF(path string, data []byte) error {
	return os.WriteFile(path, data, 0644)
}

func splitLinesLF(data []byte) []string {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func trimBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
}
