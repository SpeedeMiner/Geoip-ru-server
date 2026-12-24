package fileutil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// SHA256BytesHex returns the lowercase SHA-256 digest of data.
func SHA256BytesHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA256File returns the lowercase SHA-256 digest and byte count of path.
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

// WriteAtomicLF writes already LF-terminated bytes through a sibling temp file.
func WriteAtomicLF(path string, data []byte) error {
	return WriteAtomicFile(path, data, 0o644)
}

// WriteAtomicFile atomically replaces path with data and the requested mode.
func WriteAtomicFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadJSON reads and unmarshals a JSON document from path.
func ReadJSON(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

// WriteJSONAtomic writes indented JSON followed by one LF through a temp file.
func WriteJSONAtomic(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomicFile(path, append(data, '\n'), mode)
}

// CopyFile copies src to dst, replacing an existing destination.
func CopyFile(src, dst string) error {
	return copyFile(src, dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o666)
}

// CopyFileExclusive copies src to a new destination with mode 0600.
func CopyFileExclusive(src, dst string) error {
	return copyFile(src, dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func copyFile(src, dst string, flags int, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, flags, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// FormatUTC formats UTC with +00:00, preserving the caller's fractional style.
// trimFraction matches Go's trailing-zero trimming; false matches Python's
// fixed microsecond precision for non-integral seconds.
func FormatUTC(t time.Time, trimFraction bool) string {
	t = t.UTC()
	if trimFraction {
		return t.Format("2006-01-02T15:04:05.999999+00:00")
	}
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05+00:00")
	}
	return t.Format("2006-01-02T15:04:05.000000+00:00")
}
