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
	"strings"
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

// VerifyLockedInputs validates all entries of inputs.lock.json (if present) or
// explicit lockPath inside inputsDir, failing closed with exit code 2.
func VerifyLockedInputs(inputsDir, lockPath string, strict bool) (int, error) {
	if lockPath == "" {
		candidate := filepath.Join(inputsDir, "inputs.lock.json")
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			lockPath = candidate
		}
	}
	if lockPath == "" {
		if strict {
			return verifyProvenanceTSV(inputsDir)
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
	baseDir := filepath.Dir(lockPath)
	for rel, spec := range entries {
		normRel := filepath.ToSlash(rel)
		if strings.HasPrefix(normRel, "/") || strings.Contains(normRel, "..") {
			return checked, errIntegrity("unsafe relative path in lock file: %s", normRel)
		}
		want := ""
		switch v := spec.(type) {
		case string:
			want = strings.ToLower(v)
		case map[string]any:
			if s, ok := v["sha256"].(string); ok {
				want = strings.ToLower(s)
			}
		}
		if len(want) != 64 {
			if strict {
				return checked, errIntegrity("invalid or missing sha256 for %s in lock file", normRel)
			}
			continue
		}
		target := filepath.Join(baseDir, filepath.FromSlash(normRel))
		got, _, err := SHA256File(target)
		if err != nil {
			return checked, errIntegrity("missing locked input %s: %w", normRel, err)
		}
		if got != want {
			return checked, errIntegrity("SHA-256 mismatch for %s: got %s, want %s", normRel, got, want)
		}
		checked++
	}
	return checked, nil
}

func verifyProvenanceTSV(inputsDir string) (int, error) {
	provPath := filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv")
	raw, err := os.ReadFile(provPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// No lock or provenance file present in inputsDir; caller decides if required.
			return 0, nil
		}
		return 0, errIntegrity("failed to read provenance %s: %w", filepath.ToSlash(provPath), err)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return 0, nil
	}
	header := strings.Split(lines[0], "\t")
	fileCol, shaCol := -1, -1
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
		}
	}
	if fileCol == -1 || shaCol == -1 {
		return 0, nil
	}
	checked := 0
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) <= fileCol || len(fields) <= shaCol {
			continue
		}
		name := filepath.ToSlash(strings.TrimSpace(fields[fileCol]))
		want := strings.ToLower(strings.TrimSpace(fields[shaCol]))
		if name == "" || len(want) != 64 || strings.Contains(name, "..") {
			continue
		}
		target := filepath.Join(inputsDir, filepath.FromSlash(name))
		if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() {
			continue
		}
		got, _, err := SHA256File(target)
		if err != nil {
			return checked, errIntegrity("failed reading %s: %w", name, err)
		}
		if got != want {
			return checked, errIntegrity("provenance SHA-256 mismatch for %s: got %s, want %s", name, got, want)
		}
		checked++
	}
	return checked, nil
}
