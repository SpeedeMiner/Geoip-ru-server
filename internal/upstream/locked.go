package upstream

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

var (
	lockedNameRe    = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
	lockedRawPathRe = regexp.MustCompile(`^/[^/]+/[^/]+/[0-9a-f]{40}/.+$`)
	lockedRelPathRe = regexp.MustCompile(`^/[^/]+/[^/]+/releases/download/([^/]+)/[^/]+$`)
)

// LockedSourceSpec matches one entry in a static source lock JSON.
type LockedSourceSpec struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// FetchLocked downloads immutable GitHub/raw locked inputs, verifies size & SHA-256, and records provenance.
func FetchLocked(lockPath, provenancePath, rootDir string, transfer TransferFunc) error {
	if rootDir == "" {
		rootDir = "."
	}
	if transfer == nil {
		transfer = DefaultTransfer
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}
	var entries map[string]LockedSourceSpec
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 {
		return errors.New("empty source lock")
	}
	names := make([]string, 0, len(entries))
	for k := range entries {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		spec := entries[name]
		u, perr := url.Parse(spec.URL)
		if perr != nil || !lockedNameRe.MatchString(name) || name == "." || name == ".." ||
			u.Scheme != "https" || (u.Host != "github.com" && u.Host != "raw.githubusercontent.com") ||
			u.RawQuery != "" || u.Fragment != "" || !sha256Re.MatchString(spec.SHA256) ||
			spec.Bytes <= 0 || spec.Bytes > AssetCap {
			return fmt.Errorf("invalid source lock entry: %q", name)
		}
		immutable := false
		if u.Host == "raw.githubusercontent.com" {
			immutable = lockedRawPathRe.MatchString(u.Path)
		} else {
			if m := lockedRelPathRe.FindStringSubmatch(u.Path); len(m) == 2 && m[1] != "latest" {
				immutable = true
			}
		}
		if !immutable {
			return fmt.Errorf("unversioned source URL for %s", name)
		}
		tmpDir, err := os.MkdirTemp(rootDir, ".locked-*")
		if err != nil {
			return err
		}
		part := filepath.Join(tmpDir, "download")
		terr := transfer(spec.URL, part, spec.Bytes, false)
		if terr != nil {
			_ = os.RemoveAll(tmpDir)
			return terr
		}
		data, rerr := os.ReadFile(part)
		if rerr != nil {
			_ = os.RemoveAll(tmpDir)
			return rerr
		}
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if int64(len(data)) != spec.Bytes || actual != spec.SHA256 {
			_ = os.RemoveAll(tmpDir)
			return fmt.Errorf("locked source %s size or SHA-256 mismatch (sha256=%s)", name, actual)
		}
		if err := os.Rename(part, filepath.Join(rootDir, name)); err != nil {
			_ = os.RemoveAll(tmpDir)
			return err
		}
		_ = os.RemoveAll(tmpDir)

		pf, err := os.OpenFile(provenancePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, werr := fmt.Fprintf(pf, "LOCKED %s\t%s\t%s\t%s\t%d\tdownloaded\n", name, name, spec.URL, actual, spec.Bytes)
		cerr := pf.Close()
		if err := errors.Join(werr, cerr); err != nil {
			return err
		}
	}
	return nil
}
