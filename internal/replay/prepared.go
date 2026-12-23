package replay

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
)

// PreparedReplay is an in-process handoff produced only by a successful strict
// native replay. It is never serialized or accepted from an external directory.
type PreparedReplay struct {
	options       Options
	asOf, dataDir string
	cache         *FileHashCache
}

// PreparedReplay returns the optional handoff from a successful Run.
func (m *DigestsManifest) PreparedReplay() *PreparedReplay {
	if m == nil {
		return nil
	}
	return m.prepared
}

// Validate checks the handoff belongs to this build and that its cached files
// have not changed. External replay directories must use full inventory verification.
func (p *PreparedReplay) Validate(inputsDir, dataDir, replayDir, lockFile, asOf string, coreBlocks, coreUpstream, nativeUpstream bool) error {
	if p == nil || p.cache == nil || !coreBlocks || coreUpstream || !nativeUpstream || asOf != p.asOf {
		return errIntegrity("prepared replay profile or date mismatch")
	}
	for _, pair := range [][2]string{{inputsDir, p.options.InputsDir}, {dataDir, p.dataDir}, {replayDir, p.options.OutDir}, {lockFile, p.options.LockFile}} {
		if pair[0] == "" && pair[1] == "" {
			continue
		}
		if pair[0] == "" || pair[1] == "" {
			return errIntegrity("prepared replay path mismatch")
		}
		a, err1 := filepath.Abs(pair[0])
		b, err2 := filepath.Abs(pair[1])
		if err1 != nil || err2 != nil || a != b {
			return errIntegrity("prepared replay path mismatch: %s", pair[0])
		}
	}
	return p.cache.verifyUnchanged()
}

// HashFile reuses the replay's verified file hashes for snapshot binding.
func (p *PreparedReplay) HashFile(path string) (string, error) {
	if p == nil || p.cache == nil {
		return "", fmt.Errorf("missing prepared replay")
	}
	sum, _, err := p.cache.SHA256File(path)
	return sum, err
}

// OpenVerified returns the immutable bytes used for a captured file's hash.
func (p *PreparedReplay) OpenVerified(path, digest string, limit int64) (io.ReadCloser, bool, error) {
	if p == nil || p.cache == nil {
		return nil, false, nil
	}
	return p.cache.openCaptured(path, digest, limit)
}

func (c *FileHashCache) verifyUnchanged() error {
	c.mu.Lock()
	paths := make([]string, 0, len(c.files))
	for path := range c.files {
		paths = append(paths, path)
	}
	c.mu.Unlock()
	sort.Strings(paths)
	for _, path := range paths {
		if _, _, err := c.SHA256File(path); err != nil {
			return errIntegrity("prepared replay file changed: %v", err)
		}
	}
	return nil
}
