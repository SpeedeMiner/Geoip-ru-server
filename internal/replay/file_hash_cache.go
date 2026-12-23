package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// FileHashCache shares hashes within one replay. Files must remain immutable
// after their first hash. A changed file identity, size or timestamp fails
// closed instead of returning a stale digest.
type FileHashCache struct {
	mu      sync.Mutex
	files   map[string]*cachedFileHash
	capture map[string]bool
}

type cachedFileHash struct {
	done   chan struct{}
	info   os.FileInfo
	digest string
	size   int64
	err    error
	data   []byte
}

func NewFileHashCache() *FileHashCache {
	return &FileHashCache{files: make(map[string]*cachedFileHash), capture: make(map[string]bool)}
}

// Capture retains selected verified files for policy parsing in the same run.
func (c *FileHashCache) Capture(path string) error {
	key, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.files[key]; exists {
		return fmt.Errorf("file already hashed: %s", path)
	}
	if c.capture == nil {
		c.capture = make(map[string]bool)
	}
	c.capture[key] = true
	return nil
}

func sameHashFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// SHA256File returns the hash of a regular file, sharing concurrent reads.
func (c *FileHashCache) SHA256File(path string) (string, int64, error) {
	if c == nil {
		return SHA256File(path)
	}
	key, err := filepath.Abs(path)
	if err != nil {
		return "", 0, err
	}
	info, err := os.Stat(key)
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("hash file %s: missing or non-regular", path)
	}
	c.mu.Lock()
	if c.files == nil {
		c.files = make(map[string]*cachedFileHash)
	}
	if entry, ok := c.files[key]; ok {
		c.mu.Unlock()
		<-entry.done
		if entry.err != nil {
			return "", 0, entry.err
		}
		if !sameHashFile(entry.info, info) {
			return "", 0, fmt.Errorf("file changed after hashing: %s", path)
		}
		return entry.digest, entry.size, nil
	}
	entry := &cachedFileHash{done: make(chan struct{}), info: info}
	c.files[key] = entry
	capture := c.capture[key]
	c.mu.Unlock()
	if capture {
		const limit = 512 << 20
		if info.Size() > limit {
			entry.err = fmt.Errorf("captured file exceeds size limit: %s", path)
		} else {
			var f *os.File
			f, entry.err = os.Open(key)
			if entry.err == nil {
				entry.data, entry.err = io.ReadAll(io.LimitReader(f, limit+1))
				_ = f.Close()
				if entry.err == nil && int64(len(entry.data)) != info.Size() {
					entry.err = fmt.Errorf("captured file size changed: %s", path)
				}
				if entry.err == nil {
					sum := sha256.Sum256(entry.data)
					entry.digest, entry.size = hex.EncodeToString(sum[:]), int64(len(entry.data))
				}
			}
		}
	} else {
		entry.digest, entry.size, entry.err = SHA256File(key)
	}
	if after, statErr := os.Stat(key); statErr != nil || !sameHashFile(info, after) {
		entry.err = fmt.Errorf("file changed while hashing: %s", path)
	}
	close(entry.done)
	return entry.digest, entry.size, entry.err
}

// openCaptured returns a reader over the exact bytes used for the cached hash.
func (c *FileHashCache) openCaptured(path, digest string, limit int64) (io.ReadCloser, bool, error) {
	key, err := filepath.Abs(path)
	if err != nil {
		return nil, false, err
	}
	c.mu.Lock()
	captured := c.capture[key]
	c.mu.Unlock()
	if !captured {
		return nil, false, nil
	}
	sum, size, err := c.SHA256File(key)
	if err != nil {
		return nil, true, err
	}
	if sum != digest || size > limit {
		return nil, true, fmt.Errorf("captured file binding mismatch: %s", path)
	}
	c.mu.Lock()
	entry := c.files[key]
	c.mu.Unlock()
	return io.NopCloser(bytes.NewReader(entry.data)), true, nil
}

func hashReplayFile(path string, caches ...*FileHashCache) (string, int64, error) {
	if len(caches) != 0 && caches[0] != nil {
		return caches[0].SHA256File(path)
	}
	return SHA256File(path)
}
