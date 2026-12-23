package replay

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFileHashCacheConcurrentAndChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	want, size, err := SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewFileHashCache()
	var wg sync.WaitGroup
	var results [32]struct {
		sum  string
		size int64
		err  error
	}
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i].sum, results[i].size, results[i].err = cache.SHA256File(path)
		}(i)
	}
	wg.Wait()
	for _, result := range results {
		if result.err != nil || result.sum != want || result.size != size {
			t.Fatalf("unexpected cached result: %+v", result)
		}
	}
	if err := os.WriteFile(path, []byte("modified"), 0644); err != nil {
		t.Fatal(err)
	}
	changed := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, changed, changed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.SHA256File(path); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("changed file accepted: %v", err)
	}
	if err := cache.verifyUnchanged(); err == nil {
		t.Fatal("changed cache accepted")
	}
}

func TestFileHashCacheCapturedBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	cache := NewFileHashCache()
	if err := cache.Capture(path); err != nil {
		t.Fatal(err)
	}
	digest, _, err := cache.SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, captured, err := cache.openCaptured(path, digest, 100)
	if err != nil || !captured {
		t.Fatalf("capture: %v %v", captured, err)
	}
	body, err := io.ReadAll(reader)
	reader.Close()
	if err != nil || string(body) != "original" {
		t.Fatalf("read: %q %v", body, err)
	}
	if _, _, err := cache.openCaptured(path, "wrong", 100); err == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, _, err := cache.openCaptured(path, digest, 1); err == nil {
		t.Fatal("oversize accepted")
	}
	if err := os.WriteFile(path, []byte("changed content"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.openCaptured(path, digest, 100); err == nil {
		t.Fatal("changed file accepted")
	}
}
