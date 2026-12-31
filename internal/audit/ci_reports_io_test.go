package audit

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectProviderSnapshotInterruptedRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n1.2.3.0/24\n")
		_ = rw.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()
	dir := t.TempDir()
	catalog := filepath.Join(dir, "catalog.json")
	out := filepath.Join(dir, "snapshot.gz")
	raw, _ := json.Marshal(map[string]any{"providers": []any{map[string]any{"name": "test", "urls": []string{srv.URL}}}})
	if err := os.WriteFile(catalog, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CollectProviderSnapshot(catalog, out); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	var snap struct {
		Providers map[string]struct {
			Status string   `json:"status"`
			CIDRs  []string `json:"cidrs"`
		} `json:"providers"`
	}
	if err := json.NewDecoder(gz).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	if p := snap.Providers["test"]; p.Status != "UNAVAILABLE" || len(p.CIDRs) != 0 {
		t.Fatalf("unexpected provider: %+v", p)
	}
}

func TestWriteGzipJSONComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.gz")
	if err := writeGzipJSON(path, map[string]string{"value": strings.Repeat("x", 10000)}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	var got map[string]string
	if err := json.NewDecoder(gz).Decode(&got); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := gz.Read(buf); err == nil || err.Error() != "EOF" {
		t.Fatalf("gzip trailer: %v", err)
	}
	if got["value"] != strings.Repeat("x", 10000) {
		t.Fatal("incorrect content")
	}
}
