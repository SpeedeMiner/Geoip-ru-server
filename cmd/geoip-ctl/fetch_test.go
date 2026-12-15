package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDownloadPositionalBeforeFlags(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tg.txt")
	if err := os.WriteFile(p, []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"validate", "download", p, "--telegram"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("positional-first failed: code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"validate", "download", "--telegram", p}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("flag-first failed: code=%d stderr=%s", code, errBuf.String())
	}
	bad := filepath.Join(dir, "bad.html")
	_ = os.WriteFile(bad, []byte("<html>nope</html>"), 0o644)
	errBuf.Reset()
	if code := run([]string{"validate", "download", bad, "--telegram"}, &out, &errBuf); code == exitOK || !strings.Contains(errBuf.String(), "invalid upstream") {
		t.Fatalf("expected invalid upstream error, got code=%d stderr=%s", code, errBuf.String())
	}
}
