package fileutil

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileHelpersPreserveBytesAndModes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "report.json")
	if err := WriteJSONAtomic(path, map[string]string{"tag": "<value>"}, 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{\n  \"tag\": \"\\u003cvalue\\u003e\"\n}\n" {
		t.Fatalf("unexpected JSON bytes: %q", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected file mode: %v, %v", info, err)
	}
	var decoded map[string]string
	if err := ReadJSON(path, &decoded); err != nil || decoded["tag"] != "<value>" {
		t.Fatalf("JSON round trip failed: %#v, %v", decoded, err)
	}
	if got := SHA256BytesHex([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("unexpected SHA-256 digest: %s", got)
	}
}

func TestCopyFileOverwriteAndExclusiveModes(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CopyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(dst); string(data) != "source" {
		t.Fatalf("CopyFile did not replace destination: %q", data)
	}
	if err := CopyFileExclusive(src, dst); err == nil {
		t.Fatal("CopyFileExclusive replaced an existing destination")
	}
}

func TestFormatUTCStyles(t *testing.T) {
	instant := time.Date(2026, time.December, 24, 18, 30, 0, 120_000_000, time.FixedZone("offset", 3600))
	if got := FormatUTC(instant, false); got != "2026-12-24T17:30:00.120000+00:00" {
		t.Fatalf("fixed precision UTC = %q", got)
	}
	if got := FormatUTC(instant, true); got != "2026-12-24T17:30:00.12+00:00" {
		t.Fatalf("trimmed precision UTC = %q", got)
	}
}
