package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePrePublishCLI(t *testing.T) {
	dir := t.TempDir()
	dat := filepath.Join(dir, "geoip_RU.dat")
	manifest := filepath.Join(dir, "manifest.json")
	quality := filepath.Join(dir, "quality.txt")
	for path, content := range map[string]string{dat: "broken protobuf", manifest: "{}", quality: "original\n"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	code := runValidate([]string{"pre-publish", "--geoip", dat, "--reference", dat,
		"--manifest", manifest, "--quality", quality, "--telegram-feed", filepath.Join(dir, "feed"),
		"--current-subnet-feed", filepath.Join(dir, "subnet"), "--confirmed-ip-records", filepath.Join(dir, "confirmed"),
		"--company-all", filepath.Join(dir, "all"), "--company-core", filepath.Join(dir, "core"),
		"--company-shared", filepath.Join(dir, "shared"), "--effective-blocked", filepath.Join(dir, "effective"),
		"--blocked-union", filepath.Join(dir, "union"), "--blocked-exact", filepath.Join(dir, "hard"),
		"--blocked-resolved", filepath.Join(dir, "resolved"), "--rir", filepath.Join(dir, "rir"),
	}, &stdout, &stderr)
	if code == exitOK || !strings.Contains(stderr.String(), "pre-publish validation") || stdout.Len() != 0 {
		t.Fatalf("expected fail-closed CLI, code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	raw, err := os.ReadFile(quality)
	if err != nil || string(raw) != "original\n" {
		t.Fatalf("quality changed: %q, %v", raw, err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runValidate([]string{"pre-publish"}, &stdout, &stderr); code == exitOK || !strings.Contains(stderr.String(), "--reference") {
		t.Fatalf("missing reference accepted: %d, %s", code, stderr.String())
	}
}
