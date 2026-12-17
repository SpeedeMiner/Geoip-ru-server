package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIAuditNewSubcommandsWiring(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// ground-truth --validate-panel on repo panel -> exit 0
	panelPath := filepath.Join("..", "..", ".github", "eval", "v42-ground-truth-panel.tsv")
	if _, err := os.Stat(panelPath); err == nil {
		code := run([]string{"audit", "ground-truth", "--panel", panelPath, "--validate-panel"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("ground-truth --validate-panel failed: code=%d stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), `"ip_only_policy_sentinels"`) {
			t.Fatalf("unexpected ground-truth output: %s", stdout.String())
		}
	}

	// compaction invalid --limit=0 -> exit 1
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"audit", "compaction", "--limit", "0"}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("expected exit 1 for compaction --limit 0, got %d", code)
	}

	// cdn-public conflicting --fallback-only --edges -> exit 1
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"audit", "cdn-public", "--fallback-only", "--edges"}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("expected exit 1 for cdn-public --fallback-only --edges, got %d", code)
	}

	// geosite-compat missing required outputs -> exit 1
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"audit", "geosite-compat", "--as-of", "2026-12-10T00:00:00Z"}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("expected exit 1 for incomplete geosite-compat args, got %d", code)
	}
}
