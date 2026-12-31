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
}
