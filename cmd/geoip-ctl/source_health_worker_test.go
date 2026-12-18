package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSourceHealthWorkerCommands(t *testing.T) {
	for _, tc := range []struct{ command, output string }{
		{"source-health-availability", "health-availability.json"},
		{"source-health-inventory", "health.json"},
		{"source-health-publication", "health-publication.json"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			dir := t.TempDir()
			req := filepath.Join(dir, "request.json")
			if err := os.WriteFile(req, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if code := run([]string{tc.command, req, dir}, os.Stdout, os.Stderr); code != exitOK {
				t.Fatalf("exit %d", code)
			}
			raw, err := os.ReadFile(filepath.Join(dir, tc.output))
			if err != nil {
				t.Fatal(err)
			}
			var result map[string]json.RawMessage
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatal(err)
			}
			if tc.command == "source-health-inventory" && result["error"] == nil {
				t.Fatal("invalid inventory must fail closed")
			}
			if code := run([]string{tc.command}, os.Stdout, os.Stderr); code == exitOK {
				t.Fatal("missing arguments accepted")
			}
		})
	}
}
