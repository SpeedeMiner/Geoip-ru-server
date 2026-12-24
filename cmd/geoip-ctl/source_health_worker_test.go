package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/sourcehealth/worker"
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
			if err := worker.Run(tc.command, []string{req, dir}); err != nil {
				t.Fatal(err)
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
			if err := worker.Run(tc.command, nil); err == nil {
				t.Fatal("missing arguments accepted")
			}
		})
	}
}
