package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnifiedPolicyWorkerWiring(t *testing.T) {
	root := repoRoot(t)
	for _, tc := range []struct {
		file      string
		required  []string
		forbidden []string
	}{
		{".github/scripts/verify_v41_publication_candidate.sh", []string{`go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl`}, []string{`--builder`, `source-health-availability`, `source-health-inventory`, `source-health-publication`}},
		{".github/scripts/v41_snapshot_replay_gate.sh", []string{`"$tools/geoip-ctl" replay`, `"$tools/geoip-ctl" drift-gate`}, nil},
		{".github/workflows/geoip-v41.yml", []string{`cp "$compiler_dir/sing-box" "$compiler_dir/mihomo" /tmp/geoip-ctl`}, nil},
	} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(tc.file)))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		if strings.Contains(text, "geoip-v37-builder") {
			t.Errorf("%s still references the retired builder", tc.file)
		}
		for _, want := range tc.required {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", tc.file, want)
			}
		}
		for _, forbidden := range tc.forbidden {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s contains retired self-exec wiring %q", tc.file, forbidden)
			}
		}
	}
}
