package main

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoveryFlagsReachAudit(t *testing.T) {
	oldTransport := http.DefaultTransport
	http.DefaultTransport = asnDryRunTransport{}
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	for _, flag := range []string{"--bgp-baseline", "--bgp-current", "--rir-delegated", "--rir-transfers", "--official-publications-dir"} {
		t.Run(flag, func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "missing-feed")
			var out, stderr bytes.Buffer
			args := []string{"asn-audit", "--data-dir", "../../.github/data", "--state", filepath.Join(t.TempDir(), "state.json"), "--max-monitor", "1", "--max-discovery-queries", "0", "--max-research", "0", flag, missing}
			if code := runMaint(args, &out, &stderr); code != exitIOError || !strings.Contains(stderr.String(), missing) {
				t.Fatalf("feed did not reach audit: code=%d stderr=%s", code, stderr.String())
			}
		})
	}
}

func TestDiscoveryFlagsRejectOtherModes(t *testing.T) {
	flags := []string{"--bgp-baseline", "--bgp-current", "--rir-delegated", "--rir-transfers", "--official-publications-dir"}
	modes := [][]string{{"--incremental-known"}, {"--research-imported"}, {"--due-recheck"}, {"--import-candidates", "file"}, {"--incremental-seeds", "file"}, {"--incremental-rir", "file"}}
	for _, flag := range flags {
		for _, mode := range modes {
			t.Run(flag+"/"+mode[0], func(t *testing.T) {
				var out, stderr bytes.Buffer
				args := append([]string{"asn-audit", flag, "feed"}, mode...)
				if code := runMaint(args, &out, &stderr); code != exitIOError || !strings.Contains(stderr.String(), "coverage discovery feeds require normal audit mode") {
					t.Fatalf("code=%d stderr=%s", code, stderr.String())
				}
			})
		}
	}
}
