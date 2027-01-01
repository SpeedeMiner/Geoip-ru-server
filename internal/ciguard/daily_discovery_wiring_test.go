package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDailyDiscoveryAndCleanupWiring(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github/workflows/v42-daily-maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, required := range []string{
		"timeout 5m /tmp/geoip-ctl maint ru-blocked-fp-audit",
		"--ru-blocked-fp",
		"--ru-reachability",
		"--ru-vpn-tunnel",
		"V42_RU_VPN_NETNS_SCRIPT:",
		"openvpn iptables",
		"/dev/net/tun",
		"--rir-delegated",
		"delegated-ripencc-latest",
		"prepare-discovery-inputs",
		"--bgp-baseline",
		"--bgp-current",
		"--rir-transfers",
		"--official-publications-dir",
		"bgp_baseline_prev.json",
		"bgp_next_baseline.json",
		`if [[ "$rc" == 0 && "$DRY_RUN" != "true" && -s "$RUNNER_TEMP/v42-discovery/bgp_next_baseline.json" ]]; then`,
		"v42-official-publications.tsv",
	} {
		if !strings.Contains(wf, required) {
			t.Errorf("daily workflow missing %q", required)
		}
	}
	prod, err := os.ReadFile(filepath.Join(root, ".github/workflows/geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"ru-blocked-fp-audit",
		"--ru-vpn-tunnel",
		"--rir-delegated",
		"prepare-discovery-inputs",
		"--bgp-baseline",
		"--rir-transfers",
		"--official-publications-dir",
		"bgp_baseline_prev.json",
	} {
		if strings.Contains(string(prod), forbidden) {
			t.Errorf("production workflow contains %q", forbidden)
		}
	}
}
