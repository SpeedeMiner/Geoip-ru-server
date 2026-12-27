package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Exercise the existing staging preflight without Git access or publication.
// Binding and digest checks are covered by the preceding health verification.
func TestPublicationStagingBlockProfiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX staging integration test runs on Linux CI")
	}
	script := filepath.Join(repoRoot(t), ".github", "scripts", "publish_v41_git_refs.sh")
	required := strings.Fields(`
		V41_OUTPUT_FILE OUTPUT_SHA_FILE CATEGORY_FILE SOURCE_FILE SOURCE_COUNTS CATEGORY_AUDIT
		V41_QUALITY_REPORT QUALITY_REPORT V41_METRICS V41_PREFIX_PROVENANCE V41_BLOCKED_PROVENANCE
		V41_BLOCKED_FILE V41_BLOCKED_SHA V41_MANIFEST ASN_MANIFEST COMPANY_ASN_MANIFEST
		COMPANY_ASN_PREFIXES CORE_COMPANY_PREFIXES SHARED_INFRASTRUCTURE_PREFIXES COMPANY_ASN_POLICY
		REGIONAL_ORIGIN_PREFIXES COMPANY_ASN_REGISTRY BLOCKED_IP_EXACT_INPUT BLOCKED_IPRESOLVE_ONLY_INPUT
		ASN_STATS RU_PREFIX_INPUT RU_ASN_REGISTRY BY_KZ_ASN_REGISTRY RIR_PREFIX_INPUT RIR_STATS
		RIR_RUKZBY_PREFIX_INPUT RIR_RUKZBY_STATS BLOCKED_IP_INPUT
		BLOCKED_IP_SHA_FILE BLOCKED_REVIEW_INPUT BLOCKED_STATS_INPUT BLOCKED_CHECKSUMS_INPUT
		INPUT_PROVENANCE INPUT_PROVENANCE_SHA ADVISORY_EXTRA_INPUT REGISTRY_INPUTS_SHA UPSTREAM_INPUTS_SHA
		BLOCK_INPUTS_SHA RELEASE_MANIFEST
	`)
	for _, tc := range []struct {
		name, policy, mode, missing string
		legacyBlocks, want          bool
	}{
		{"core blocks only", `{"core_blocks":true}`, "v42", "", false, false},
		{"core generation without advisory", `{"core_blocks":true,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v1"}`, "v42", "ADVISORY_EXTRA_INPUT", false, true},
		{"native generation without advisory", `{"core_blocks":true,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2"}`, "v42", "ADVISORY_EXTRA_INPUT", false, true},
		{"legacy normalized missing ADVISORY_EXTRA", `{"core_blocks":true,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-normalized-v1"}`, "v42", "ADVISORY_EXTRA_INPUT", false, false},
		{"mixed upstream profile", `{"core_blocks":true,"source_profile":"legacy","pipeline_contract":"v42-core-v1"}`, "v42", "ADVISORY_EXTRA_INPUT", false, false},
		{"empty policy", `{}`, "v42", "", true, false},
		{"explicit core_blocks false", `{"core_blocks":false}`, "v42", "", true, false},
		{"legacy mode empty policy", `{}`, "legacy", "", true, false},
		{"empty policy missing advisory", `{}`, "v42", "", false, false},
		{"core missing hard", `{"core_blocks":true,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v1"}`, "v42", "BLOCKED_IP_EXACT_INPUT", false, false},
		{"core missing normalized manifest", `{"core_blocks":true,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v1"}`, "v42", "normalized/manifest.json", false, false},
		{"invalid marker", `{"core_blocks":"true"}`, "v42", "", false, false},
		{"core legacy mismatch", `{"core_blocks":true}`, "legacy", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) {
				t.Helper()
				if name == tc.missing {
					return
				}
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", script, "--check-only")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "V42_PIPELINE_MODE="+tc.mode)
			for _, name := range required {
				cmd.Env = append(cmd.Env, name+"="+name)
				body := "fixture"
				if name == "V41_MANIFEST" {
					body = tc.policy
				}
				write(name, body)
			}
			for _, name := range []string{"PROVENANCE_FILE", "KY_STANDARD_V4_INPUT", "KY_STANDARD_V6_INPUT", "KY_SERVICES_INPUT", "HXEHEX_IP_INPUT", "ESCAPINGWORM_OPERATOR_INPUT"} {
				cmd.Env = append(cmd.Env, name+"="+name)
				if tc.mode == "legacy" {
					write(name, "fixture")
				}
			}
			for _, name := range []string{"BLOCKED_BASELINE_INPUT", "BLOCKED_IPSUM_INPUT"} {
				cmd.Env = append(cmd.Env, name+"="+name)
				if tc.legacyBlocks {
					write(name, "fixture")
				}
			}
			for _, name := range []string{
				"geoip_RU_company_asn_registry.sha256sum", "geoip_RU.srs", "geoip_RU.srs.sha256sum",
				"geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum",
				"normalized/manifest.json",
			} {
				write(name, "fixture")
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want || strings.Contains(string(out), "PUBLICATION_STAGING_PREFLIGHT: PASS") != tc.want {
				t.Fatalf("want success=%v, got %v: %s", tc.want, err, out)
			}
		})
	}
}
