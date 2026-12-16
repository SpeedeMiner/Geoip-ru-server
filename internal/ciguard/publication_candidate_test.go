package ciguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestPublicationCandidateScript exercises verify_v41_publication_candidate.sh with mock
// geoip-ctl, git, and curl binaries to verify strict fail-closed ordering (Linux CI only).
func TestPublicationCandidateScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash integration test runs on Linux CI")
	}
	root := repoRoot(t)
	scriptSrc := filepath.Join(root, ".github", "scripts", "verify_v41_publication_candidate.sh")

	tmp := t.TempDir()
	cand := filepath.Join(tmp, "candidate")
	scripts := filepath.Join(tmp, ".github", "scripts")
	binDir := filepath.Join(tmp, "bin")
	prev := filepath.Join(tmp, "previous")
	assets := filepath.Join(tmp, "snapshot-assets")
	runner := filepath.Join(tmp, "runner")
	for _, d := range []string{cand, filepath.Join(scripts, "geoip-v37-builder"), binDir, prev, assets, runner} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rawScript, err := os.ReadFile(scriptSrc)
	if err != nil {
		t.Fatal(err)
	}
	scriptCopy := filepath.Join(scripts, "verify_v41_publication_candidate.sh")
	_ = os.WriteFile(scriptCopy, rawScript, 0o755)
	_ = os.WriteFile(filepath.Join(scripts, "install_v41_rule_compilers.sh"),
		[]byte("install_v41_sing_box() { touch \"$1/sing-box\"; }\ninstall_v41_mihomo() { touch \"$1/mihomo\"; }\n"), 0o644)

	logFile := filepath.Join(tmp, "calls")
	ghEnv := filepath.Join(tmp, "github-env")
	summary := filepath.Join(tmp, "summary")
	ref := strings.Repeat("a", 40)
	tag := "geoip-v41-snapshot-123.1"

	writeMock := func(name, body string) string {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mockCTL := writeMock("geoip-ctl", `
cmd="${1:-}"; shift || true
sub="${1:-}"
if [[ "$cmd" == source-health && "$sub" == --print-healthy-tag ]]; then exit 0; fi
echo "$cmd:$sub" >> "$TEST_CALLS"
if [[ "${TEST_FAIL_VALIDATOR:-}" == "$cmd" || "${TEST_FAIL_VALIDATOR:-}" == "$cmd:$sub" ]]; then
  exit 19
fi
`)
	writeMock("go", `
out=""
while (( $# )); do
  if [[ "$1" == -o ]]; then out="$2"; shift 2; else shift; fi
done
cp "$TEST_GEOIP_CTL" "$out"
chmod 0755 "$out"
`)
	writeMock("git", `
if [[ "${4:-}" == "refs/heads/release" ]]; then
  echo "$TEST_REF	refs/heads/release"
else
  echo "$TEST_REF	refs/tags/$TEST_TAG"
fi
`)
	writeMock("curl", `
out=""
prev=""
for a in "$@"; do
  if [[ "$prev" == -o ]]; then out="$a"; fi
  prev="$a"
done
echo "fixture" > "$out"
`)

	for _, pair := range [][2]string{
		{"geoip_RU.dat", "geoip_RU.dat.sha256sum"},
		{"geoip_RU.srs", "geoip_RU.srs.sha256sum"},
		{"geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum"},
		{"blocked.txt", "blocked.sha256sum"},
		{"block-archive.tar.gz", "block-archive.sha256sum"},
		{"registry.tar.gz", "registry.sha256sum"},
		{"upstream.tar.gz", "upstream.sha256sum"},
	} {
		data := []byte(pair[0])
		_ = os.WriteFile(filepath.Join(cand, pair[0]), data, 0o644)
		_ = os.WriteFile(filepath.Join(cand, pair[1]), []byte(fmt.Sprintf("%s  %s\n", shaHex(data), pair[0])), 0o644)
	}
	for _, f := range []string{"inputs.tsv", "overlay.json", "telegram.txt", "stats.tsv", "ip.lst", "ipresolve.lst", "subnet.lst", "origins.txt", "regional-origins.txt", "rir.tsv", "company.txt", "ipverse.tar.gz"} {
		_ = os.WriteFile(filepath.Join(cand, f), []byte("fixture\n"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(cand, "quality.txt"), []byte("PRE_PUBLICATION_V41_HARD_POLICY_GATE\nGLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cand, "release.json"), []byte(`{"schema":3,"workflow_run":"repo/123","run_attempt":1}`), 0o644)

	runCand := func(failVal string, schema int) error {
		_ = os.Remove(logFile)
		_ = os.Remove(ghEnv)
		manBytes, _ := json.Marshal(map[string]any{"schema": schema, "workflow_run": "repo/123", "run_attempt": 1})
		_ = os.WriteFile(filepath.Join(cand, "release.json"), manBytes, 0o644)
		cmd := exec.Command("bash", scriptCopy)
		cmd.Dir = cand
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"GEOIP_CTL="+mockCTL,
			"TEST_GEOIP_CTL="+mockCTL,
			"TEST_CALLS="+logFile,
			"TEST_FAIL_VALIDATOR="+failVal,
			"TEST_REF="+ref,
			"TEST_TAG="+tag,
			"GITHUB_REPOSITORY=example/geoip",
			"GITHUB_ENV="+ghEnv,
			"GITHUB_STEP_SUMMARY="+summary,
			"RUNNER_TEMP="+runner,
			"V42_PIPELINE_MODE=v42",
			"REVIEWED_SHA=", "REVIEWED_BLOCK_FEEDS_SHA=",
			"V41_OUTPUT_FILE=geoip_RU.dat", "OUTPUT_SHA_FILE=geoip_RU.dat.sha256sum",
			"V41_BLOCKED_SHA=blocked.sha256sum",
			"BLOCK_INPUTS_SHA=block-archive.sha256sum", "REGISTRY_INPUTS_SHA=registry.sha256sum",
			"UPSTREAM_INPUTS_SHA=upstream.sha256sum", "INPUT_PROVENANCE=inputs.tsv",
			"BLOCK_INPUTS_ARCHIVE=block-archive.tar.gz", "REGISTRY_INPUTS_ARCHIVE=registry.tar.gz",
			"UPSTREAM_INPUTS_ARCHIVE=upstream.tar.gz", "IPVERSE_BGP_ARCHIVE=ipverse.tar.gz",
			"RELEASE_MANIFEST=release.json", "V41_MANIFEST=overlay.json",
			"TELEGRAM_OFFICIAL_INPUT=telegram.txt", "V41_QUALITY_REPORT=quality.txt",
			"BLOCKED_STATS_INPUT=stats.tsv", "BLOCKED_IP_RAW_INPUT=ip.lst",
			"BLOCKED_IPRESOLVE_INPUT=ipresolve.lst", "BLOCKED_SUBNET_INPUT=subnet.lst",
			"RU_PREFIX_INPUT=origins.txt", "RIR_PREFIX_INPUT=rir.tsv",
			"BLOCKED_IP_INPUT=blocked.txt", "NORMALIZED_DIR=normalized",
			"REGIONAL_ORIGIN_PREFIXES=regional-origins.txt", "RIR_RUKZBY_PREFIX_INPUT=rir.tsv",
			"COMPANY_ASN_PREFIXES=company.txt",
		)
		_, err := cmd.CombinedOutput()
		return err
	}

	if err := runCand("", 2); err == nil {
		t.Fatal("wrong schema 2 must be rejected")
	}
	if err := runCand("validate:telegram", 3); err == nil {
		t.Fatal("failing validate telegram must abort publication")
	}
	if err := runCand("rulesets:verify-mrs", 3); err == nil {
		t.Fatal("failing rulesets verify-mrs must abort publication")
	}
}
