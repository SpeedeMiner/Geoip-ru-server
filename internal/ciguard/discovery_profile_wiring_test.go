package ciguard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Exercise the real workflow shell caller, with no network or real source rows.
// Native bundle, source acquisition and interval verification are covered by
// their own tests; this fixture checks the caller's profile and failure wiring.
func TestWeeklyDiscoveryProfileWiring(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux workflow fixture")
	}
	script := filepath.Join(repoRoot(t), ".github", "scripts", "run_v42_discovery_gaps.sh")
	for _, tc := range []struct {
		name, profile, fault, want string
		fetch                      bool
	}{
		{"historical", "upstream", "", "AVAILABLE", false},
		{"core", "core-upstream", "", "AVAILABLE", true},
		{"missing release", "core-upstream", "missing", "UNAVAILABLE", false},
		{"stale release", "core-upstream", "stale", "STALE", false},
		{"corrupt bundle", "core-upstream", "bundle", "CORRUPT", false},
		{"unknown profile", "mixed", "", "CORRUPT", false},
		{"advisory unavailable", "core-upstream", "unavailable", "UNAVAILABLE", true},
		{"advisory partial", "core-upstream", "partial", "UNKNOWN", true},
		{"acquisition rejected, country feeds available", "core-upstream", "fetch", "UNKNOWN", true},
		{"all acquisitions unavailable", "core-upstream", "all-unavailable", "UNAVAILABLE", true},
		{"IPLocate digest mismatch", "core-upstream", "lfs-mismatch", "AVAILABLE", true},
		{"mandatory mask rejected", "core-upstream", "mask", "CORRUPT", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(root, "bin")
			if err := os.Mkdir(bin, 0755); err != nil {
				t.Fatal(err)
			}
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			const payload = "fixture\n"
			const revision = "1111111111111111111111111111111111111111"
			assets := map[string]any{}
			for _, name := range []string{"geoip_RU.dat", "geoip_RU_v41_manifest.json", "geoip_RU_input_provenance.tsv", "v41-upstream-inputs.tar.gz"} {
				assets[name] = map[string]any{"sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(payload))), "bytes": len(payload)}
			}
			manifest, err := json.Marshal(map[string]any{"source_commit": revision, "workflow_run": "https://github.com/example/fixture/actions/runs/123", "run_attempt": 1, "assets": assets})
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(root, "manifest"), string(manifest), 0644)
			pin := fmt.Sprintf("%x", sha256.Sum256(manifest))
			observed := time.Now().UTC().Add(-time.Hour)
			if tc.fault == "stale" {
				observed = observed.Add(-8 * 24 * time.Hour)
			}
			write(filepath.Join(bin, "gh"), `#!/usr/bin/env bash
set -euo pipefail
case "$2" in
  */git/ref/heads/release)
    [[ "$FAULT" != missing ]]
    printf '{"object":{"sha":"%s"}}' "$REV" ;;
  */git/commits/*)
    printf '{"sha":"%s","message":"V41-Manifest-SHA256: %s","committer":{"date":"%s"}}' "$REV" "$PIN" "$OBSERVED" ;;
  */releases/tags/*)
    printf '{"draft":false,"tag_name":"geoip-v41-snapshot-123.1","assets":[{"name":"geoip_RU_v41_release_manifest.json","digest":"sha256:%s"}]}' "$PIN" ;;
  */git/ref/tags/*)
    printf '{"object":{"type":"commit","sha":"%s"}}' "$REV" ;;
  *) exit 2 ;;
esac
`, 0755)
			write(filepath.Join(bin, "curl"), `#!/usr/bin/env bash
set -euo pipefail
while (( $# )); do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
case "$url" in
  */geoip_RU_v41_release_manifest.json) cp "$FIXTURE/manifest" "$out" ;;
  https://download.db-ip.com/*)
    [[ "$FAULT" != all-unavailable ]]
    printf 'fixture\n' > "$out" ;;
  https://api.github.com/repos/iplocate/ip-address-databases/commits\?*)
    [[ "$FAULT" != all-unavailable ]]
    printf '[{"sha":"%s","commit":{"committer":{"date":"%s"}}}]' "$REV" "$OBSERVED" > "$out" ;;
  https://api.github.com/repos/iplocate/ip-address-databases/contents/*)
    hash="$(printf 'fixture\n' | sha256sum | cut -d ' ' -f 1)"
    pointer="$(printf 'version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 8\n' "$hash" | base64 -w0)"
    printf '{"type":"file","encoding":"base64","size":126,"content":"%s"}' "$pointer" > "$out" ;;
  https://media.githubusercontent.com/media/iplocate/*)
    if [[ "$FAULT" == lfs-mismatch ]]; then
      printf 'invalid\n' > "$out"
    else
      printf 'fixture\n' > "$out"
    fi ;;
  *) printf 'fixture\n' > "$out" ;;
esac
`, 0755)
			ctl := filepath.Join(bin, "geoip-ctl")
			write(ctl, `#!/usr/bin/env bash
set -euo pipefail
case "$1:$2" in
  release-manifest:upstream-scope) printf '%s\n' "$PROFILE" ;;
  bundle:--upstream-catalog|bundle:--core-upstream-catalog)
    [[ "$FAULT" != bundle ]]
    if [[ "$PROFILE" == core-upstream ]]; then
      [[ "$2" == --core-upstream-catalog ]]
    else
      [[ "$2" == --upstream-catalog ]]
    fi
    mkdir "$7"
    printf 'fixture\n' > "$7/telegram-official-cidrs.txt" ;;
  fetch:upstream)
    [[ "$PROFILE" == core-upstream && "$4" == discovery-v42 && "$7" == --root && "$9" == --provenance ]]
    [[ -z "${V41_HTTP_CACHE_DIR+x}" && ! -e "${10}" && "$8" == */discovery ]]
    printf 'fetch\n' >> "$FIXTURE/calls"
    [[ "$FAULT" != fetch && "$FAULT" != all-unavailable ]]
    printf 'separate provenance\n' > "${10}" ;;
  audit:discovery-gaps)
    [[ "$FAULT" != mask ]]
    if [[ "$PROFILE" == core-upstream ]]; then
      [[ "${10}" == */discovery && "${12}" == */discovery-provenance.tsv ]]
    else
      [[ "${10}" == */raw && "${12}" == */geoip_RU_input_provenance.tsv ]]
    fi
    [[ -f "$8/v41-telegram-official-cidrs.txt" ]]
    [[ "${17}" == --geoip-input-dir && "${19}" == --geoip-input-sha256 ]]
    pinfile="${18}/geoip-inputs.json"
    [[ "$(sha256sum "$pinfile" | cut -d ' ' -f 1)" == "${20}" ]]
    if [[ "$FAULT" == all-unavailable ]]; then
      jq -e '. == {}' "$pinfile" >/dev/null
    else
      hash="$(printf 'fixture\n' | sha256sum | cut -d ' ' -f 1)"
      jq -e --arg hash "$hash" '.dbip.files["dbip-country-lite.csv.gz"] == $hash' "$pinfile" >/dev/null
      if [[ "$FAULT" == lfs-mismatch ]]; then
        jq -e 'has("iplocate") | not' "$pinfile" >/dev/null
      else
        jq -e --arg hash "$hash" --arg rev "$REV" '.iplocate.files["ip-to-country.csv.zip"] == $hash and .iplocate.revision == $rev' "$pinfile" >/dev/null
      fi
    fi
    case "$FAULT" in
      fetch|all-unavailable)
        [[ "$(cat "${12}")" == 
      partial) printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":false,"available_sources":1}' ;;
      *) printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":true,"available_sources":8}' ;;
    esac ;;
  *) exit 2 ;;
esac
`, 0755)
			summary := filepath.Join(root, "summary")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", script, ctl)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"RUNNER_TEMP="+root, "GITHUB_STEP_SUMMARY="+summary, "GITHUB_REPOSITORY=example/fixture",
				"FIXTURE="+root, "PROFILE="+tc.profile, "FAULT="+tc.fault, "REV="+revision,
				"PIN="+pin, "OBSERVED="+observed.Format(time.RFC3339), "V41_HTTP_CACHE_DIR=forbidden")
			output, err := cmd.CombinedOutput()
			if err != nil || len(output) != 0 {
				t.Fatalf("unexpected shell output: %v: %s", err, output)
			}
			raw, err := os.ReadFile(summary)
			if err != nil || !strings.Contains(string(raw), "Status: **"+tc.want+"**") {
				t.Fatalf("unexpected summary: %v: %s", err, raw)
			}
			calls, _ := os.ReadFile(filepath.Join(root, "calls"))
			if (string(calls) == "fetch\n") != tc.fetch {
				t.Fatalf("unexpected acquisition: %q", calls)
			}
			if matches, err := filepath.Glob(filepath.Join(root, "v42-discovery.*")); err != nil || len(matches) != 0 {
				t.Fatalf("temporary input leak: %v, %v", matches, err)
			}
		})
	}
}
SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS' ]]
        if [[ "$FAULT" == fetch ]]; then
          printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":false,"available_sources":0,"additional_geoip":{"inputs":{"dbip":{"availability":"AVAILABLE"}}}}'
        else
          printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":false,"available_sources":0}'
        fi ;;
      unavailable) printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":false,"available_sources":0}' ;;
      partial) printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":false,"available_sources":1}' ;;
      *) printf '{"schema":"v42-positive-discovery-v1","review_only":true,"source_set_complete":true,"available_sources":8}' ;;
    esac ;;
  *) exit 2 ;;
esac
`, 0755)
			summary := filepath.Join(root, "summary")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", script, ctl)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"RUNNER_TEMP="+root, "GITHUB_STEP_SUMMARY="+summary, "GITHUB_REPOSITORY=example/fixture",
				"FIXTURE="+root, "PROFILE="+tc.profile, "FAULT="+tc.fault, "REV="+revision,
				"PIN="+pin, "OBSERVED="+observed.Format(time.RFC3339), "V41_HTTP_CACHE_DIR=forbidden")
			output, err := cmd.CombinedOutput()
			if err != nil || len(output) != 0 {
				t.Fatalf("unexpected shell output: %v: %s", err, output)
			}
			raw, err := os.ReadFile(summary)
			if err != nil || !strings.Contains(string(raw), "Status: **"+tc.want+"**") {
				t.Fatalf("unexpected summary: %v: %s", err, raw)
			}
			calls, _ := os.ReadFile(filepath.Join(root, "calls"))
			if (string(calls) == "fetch\n") != tc.fetch {
				t.Fatalf("unexpected acquisition: %q", calls)
			}
			if matches, err := filepath.Glob(filepath.Join(root, "v42-discovery.*")); err != nil || len(matches) != 0 {
				t.Fatalf("temporary input leak: %v, %v", matches, err)
			}
		})
	}
}
