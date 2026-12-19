package ciguard

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSnapshotPublicationAuthenticatesBeforeSelectingProfiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "scripts", "publish_v41_snapshot_release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	verify := strings.Index(script, `release-manifest verify . --manifest "$RELEASE_MANIFEST"`)
	scope := strings.Index(script, `release-manifest upstream-scope . --manifest "$RELEASE_MANIFEST"`)
	upstream := strings.Index(script, `sha256sum -c "$UPSTREAM_INPUTS_SHA"`)
	block := strings.Index(script, `sha256sum -c "$BLOCK_INPUTS_SHA"`)
	if verify < 0 || scope <= verify || upstream <= scope || block <= upstream {
		t.Fatalf("manifest/profile/archive order invalid: %d %d %d %d", verify, scope, upstream, block)
	}
	for _, want := range []string{
		`core-upstream)`, `--core-upstream-catalog "$source_catalog"`,
		`.source_commit`, `rev-parse HEAD`, `.core_blocks == true`,
		`bundle "${upstream_args[@]}" verify`, `bundle "${bundle_profile[@]}" verify`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("snapshot publication missing profile binding %q", want)
		}
	}
}

// Run the publication caller with a recording verifier. No release API is used.
func TestSnapshotPublicationProfileWiring(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux shell fixture")
	}
	root := repoRoot(t)
	script := filepath.Join(root, ".github", "scripts", "publish_v41_snapshot_release.sh")
	head, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, scope, coreBlocks, source, upstream, block string
		fetch, fail                                      bool
	}{
		{"historical", "upstream", "false", strings.Repeat("1", 40), "--upstream-catalog", "--block-inputs", true, false},
		{"core current", "core-upstream", "true", strings.TrimSpace(string(head)), "--core-upstream-catalog", "--core-block-inputs", true, false},
		{"native", "native-upstream", "true", "", "--native-upstream", "--core-block-inputs", false, false},
		{"core resumed", "core-upstream", "true", strings.Repeat("1", 40), "--core-upstream-catalog", "--core-block-inputs", true, false},
		{"mixed profiles", "core-upstream", "false", strings.TrimSpace(string(head)), "--core-upstream-catalog", "--block-inputs", true, false},
		{"unknown scope", "unknown", "true", "", "", "", false, true},
		{"invalid block profile", "upstream", `"true"`, strings.Repeat("1", 40), "", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, data string, mode os.FileMode) string {
				t.Helper()
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(data), mode); err != nil {
					t.Fatal(err)
				}
				return p
			}
			asset := write("asset", "fixture", 0644)
			sum := write("asset.sha256", fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte("fixture")), asset), 0644)
			release := write("release.json", fmt.Sprintf(`{"schema":2,"source_commit":%q}`, tc.source), 0644)
			policy := write("policy.json", `{"core_blocks":`+tc.coreBlocks+`}`, 0644)
			ctl := write("geoip-ctl", `#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FIXTURE/calls"
case "$1:$2" in
  release-manifest:upstream-scope)
    grep -q 'release-manifest verify ' "$FIXTURE/calls"
    printf '%s\n' "$SCOPE" ;;
  bundle:--upstream-catalog|bundle:--core-upstream-catalog)
    [[ "$2" == "$EXPECT_UPSTREAM" && "$4" == verify && -f "$3" ]]
    if [[ "$EXPECT_FETCH" == true ]]; then
      [[ "$3" == */source-catalog.json ]]
      grep -qx catalog "$3"
    fi ;;
  bundle:--native-upstream)
    [[ "$2" == "$EXPECT_UPSTREAM" && "$3" == verify ]] ;;
  bundle:--block-inputs|bundle:--core-block-inputs)
    [[ "$2" == "$EXPECT_BLOCK" && "$3" == verify ]] ;;
esac
`, 0755)
			write("curl", `#!/usr/bin/env bash
set -euo pipefail
printf 'fetch\n' >> "$FIXTURE/fetch"
while (( $# )); do
  if [[ "$1" == --output ]]; then printf 'catalog\n' > "$2"; exit 0; fi
  shift
done
exit 1
`, 0755)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"FIXTURE="+dir, "GEOIP_CTL="+ctl, "SCOPE="+tc.scope,
				"EXPECT_UPSTREAM="+tc.upstream, "EXPECT_BLOCK="+tc.block, fmt.Sprintf("EXPECT_FETCH=%t", tc.fetch),
				"SNAPSHOT_TAG=v41.1", "SNAPSHOT_SHA="+strings.Repeat("2", 40), "GITHUB_REPOSITORY=example/fixture",
				"V41_OUTPUT_FILE="+asset, "OUTPUT_SHA_FILE="+asset, "V41_MANIFEST="+policy,
				"V41_QUALITY_REPORT="+asset, "IPVERSE_BGP_ARCHIVE="+asset, "REGISTRY_INPUTS_ARCHIVE="+asset,
				"UPSTREAM_INPUTS_ARCHIVE="+asset, "BLOCK_INPUTS_ARCHIVE="+asset,
				"REGISTRY_INPUTS_SHA="+sum, "UPSTREAM_INPUTS_SHA="+sum, "BLOCK_INPUTS_SHA="+sum,
				"RELEASE_MANIFEST="+release, "INPUT_PROVENANCE="+asset)
			// The script checks the client asset names in its working directory.
			for _, name := range []string{"geoip_RU.srs", "geoip_RU.srs.sha256sum", "geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum"} {
				write(name, "fixture", 0644)
			}
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected result: %v: %s", err, out)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if !tc.fail && !strings.Contains(string(calls), "pubgen reconcile-snapshot") {
				t.Fatalf("did not reach reconciliation: %s", calls)
			}
			fetch, _ := os.ReadFile(filepath.Join(dir, "fetch"))
			if (len(fetch) > 0) != tc.fetch {
				t.Fatalf("unexpected catalog fetch: %q", fetch)
			}
		})
	}
}
