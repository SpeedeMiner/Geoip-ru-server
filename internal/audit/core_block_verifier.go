package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/sourcehealth"
)

// Run the actual bind-health verifier and native CAS/health commands in the
// existing offline A/B namespace. Only the remote Git/HTTP transport and the
// compilation of the already checksum-bound worker are fixture adapters.
func runCoreBlockVerifier(opts CoreBlockABOptions, work, inputs, historicalBlock, core2Policy, core2Ref, core2Tag, coreTag, historicalTag string, coreUnbound, historicalUnbound []byte) (map[string]any, error) {
	result := map[string]any{"status": "FAIL"}
	dir := filepath.Join(work, "publication-fixture")
	store := filepath.Join(dir, "cas")
	bin := filepath.Join(dir, "bin")
	for _, p := range []string{store, bin} {
		if err := os.MkdirAll(p, 0700); err != nil {
			return result, err
		}
	}
	pinned := opts.SnapshotDir
	core := filepath.Join(work, "core-clients")
	historical := filepath.Join(work, "historical-clients")
	provenance := "geoip_RU_input_provenance.tsv"
	policyName := "geoip_RU_v41_manifest.json"
	releaseName := "geoip_RU_v41_release_manifest.json"
	blockName := "v41-block-inputs.tar.gz"
	// Every bundle manifest binds the entire profile-specific provenance, not
	// only its own members. Rebuild each candidate bundle from verified bytes.
	catalog := filepath.Join(opts.DataDir, "v41-upstream-sources.json")
	bundles := map[string]map[string]string{}
	for _, label := range []string{"core", "historical"} {
		bundles[label] = map[string]string{}
		for name, scope := range map[string]replay.BundleScope{
			blockName: replay.BundleScopeBlock, "v41-upstream-inputs.tar.gz": replay.BundleScopeUpstream,
			"v41-registry-inputs.tar.gz": replay.BundleScopeRegistry,
		} {
			root := inputs
			if name == blockName {
				if label == "core" {
					scope = replay.BundleScopeCoreBlock
				} else {
					root = historicalBlock
				}
			}
			dst := filepath.Join(dir, label, name)
			if _, err := replay.CreateBundle(filepath.Join(work, label+"-clients", provenance), root, dst, scope, catalog); err != nil {
				return result, err
			}
			bundles[label][name] = dst
		}
	}
	// Seed authenticated predecessor archives independently of candidate bundles.
	// Neither predecessor's Core path may acquire the mixed historical block archive.
	assets := map[string]replay.ReleaseAsset{}
	for _, name := range []string{"as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz", "v41-registry-inputs.tar.gz", "v41-upstream-inputs.tar.gz", blockName} {
		src := filepath.Join(pinned, name)
		if name != blockName {
			digest, _, err := replay.SHA256File(src)
			if err != nil {
				return result, err
			}
			if err := copyBlockFixture(src, filepath.Join(store, digest)); err != nil {
				return result, err
			}
		}
		if path := bundles["core"][name]; path != "" {
			src = path
		}
		digest, size, err := replay.SHA256File(src)
		if err != nil {
			return result, err
		}
		assets[name] = replay.ReleaseAsset{SHA256: digest, Bytes: size}
		if err := copyBlockFixture(src, filepath.Join(store, digest)); err != nil && !errors.Is(err, os.ErrExist) {
			return result, err
		}
	}
	for name, src := range map[string]string{policyName: core2Policy, provenance: filepath.Join(core, provenance), "geoip_RU.dat": filepath.Join(core, "geoip_RU.dat")} {
		digest, size, err := replay.SHA256File(src)
		if err != nil {
			return result, err
		}
		assets[name] = replay.ReleaseAsset{SHA256: digest, Bytes: size}
	}
	coreRelease := filepath.Join(dir, releaseName)
	raw, err := json.Marshal(map[string]any{"assets": assets})
	if err != nil {
		return result, err
	}
	if err := os.WriteFile(coreRelease, raw, 0600); err != nil {
		return result, err
	}
	for name, body := range map[string]string{
		"git": `[[ "$1" == ls-remote && "${@: -2:1}" == https://github.com/example/geoip.git ]]
key="${@: -1}"
printf 'git\t%s\n' "$key" >> "$FIXTURE_CALLS"
while IFS=$'\t' read -r ref sha; do
  if [[ "$ref" == "$key" ]]; then printf '%s\t%s\n' "$sha" "$ref"; exit 0; fi
done < "$FIXTURE_REFS"
exit 2`,
		"curl": `url= out= previous=
for arg in "$@"; do
  if [[ "$arg" == https://* ]]; then url="$arg"; fi
  if [[ "$previous" == -o ]]; then out="$arg"; fi
  previous="$arg"
done
[[ -n "$url" && -n "$out" ]]
printf 'curl\t%s\n' "$url" >> "$FIXTURE_CALLS"
while IFS=$'\t' read -r key file; do
  if [[ "$key" == "$url" ]]; then cp -- "$file" "$out"; exit 0; fi
done < "$FIXTURE_ROUTES"
echo "fixture request unavailable: $url" >&2
exit 22`,
		"go": `[[ "$#" == 6 && "$1" == build && "$2" == -mod=readonly && "$3" == -buildvcs=false && "$4" == -o && "$6" == . ]]
cp -- "$FIXTURE_WORKER" "$5"
chmod 0755 "$5"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+body+"\n"), 0700); err != nil {
			return result, err
		}
	}
	const rawBase = "https://raw.githubusercontent.com/example/geoip/"
	const assetBase = "https://github.com/example/geoip/releases/download/"
	healthyTag, err := sourcehealth.HealthyTag(filepath.Join(pinned, policyName))
	if err != nil || healthyTag == "" {
		return result, integrityErr("publication fixture requires pinned healthy tag")
	}
	for _, label := range []string{"core", "historical"} {
		out := filepath.Join(work, label+"-clients")
		if err := os.Symlink(filepath.Join(pinned, "v41-riswhois-inputs.tar.gz"), filepath.Join(out, "v41-riswhois-inputs.tar.gz")); err != nil {
			return result, err
		}
	}
	run := func(label, variant string) (int, error) {
		caseDir, err := os.MkdirTemp(dir, "case-")
		if err != nil {
			return 0, err
		}
		isCore := label == "core"
		ref, tag, nextTag := core2Ref, core2Tag, historicalTag
		previousDir, previousPolicy, previousRelease, previousProv := core, core2Policy, coreRelease, filepath.Join(core, provenance)
		previousDAT, previousDATSum := filepath.Join(core, "geoip_RU.dat"), filepath.Join(core, "geoip_RU.dat.sha256sum")
		out, block, unbound := historical, historicalBlock, historicalUnbound
		if isCore {
			ref, tag, nextTag = opts.HistoricalRef, opts.HistoricalTag, coreTag
			previousDir, previousPolicy, previousRelease, previousProv = historical, filepath.Join(pinned, policyName), filepath.Join(pinned, releaseName), filepath.Join(pinned, provenance)
			previousDAT, previousDATSum = filepath.Join(pinned, "geoip_RU.dat"), filepath.Join(pinned, "geoip_RU.dat.sha256sum")
			out, block, unbound = core, inputs, coreUnbound
		}
		marker := filepath.Join(caseDir, "snapshot")
		if err := os.WriteFile(marker, []byte(tag+"\n"), 0600); err != nil {
			return 0, err
		}
		const origins = "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"
		const rir = "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"
		const regional = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"
		routes := map[string]string{}
		for name, src := range map[string]string{
			provenance: previousProv, policyName: previousPolicy, releaseName: previousRelease,
			"geoip_RU.dat": previousDAT, "geoip_RU.dat.sha256sum": previousDATSum, "geoip_RU_ipverse_snapshot_tag.txt": marker,
			origins: filepath.Join(previousDir, origins), rir: filepath.Join(previousDir, rir), regional: filepath.Join(previousDir, regional),
		} {
			routes[rawBase+ref+"/"+name] = src
		}
		refs := map[string]string{"refs/heads/release": ref, "refs/tags/" + tag: ref}
		if !isCore {
			refs["refs/tags/"+opts.HistoricalTag] = opts.HistoricalRef
			for _, name := range []string{policyName, releaseName, provenance} {
				routes[rawBase+opts.HistoricalRef+"/"+name] = filepath.Join(pinned, name)
			}
			routes[assetBase+opts.HistoricalTag+"/"+blockName] = filepath.Join(pinned, blockName)
			routes[assetBase+healthyTag+"/"+blockName] = opts.HealthyArchive
		}
		switch variant {
		case "wrong-tag":
			refs["refs/tags/"+opts.HistoricalTag] = core2Ref
		case "missing-archive":
			delete(routes, assetBase+opts.HistoricalTag+"/"+blockName)
		case "substituted-policy":
			b, err := os.ReadFile(filepath.Join(pinned, policyName))
			if err != nil {
				return 0, err
			}
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				return 0, integrityErr("fixture policy lacks JSON whitespace")
			}
			b[i] = ' '
			substitute := filepath.Join(caseDir, "substitute.json")
			if err := os.WriteFile(substitute, b, 0600); err != nil {
				return 0, err
			}
			routes[rawBase+opts.HistoricalRef+"/"+policyName] = substitute
		}
		writeMap := func(name string, entries map[string]string) (string, error) {
			lines := make([]string, 0, len(entries))
			for k, v := range entries {
				lines = append(lines, k+"\t"+v+"\n")
			}
			sort.Strings(lines)
			p := filepath.Join(caseDir, name)
			return p, os.WriteFile(p, []byte(strings.Join(lines, "")), 0600)
		}
		routeFile, err := writeMap("routes", routes)
		if err != nil {
			return 0, err
		}
		refFile, err := writeMap("refs", refs)
		if err != nil {
			return 0, err
		}
		candidate := "shell-policy-" + variant + ".json"
		if err := os.WriteFile(filepath.Join(out, candidate), unbound, 0600); err != nil {
			return 0, err
		}
		calls := filepath.Join(caseDir, "calls")
		cmd := exec.Command("bash", filepath.Join(opts.DataDir, "..", "scripts", "verify_v41_publication_candidate.sh"), "--bind-health")
		cmd.Dir = out
		cmd.Env = []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "LC_ALL=C",
			"GEOIP_CTL=" + opts.ToolPath, "FIXTURE_WORKER=" + opts.Worker, "FIXTURE_CALLS=" + calls,
			"FIXTURE_ROUTES=" + routeFile, "FIXTURE_REFS=" + refFile,
			"GITHUB_REPOSITORY=example/geoip", "GITHUB_EVENT_NAME=pull_request", "SNAPSHOT_VERSION=" + nextTag,
			"GITHUB_OUTPUT=" + filepath.Join(caseDir, "output"), "GITHUB_STEP_SUMMARY=" + filepath.Join(caseDir, "summary"),
			"RUNNER_TEMP=" + caseDir, "V41_ARCHIVE_CACHE_DIR=" + store, "V42_PIPELINE_MODE=v42",
			"V41_MANIFEST=" + candidate, "V41_OUTPUT_FILE=geoip_RU.dat", "INPUT_PROVENANCE=" + provenance,
			"RU_PREFIX_INPUT=" + origins, "RIR_RUKZBY_PREFIX_INPUT=" + rir, "REGIONAL_ORIGIN_PREFIXES=" + regional,
			"RIR_PREFIX_INPUT=geoip_RU_rir_registered_prefixes.txt", "BLOCKED_IP_INPUT=geoip_RU_blocked_ip_exclusions.txt",
			"BLOCKED_IP_RAW_INPUT=" + filepath.Join(block, "antifilter-ip.lst"),
			"BLOCKED_IPRESOLVE_INPUT=" + filepath.Join(block, "antifilter-ipresolve.lst"),
			"BLOCKED_SUBNET_INPUT=" + filepath.Join(block, "antifilter-subnet.lst"),
			"TELEGRAM_OFFICIAL_INPUT=" + filepath.Join(inputs, "telegram-official-cidrs.txt"),
			"NORMALIZED_DIR=../" + label + "-replay/normalized",
			"BLOCK_INPUTS_ARCHIVE=" + bundles[label][blockName], "UPSTREAM_INPUTS_ARCHIVE=" + bundles[label]["v41-upstream-inputs.tar.gz"],
			"REGISTRY_INPUTS_ARCHIVE=" + bundles[label]["v41-registry-inputs.tar.gz"], "IPVERSE_BGP_ARCHIVE=" + filepath.Join(pinned, "as-ip-blocks.tar.gz"),
		}
		output, runErr := cmd.CombinedOutput()
		log, err := os.ReadFile(calls)
		if err != nil {
			return 0, fmt.Errorf("publication fixture %s/%s: %w (%s)", label, variant, err, output)
		}
		actual := strings.Split(strings.TrimSpace(string(log)), "\n")
		if variant != "valid" {
			if runErr == nil || strings.Contains(string(output), "F-043-v2 --bind-health PASS") {
				return 0, integrityErr("publication verifier accepted %s", variant)
			}
			switch variant {
			case "wrong-tag":
				if !slices.Contains(actual, "git\trefs/tags/"+opts.HistoricalTag) || slices.Contains(actual, "curl\t"+rawBase+opts.HistoricalRef+"/"+policyName) {
					return 0, integrityErr("wrong historical tag did not fail before historical IO")
				}
			case "missing-archive":
				if !strings.Contains(string(output), "fixture request unavailable: "+assetBase+opts.HistoricalTag+"/"+blockName) {
					return 0, integrityErr("missing historical archive did not fail at acquisition")
				}
			case "substituted-policy":
				if !strings.Contains(string(output), "FAILED") || slices.Contains(actual, "curl\t"+assetBase+opts.HistoricalTag+"/"+blockName) {
					return 0, integrityErr("substituted historical policy did not fail before archive acquisition")
				}
			}
			return 0, nil
		}
		if runErr != nil {
			return 0, fmt.Errorf("publication verifier %s: %w: %s", label, runErr, output)
		}
		expected := []string{"git\trefs/heads/release", "git\trefs/heads/release"}
		for key := range refs {
			if key != "refs/heads/release" {
				expected = append(expected, "git\t"+key)
			}
		}
		for key := range routes {
			expected = append(expected, "curl\t"+key)
		}
		sort.Strings(actual)
		sort.Strings(expected)
		if !slices.Equal(actual, expected) {
			return 0, integrityErr("publication verifier %s request inventory differs: %v", label, actual)
		}
		bound, err := os.ReadFile(filepath.Join(out, candidate))
		if err != nil {
			return 0, err
		}
		want, err := os.ReadFile(filepath.Join(out, policyName))
		if err != nil || !bytes.Equal(bound, want) {
			return 0, integrityErr("publication verifier %s bound policy differs from native Run", label)
		}
		return len(actual), nil
	}
	for _, label := range []string{"core", "historical"} {
		count, err := run(label, "valid")
		if err != nil {
			return result, err
		}
		result[label+"_request_count"] = count
	}
	for _, variant := range []string{"wrong-tag", "missing-archive", "substituted-policy"} {
		if _, err := run("historical", variant); err != nil {
			return result, err
		}
		result[variant+"_rejected"] = true
	}
	result["status"] = "PASS"
	return result, nil
}

func copyBlockFixture(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
