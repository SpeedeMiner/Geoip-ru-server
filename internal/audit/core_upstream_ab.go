package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/upstream"
)

// RunCoreUpstreamAB compares full historical and Core profiles on the same
// verified decision inputs. Historical block control is independently pinned.
func RunCoreUpstreamAB(core *policy.BuildResult, opts policy.BuildOptions, compilers emit.EmitOptions, blockControl string) (map[string]any, error) {
	report := map[string]any{"status": "FAIL"}
	if blockControl == "" || core == nil || !opts.CoreBlocks || !opts.CoreUpstream || !opts.StrictSHA256 || compilers.SkipMRS || opts.LockFile != "" {
		return report, integrityErr("Core upstream A/B requires the strict provenance-bound Core build and all client compilers")
	}
	if _, err := os.Lstat(filepath.Join(opts.InputsDir, "inputs.lock.json")); !os.IsNotExist(err) {
		return report, integrityErr("Core upstream A/B requires the actual Core provenance inventory")
	}
	if err := replay.VerifyBuildReplayInventory(opts.InputsDir, opts.DataDir, opts.ReplayDir, "", core.AsOf, true, true); err != nil {
		return report, err
	}
	report["review_as_of"] = core.AsOf
	report["core_snapshot_sha256"] = core.SnapshotSHA256
	work, err := os.MkdirTemp("", "core-upstream-ab-")
	if err != nil {
		return report, err
	}
	defer os.RemoveAll(work)
	inputs := filepath.Join(work, "inputs")
	advisory := filepath.Join(work, "historical-upstream")
	for _, dir := range []string{inputs, advisory} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return report, err
		}
	}
	const provenance = "geoip_RU_input_provenance.tsv"
	coreRows, err := os.ReadFile(filepath.Join(opts.InputsDir, provenance))
	if err != nil {
		return report, err
	}
	common := make(map[string]string)
	for _, row := range strings.Split(strings.TrimSuffix(string(coreRows), "\n"), "\n")[1:] {
		fields := strings.Split(row, "\t")
		if len(fields) != 6 || !upstream.SafePath(fields[1]) || filepath.Base(fields[1]) != fields[1] || fields[5] != "downloaded" || common[fields[1]] != "" {
			return report, integrityErr("invalid common input provenance row")
		}
		name := fields[1]
		if err := copyFile(filepath.Join(opts.InputsDir, name), filepath.Join(inputs, name)); err != nil {
			return report, err
		}
		common[name] = fields[3]
	}
	const risBundle = "v41-riswhois-inputs.tar.gz"
	if err := copyFile(filepath.Join(opts.InputsDir, risBundle), filepath.Join(inputs, risBundle)); err != nil {
		return report, err
	}
	if err := os.CopyFS(filepath.Join(inputs, "ris"), os.DirFS(filepath.Join(opts.InputsDir, "ris"))); err != nil {
		return report, err
	}
	sha, _, err := replay.SHA256File(filepath.Join(inputs, risBundle))
	if err != nil {
		return report, err
	}
	common[risBundle] = sha
	report["common_inputs_sha256"] = common

	// Acquire only historical advisory files in an isolated directory. Do not
	// resolve or download PRIVATE again: the strict Core provenance owns it.
	rawCatalog, err := os.ReadFile(filepath.Join(opts.DataDir, "v41-upstream-sources.json"))
	if err != nil {
		return report, err
	}
	var groups []upstream.CatalogGroup
	if err := json.Unmarshal(rawCatalog, &groups); err != nil {
		return report, err
	}
	for i := range groups {
		delete(groups[i].Files, "loyalsoldier-private.dat")
	}
	groups, err = upstream.SelectProfile(groups, "v42")
	if err != nil {
		return report, err
	}
	catalogBytes, err := json.Marshal(groups)
	if err != nil {
		return report, err
	}
	catalogPath := filepath.Join(advisory, "catalog.json")
	if err := os.WriteFile(catalogPath, catalogBytes, 0600); err != nil {
		return report, err
	}
	// Use unconditional metadata retrieval for this one-off comparator.
	// Never reuse or accept the rejected conditional metadata response.
	if err := upstream.Fetch(upstream.FetchOptions{
		CatalogPath: catalogPath, ProvenancePath: filepath.Join(advisory, provenance), RootDir: advisory, Profile: "v42",
		Transfer: upstream.DefaultTransfer,
	}); err != nil {
		return report, err
	}
	rows, err := os.ReadFile(filepath.Join(advisory, provenance))
	if err != nil {
		return report, err
	}
	blockReport, err := addHistoricalBlockControl(blockControl, inputs, work, string(coreRows), historicalBlockManifestSHA, historicalBlockSource)
	if err != nil {
		return report, err
	}
	blockRows, err := historicalBlockRows(blockReport)
	if err != nil {
		return report, err
	}
	report["historical_block_control"] = blockReport
	combined := string(coreRows) + blockRows
	seen := make(map[string]bool)
	for _, row := range strings.Split(strings.TrimSuffix(string(rows), "\n"), "\n") {
		fields := strings.Split(row, "\t")
		if len(fields) != 6 || !upstream.SafePath(fields[1]) || filepath.Base(fields[1]) != fields[1] || seen[fields[1]] {
			return report, integrityErr("invalid historical upstream provenance row")
		}
		name := fields[1]
		seen[name] = true
		if common[name] != "" {
			return report, integrityErr("historical upstream would replace common input %s", name)
		}
		if err := copyFile(filepath.Join(advisory, name), filepath.Join(inputs, name)); err != nil {
			return report, err
		}
		combined += row + "\n"
	}
	if err := os.WriteFile(filepath.Join(inputs, provenance), []byte(combined), 0600); err != nil {
		return report, err
	}
	for name, want := range common {
		got, _, err := replay.SHA256File(filepath.Join(inputs, name))
		if err != nil || got != want {
			return report, integrityErr("historical comparator common input mismatch: %s", name)
		}
	}
	sha, _, err = replay.SHA256File(filepath.Join(inputs, provenance))
	if err != nil {
		return report, err
	}
	report["historical_provenance_sha256"] = sha

	historical := opts
	historical.InputsDir = inputs
	historical.ReplayDir = filepath.Join(work, "replay")
	historical.NormalizedDir = ""
	historical.BGPIndexDir = ""
	historical.AsOf = core.AsOf
	historical.CoreUpstream = false
	historical.CoreBlocks = false
	if _, err := replay.Run(replay.Options{
		InputsDir: inputs, OutDir: historical.ReplayDir, DataDir: opts.DataDir, AsOf: core.AsOf,
		StrictSHA256: true, BuildIndex: true, ExtractNorm: true, CoreBlocks: false,
	}); err != nil {
		return report, err
	}
	base, err := policy.RunBuild(historical)
	if err != nil {
		return report, err
	}
	report["historical_snapshot_sha256"] = base.SnapshotSHA256
	// Policy and HOLD files are the exact same paths, and their digests must
	// still match the already-computed candidate (including pinned predecessor).
	for key, file := range core.Snapshot.Files {
		if other, ok := base.Snapshot.Files[key]; !ok || (file.Path == other.Path && file.SHA256 != other.SHA256) {
			return report, integrityErr("historical comparator policy binding mismatch: %s", key)
		}
	}
	stageDeltas, stagesEqual := blockProfileDeltas(base.Stages, core.Stages, policy.StageNames())
	report["stage_deltas"] = stageDeltas
	protectedDeltas, protectedEqual := blockProfileDeltas(base.ProtectedEligible(), core.ProtectedEligible(), []string{
		"regional-origins", "regional-resources", "core-company", "corporate-byoip", "local-cloud", "reviewed-operator", "service-overlay",
	})
	report["protected_eligible_deltas"] = protectedDeltas
	for _, res := range []*policy.BuildResult{base, core} {
		if !res.SelfChecks.AllPassed || res.GuardEvidence().P11Status != "APPLIED" {
			return report, integrityErr("Core upstream A/B requires applied IPv6 guard and all build self-checks")
		}
		for class, eligible := range res.ProtectedEligible() {
			if !eligible.Subtract(res.RU).IsEmpty() {
				return report, integrityErr("protected eligible coverage lost: %s", class)
			}
		}
	}
	candidate := compilers.OutDir
	compilers.OutDir = filepath.Join(work, "historical-clients")
	compilers.SizeMetricsPath = ""
	manifest, err := emit.EmitAll(base, compilers)
	if err != nil {
		return report, err
	}
	matched := 0
	for _, name := range emit.ClientArtifactFiles {
		got, size, err := replay.SHA256File(filepath.Join(candidate, name))
		want := manifest.Artifacts[name]
		if err == nil && size > 0 && got == want.SHA256 && size == int64(want.Bytes) {
			matched++
		}
	}
	report["matched_client_files"] = matched
	report["expected_client_files"] = len(emit.ClientArtifactFiles)
	if !stagesEqual || !protectedEqual || matched != len(emit.ClientArtifactFiles) {
		return report, integrityErr("Core upstream A/B interval or client byte mismatch")
	}
	report["status"] = "ZERO_DIFF"
	return report, nil
}
