package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// CoreBlockABOptions identifies one historical release and the common build tools.
type CoreBlockABOptions struct {
	SnapshotDir, ManifestSHA, SourceSHA, DataDir, ToolPath, SingBox, Mihomo string
	Worker, HistoricalRef, HistoricalTag, HealthyArchive                    string
}

// RunCoreBlockAB compares the historical and reduced block profiles on one
// authenticated release. The historical block files are removed from the
// private restored input directory before the strict Core replay starts.
func RunCoreBlockAB(opts CoreBlockABOptions) (map[string]any, error) {
	if opts.SnapshotDir == "" || opts.DataDir == "" || opts.ToolPath == "" || opts.SingBox == "" || opts.Mihomo == "" {
		return nil, integrityErr("Core block A/B requires snapshot, registry and pinned tool paths")
	}
	if opts.Worker != "" && (opts.HistoricalRef == "" || opts.HistoricalTag == "" || opts.HealthyArchive == "") {
		return nil, integrityErr("historical recovery requires the pinned release, tag and healthy archive")
	}
	work, err := os.MkdirTemp("", "core-block-ab-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	inputs := filepath.Join(work, "inputs")
	manifest := filepath.Join(opts.SnapshotDir, "geoip_RU_v41_release_manifest.json")
	if err := replay.RestoreSnapshot(replay.SnapshotRestoreOptions{
		Inputs: opts.SnapshotDir, Output: inputs, Manifest: manifest, ManifestSHA: opts.ManifestSHA, Source: opts.SourceSHA,
	}); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(opts.SnapshotDir, "geoip_RU_v41_manifest.json"))
	if err != nil {
		return nil, err
	}
	var pinned struct {
		AsOf       string          `json:"review_as_of"`
		CoreBlocks bool            `json:"core_blocks"`
		Hold       json.RawMessage `json:"temporary_hold"`
	}
	if err := json.Unmarshal(raw, &pinned); err != nil || pinned.AsOf == "" || pinned.CoreBlocks ||
		(len(pinned.Hold) != 0 && string(pinned.Hold) != "null") {
		return nil, integrityErr("Core block A/B requires a historical snapshot without an active HOLD context")
	}
	toolDigests := make(map[string]string)
	for name, path := range map[string]string{"geoip-ctl": opts.ToolPath, "sing-box": opts.SingBox, "mihomo": opts.Mihomo} {
		sha, _, err := replay.SHA256File(path)
		if err != nil {
			return nil, err
		}
		toolDigests[name] = sha
	}
	if opts.Worker != "" {
		sha, _, err := replay.SHA256File(opts.Worker)
		if err != nil {
			return nil, err
		}
		toolDigests["source-health-worker"] = sha
	}
	report := map[string]any{
		"status": "FAIL", "release_manifest_sha256": opts.ManifestSHA, "source_commit": opts.SourceSHA,
		"review_as_of": pinned.AsOf, "tool_sha256": toolDigests,
	}
	build := func(label string, core bool) (*policy.BuildResult, error) {
		replayDir := filepath.Join(work, label+"-replay")
		if _, err := replay.Run(replay.Options{
			InputsDir: inputs, OutDir: replayDir, DataDir: opts.DataDir, AsOf: pinned.AsOf,
			StrictSHA256: true, BuildIndex: true, ExtractNorm: true, CoreBlocks: core,
		}); err != nil {
			return nil, err
		}
		res, err := policy.RunBuild(policy.BuildOptions{
			InputsDir: inputs, ReplayDir: replayDir, DataDir: opts.DataDir, RISDir: filepath.Join(inputs, "ris"),
			AsOf: pinned.AsOf, StrictSHA256: true, CoreBlocks: core,
		})
		if err != nil {
			return nil, err
		}
		out := filepath.Join(work, label+"-clients")
		buildManifest, err := emit.EmitAll(res, emit.EmitOptions{
			OutDir: out, SingBoxPath: opts.SingBox, MihomoPath: opts.Mihomo, ExpectedMihomoSHA256: emit.PinnedMihomoLinuxSHA256,
		})
		if err != nil {
			return nil, err
		}
		parity, err := gate.Check(gate.Options{
			Candidate: out, Reference: opts.SnapshotDir, Manifest: manifest, ManifestSHA256: opts.ManifestSHA,
		})
		report[label+"_client_parity"] = parity
		report[label+"_self_checks"] = res.SelfChecks
		if err != nil {
			return res, err
		}
		if opts.Worker != "" {
			dat := buildManifest.Artifacts["geoip_RU.dat"]
			if err := policy.EmitCompatReports(res, policy.CompatReportOptions{
				OutDir: out, InputsDir: inputs, ReplayDir: replayDir, DataDir: opts.DataDir,
				NormalizedDir: filepath.Join(replayDir, "normalized"), DatSHA256: dat.SHA256, DatBytes: dat.Bytes,
			}); err != nil {
				return nil, err
			}
		}
		return res, nil
	}
	historical, err := build("historical", false)
	if err != nil {
		return report, fmt.Errorf("historical block replay: %w", err)
	}
	advisoryNames := []string{
		"antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-ipsum.lst", "antifilter-community.lst", "refilter-ipsum.lst",
		"geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
		"geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
	}
	historicalBlock := filepath.Join(work, "historical-block")
	if opts.Worker != "" {
		if err := isolateHistoricalBlockInputs(inputs, historicalBlock, advisoryNames); err != nil {
			return report, err
		}
		fetch, err := fetchCoreBlockInputs(opts, work, inputs, pinned.AsOf)
		report["core_fetch"] = fetch
		if err != nil {
			return report, err
		}
	} else {
		for _, name := range advisoryNames {
			if err := os.Remove(filepath.Join(inputs, name)); err != nil && !os.IsNotExist(err) {
				return report, err
			}
		}
	}
	core, err := build("core", true)
	if err != nil {
		return report, fmt.Errorf("Core-only block replay: %w", err)
	}
	stageDeltas, stagesEqual := blockProfileDeltas(historical.Stages, core.Stages, policy.StageNames())
	report["stage_deltas"] = stageDeltas
	histEligible, coreEligible := historical.ProtectedEligible(), core.ProtectedEligible()
	protectedDeltas, protectedEqual := blockProfileDeltas(histEligible, coreEligible, []string{
		"regional-origins", "regional-resources", "core-company", "corporate-byoip", "local-cloud", "reviewed-operator", "service-overlay",
	})
	report["protected_eligible_deltas"] = protectedDeltas
	for _, res := range []*policy.BuildResult{historical, core} {
		if !res.SelfChecks.AllPassed || res.GuardEvidence().P11Status != "APPLIED" {
			return report, integrityErr("Core block A/B requires applied IPv6 guard and all build self-checks")
		}
		for class, eligible := range res.ProtectedEligible() {
			if !eligible.Subtract(res.RU).IsEmpty() {
				return report, integrityErr("protected eligible coverage lost: %s", class)
			}
		}
	}
	if !stagesEqual || !protectedEqual {
		return report, integrityErr("Core block profile interval mismatch")
	}
	if opts.Worker != "" {
		integrity, err := checkCoreBlockPreStaging(opts, work, inputs, pinned.AsOf)
		report["core_pre_staging_integrity"] = integrity
		if err != nil {
			return report, err
		}
		recovery, err := runCoreBlockHOLDRecovery(opts, work, core)
		report["hold_recovery_ingestion"] = recovery
		if err != nil {
			return report, err
		}
		health, err := runCoreBlockHealth(opts, work, inputs, historicalBlock)
		report["historical_recovery"] = health
		if err != nil {
			return report, err
		}
	}
	report["status"] = "ZERO_DIFF"
	return report, nil
}

func blockProfileDeltas(before, after map[string]ipset.Space, names []string) (map[string]StageDelta, bool) {
	deltas := make(map[string]StageDelta, len(names))
	allEqual := true
	for _, name := range names {
		a, aOK := before[name]
		b, bOK := after[name]
		delta, equal := computeSpaceDelta(a, b)
		deltas[name] = delta
		allEqual = allEqual && aOK && bOK && equal
	}
	return deltas, allEqual
}
