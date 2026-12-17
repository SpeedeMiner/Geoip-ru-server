package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/sourcehealth"
)

// Preserve the authenticated historical bytes separately. The Core build and
// health path receive only the Core provenance and a physically reduced root.
func isolateHistoricalBlockInputs(inputs, historical string, advisory []string) error {
	if err := os.Mkdir(historical, 0700); err != nil {
		return err
	}
	if err := os.Link(filepath.Join(inputs, "antifilter-subnet.lst"), filepath.Join(historical, "antifilter-subnet.lst")); err != nil {
		return err
	}
	for _, name := range advisory {
		if err := os.Rename(filepath.Join(inputs, name), filepath.Join(historical, name)); err != nil {
			return err
		}
	}
	prov := filepath.Join(inputs, "geoip_RU_input_provenance.tsv")
	raw, err := os.ReadFile(prov)
	if err != nil {
		return err
	}
	var reduced bytes.Buffer
	for _, row := range bytes.SplitAfter(raw, []byte("\n")) {
		fields := bytes.Split(row, []byte("\t"))
		if len(fields) > 1 && slices.Contains(advisory, string(fields[1])) {
			continue
		}
		reduced.Write(row)
	}
	return os.WriteFile(prov, reduced.Bytes(), 0600)
}

type blockABVerdict struct {
	Allowed   bool                         `json:"publication_allowed"`
	Integrity string                       `json:"integrity_status"`
	Routing   string                       `json:"routing_critical_status"`
	Advisory  string                       `json:"advisory_status"`
	Baselines map[string]map[string]string `json:"advisory_baselines"`
}

// Exercise the real native source-health Run and worker at the same pinned
// inputs as the A/B. The Core generation IDs are test-local, never Git refs.
func runCoreBlockHealth(opts CoreBlockABOptions, work, inputs, historicalBlock string) (map[string]any, error) {
	report := map[string]any{"status": "FAIL"}
	path := func(root, name string) string { return filepath.Join(root, name) }
	snapshot := func(label, block string) sourcehealth.Snapshot {
		out := path(work, label+"-clients")
		return sourcehealth.Snapshot{
			Provenance: path(out, "geoip_RU_input_provenance.tsv"), Manifest: path(out, "geoip_RU_v41_manifest.json"),
			Upstream: inputs, Registry: inputs, Block: block,
			IPverse: path(inputs, "as-ip-blocks.tar.gz"), RIS: path(inputs, "v41-riswhois-inputs.tar.gz"),
			Origins:  path(out, "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"),
			RIR:      path(out, "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"),
			Telegram: path(inputs, "telegram-official-cidrs.txt"),
		}
	}
	historical := snapshot("historical", historicalBlock)
	core := snapshot("core", inputs)
	pinned := historical
	pinned.Manifest = path(opts.SnapshotDir, "geoip_RU_v41_manifest.json")
	pinned.Provenance = path(opts.SnapshotDir, "geoip_RU_input_provenance.tsv")
	// The first Core run must not require the historical block directory.
	pinned.Block = inputs
	pinnedDAT := path(opts.SnapshotDir, "geoip_RU.dat")
	pinnedRelease := path(opts.SnapshotDir, "geoip_RU_v41_release_manifest.json")
	historicalDAT := path(work, "historical-clients/geoip_RU.dat")
	coreDAT := path(work, "core-clients/geoip_RU.dat")
	historicalUnbound, err := os.ReadFile(historical.Manifest)
	if err != nil {
		return report, err
	}
	core2 := core
	core2.Manifest = path(work, "core-second-policy.json")
	unbound, err := os.ReadFile(core.Manifest)
	if err != nil {
		return report, err
	}
	if err := os.WriteFile(core2.Manifest, unbound, 0600); err != nil {
		return report, err
	}
	asset := func(file string) (replay.ReleaseAsset, error) {
		sha, size, err := replay.SHA256File(file)
		return replay.ReleaseAsset{SHA256: sha, Bytes: size}, err
	}
	release := func(policyPath, datPath, output string) error {
		p, err := asset(policyPath)
		if err != nil {
			return err
		}
		d, err := asset(datPath)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(map[string]any{"assets": map[string]replay.ReleaseAsset{
			"geoip_RU_v41_manifest.json": p, "geoip_RU.dat": d,
		}})
		if err != nil {
			return err
		}
		return os.WriteFile(output, raw, 0600)
	}
	readState := func(policyPath string) (json.RawMessage, blockABVerdict, error) {
		var doc struct {
			Diagnostic json.RawMessage `json:"block_diagnostic_state"`
			Health     blockABVerdict  `json:"source_health"`
		}
		raw, err := os.ReadFile(policyPath)
		if err == nil {
			err = json.Unmarshal(raw, &doc)
		}
		return doc.Diagnostic, doc.Health, err
	}
	run := func(label string, cfg sourcehealth.Options, isCore bool) error {
		for _, mode := range []string{"bind", "check"} {
			cfg.Mode = mode
			var summary bytes.Buffer
			if err := sourcehealth.Run(cfg, &summary); err != nil {
				return fmt.Errorf("%s %s source health: %w", label, mode, err)
			}
			var result struct {
				Required int            `json:"required_sources"`
				Health   blockABVerdict `json:"source_health"`
			}
			if err := json.Unmarshal(summary.Bytes(), &result); err != nil {
				return err
			}
			if !result.Health.Allowed || result.Health.Integrity != "PASS" || result.Health.Routing != "PASS" ||
				(isCore && (result.Required != 17 || result.Health.Advisory != "UNAVAILABLE" || len(result.Health.Baselines) != 0)) ||
				(!isCore && result.Required != 22) {
				return integrityErr("%s %s source health verdict differs from the block profile", label, mode)
			}
			report[label+"_"+mode] = result.Health
		}
		return nil
	}
	config := func(previous, candidate sourcehealth.Snapshot, previousRelease, previousDAT, candidateDAT, ref, previousTag, tag, label string) sourcehealth.Options {
		out := path(work, label+"-clients")
		return sourcehealth.Options{
			Previous: previous, Candidate: candidate, PreviousReleaseManifest: previousRelease,
			PreviousDAT: previousDAT, CandidateDAT: candidateDAT, Builder: opts.Worker, DataDir: opts.DataDir,
			NormalizedDir: path(work, label+"-replay/normalized"),
			BaseOrigins:   path(out, "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"), BaseRIR: path(out, "geoip_RU_rir_registered_prefixes.txt"),
			BaseBlocked: path(out, "geoip_RU_blocked_ip_exclusions.txt"), PreviousTag: previousTag,
			CandidateTag: tag, Predecessor: ref,
			// A Core comparison must not attempt last-healthy recovery.
			HealthyArchive: path(work, "must-not-read-healthy-archive"),
		}
	}
	const coreTag, core2Tag, historicalTag = "geoip-v41-snapshot-900000001.1", "geoip-v41-snapshot-900000002.1", "geoip-v41-snapshot-900000003.1"
	coreRef, core2Ref := strings.Repeat("1", 40), strings.Repeat("2", 40)
	coreRelease, core2Release := path(work, "core-release.json"), path(work, "core-second-release.json")
	if err := run("historical_to_core", config(pinned, core, pinnedRelease, pinnedDAT, coreDAT, opts.HistoricalRef, opts.HistoricalTag, coreTag, "core"), true); err != nil {
		return report, err
	}
	if err := release(core.Manifest, coreDAT, coreRelease); err != nil {
		return report, err
	}
	if err := run("core_to_core", config(core, core2, coreRelease, coreDAT, coreDAT, coreRef, coreTag, core2Tag, "core"), true); err != nil {
		return report, err
	}
	first, _, err := readState(core.Manifest)
	if err != nil {
		return report, err
	}
	second, _, err := readState(core2.Manifest)
	if err != nil || len(first) == 0 || !bytes.Equal(first, second) {
		return report, integrityErr("historical diagnostic anchor changed between Core generations")
	}
	if err := release(core2.Manifest, coreDAT, core2Release); err != nil {
		return report, err
	}
	cfg := config(core2, historical, core2Release, coreDAT, historicalDAT, core2Ref, core2Tag, historicalTag, "historical")
	cfg.HealthyArchive = opts.HealthyArchive
	cfg.HistoricalBlocks = sourcehealth.HistoricalBlockInputs{
		Policy: pinned.Manifest, ReleaseManifest: pinnedRelease, Provenance: pinned.Provenance,
		Archive: path(opts.SnapshotDir, "v41-block-inputs.tar.gz"),
	}
	if err := run("core_to_historical", cfg, false); err != nil {
		return report, err
	}
	_, prior, err := readState(pinned.Manifest)
	if err != nil {
		return report, err
	}
	_, recovered, err := readState(historical.Manifest)
	if err != nil || prior.Advisory != "DEGRADED" || recovered.Advisory != prior.Advisory || !reflect.DeepEqual(prior.Baselines, recovered.Baselines) {
		return report, integrityErr("historical advisory baseline was not preserved on recovery")
	}
	cfg.Mode = "check"
	cfg.HistoricalBlocks.Policy = core.Manifest
	var ignored bytes.Buffer
	if err := sourcehealth.Run(cfg, &ignored); err == nil || !strings.Contains(err.Error(), "historical policy differs") {
		return report, integrityErr("substituted historical policy was not rejected before health comparison")
	}
	report["substituted_history_rejected"] = true
	publication, err := runCoreBlockVerifier(opts, work, inputs, historicalBlock, core2.Manifest, core2Ref, core2Tag, coreTag, historicalTag, unbound, historicalUnbound)
	report["publication_verifier"] = publication
	if err != nil {
		return report, err
	}
	report["status"] = "PASS"
	return report, nil
}
