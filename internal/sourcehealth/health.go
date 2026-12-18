// Package sourcehealth orchestrates the production F-043-v2 worker and binds its
// decision to the candidate policy manifest.
package sourcehealth

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type Snapshot struct {
	Provenance, Manifest, Upstream, Registry, Block, IPverse, RIS, Origins, RIR, Telegram string
}

type Options struct {
	Previous, Candidate                                                               Snapshot
	PreviousReleaseManifest, CandidateReleaseManifest, CandidateDAT, Builder, DataDir string
	PreviousDAT                                                                       string
	PreviousTag, CandidateTag, Predecessor, HealthyArchive, Mode                      string
	NormalizedDir, BaseOrigins, BaseRIR, BaseBlocked                                  string

	ReviewedSemanticDriftSHA string
	HistoricalBlocks         HistoricalBlockInputs
}

type buildPolicy struct {
	OutputSHA       string            `json:"output_sha256"`
	ProvenanceSHA   string            `json:"input_provenance_sha256"`
	Profile         string            `json:"source_profile"`
	CoreBlocks      bool              `json:"core_blocks,omitempty"`
	Pipeline        string            `json:"pipeline_contract"`
	Reduced         *bool             `json:"reduced"`
	PreOverlay      string            `json:"pre_overlay_sha256"`
	NormalizedSHA   string            `json:"normalized_manifest_sha256"`
	InputSHA        map[string]string `json:"input_sha256"`
	RegionalOrigins struct {
		SelectedSHA string `json:"selected_origin_input_sha256"`
	} `json:"regional_origin_prefixes"`
	Telegram struct {
		SHA string `json:"input_sha256"`
	} `json:"telegram_official"`
}

type boundError struct {
	Code   string `json:"code"`
	Source string `json:"source"`
}

func (e *boundError) Error() string     { return e.Code + ": " + e.Source }
func failure(code, source string) error { return &boundError{code, source} }

func WriteFailure(w io.Writer, err error) {
	var e *boundError
	if !errors.As(err, &e) {
		e = &boundError{"MANDATORY_SOURCE_INVALID", "input"}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"source_health": map[string]any{
		"contract": "F-043-v2", "publication_allowed": false, "semantic_status": "FAIL",
		"needs_review": true, "required": true, "source": e.Source, "reason_code": e.Code,
	}})
}

func verifyDigest(path, expected string) error {
	sha, _, err := replay.SHA256File(path)
	if err != nil || sha != expected {
		return errors.New("input digest differs from policy")
	}
	return nil
}

func readJSON(path string, target any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

func loadPolicy(path, provenance string) (buildPolicy, map[string]json.RawMessage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return buildPolicy{}, nil, err
	}
	var policy buildPolicy
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &policy) != nil || json.Unmarshal(raw, &document) != nil {
		return policy, nil, errors.New("invalid build policy manifest")
	}
	return policy, document, verifyDigest(provenance, policy.ProvenanceSHA)
}

func verifyPreviousRelease(manifest, releasePath, dat string) error {
	var release struct {
		Assets map[string]struct {
			Bytes int64  `json:"bytes"`
			SHA   string `json:"sha256"`
		} `json:"assets"`
	}
	if err := readJSON(releasePath, &release); err != nil {
		return err
	}
	want := release.Assets["geoip_RU_v41_manifest.json"]
	digest, size, err := replay.SHA256File(manifest)
	if err != nil || size != want.Bytes || digest != want.SHA {
		return errors.New("predecessor policy does not match bound release")
	}
	want = release.Assets["geoip_RU.dat"]
	digest, size, err = replay.SHA256File(dat)
	if err != nil || size != want.Bytes || digest != want.SHA {
		return failure("INPUT_BINDING_MISMATCH", "previous-dat")
	}
	return nil
}

const hostSource = "antifilter-ip.lst"
const telegramSource = "telegram-official-cidrs.txt"

var pinnedBlocks = []string{
	"geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
	"geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
}

var datSources = map[string][]string{
	"hydra-geoip.dat":     {"DIRECT", "PRIVATE", "WHITELIST"},
	"loyalsoldier-ru.dat": {"RU"}, "loyalsoldier-by.dat": {"BY"}, "loyalsoldier-private.dat": {"PRIVATE"},
	"v2fly-geoip.dat": {"BY", "KZ", "RU"},
}

var rirSources = map[string]string{
	"delegated-afrinic-latest": "afrinic", "delegated-apnic-latest": "apnic",
	"delegated-arin-extended-latest": "arin", "delegated-lacnic-latest": "lacnic", "delegated-ripencc-latest": "ripencc",
}

func snapshotSpec(input Snapshot, coreBlocks bool) (map[string]any, map[string]string) {
	return snapshotSpecProfile(input, coreBlocks, false)
}

func snapshotSpecProfile(input Snapshot, coreBlocks, coreUpstream bool) (map[string]any, map[string]string) {
	paths := make(map[string]string)
	add := func(root, name string) map[string]any {
		path := filepath.Join(root, name)
		paths[name] = path
		return map[string]any{"name": name, "path": path}
	}
	var dat, rir, block, iana []map[string]any
	for name, categories := range datSources {
		if coreUpstream && name != "loyalsoldier-private.dat" {
			continue
		}
		row := add(input.Upstream, name)
		row["expected"] = categories
		dat = append(dat, row)
	}
	for name, registry := range rirSources {
		row := add(input.Registry, name)
		row["registry"] = registry
		rir = append(rir, row)
	}
	blockNames := []string{"antifilter-subnet.lst"}
	if !coreBlocks {
		blockNames = append([]string{hostSource, "antifilter-subnet.lst"}, pinnedBlocks...)
	}
	for _, name := range blockNames {
		block = append(block, add(input.Block, name))
	}
	for _, name := range []string{"iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv"} {
		iana = append(iana, add(input.Registry, name))
	}
	add(input.Upstream, telegramSource)
	if !coreUpstream {
		for _, name := range []string{"v2fly-geoip.dat.sha256sum", "w1zardz-ru-ipv4.txt"} {
			add(input.Upstream, name)
		}
	}
	paths["as-ip-blocks.tar.gz"] = input.IPverse
	return map[string]any{
		"dat": dat, "rir": rir, "block": block, "iana": iana, "ipverse": input.IPverse,
		"provenance": input.Provenance, "bound_paths": paths, "w1zardz": paths["w1zardz-ru-ipv4.txt"],
		"v2fly_checksum": paths["v2fly-geoip.dat.sha256sum"], "materialize_upstream": true,
	}, paths
}

func verifyPins(before, after map[string]string, coreBlocks bool) error {
	static := strings.Join(slices.Sorted(slices.Values(replay.TelegramPrefixes)), "\n")
	if fmt.Sprintf("%x", sha256.Sum256([]byte(static))) != "f13514771c014ed7d00703b8738e44947eb86247b60311f620f888d4db40564a" {
		return failure("PROTECTED_SEGMENT_CHANGED", "runetfreedom-static-telegram")
	}
	if coreBlocks {
		return nil
	}
	for _, name := range pinnedBlocks {
		old, _, err := replay.SHA256File(before[name])
		if err != nil {
			return err
		}
		if verifyDigest(after[name], old) != nil {
			return failure("PINNED_SEGMENT_CHANGED", name)
		}
	}
	return nil
}

func risInputs(input Snapshot, root string) ([2]map[string]any, error) {
	var result [2]map[string]any
	if err := replay.RestorePolicyRIS(input.RIS, input.Manifest, root); err != nil {
		return result, failure("RIS_SEMANTIC_INVALID", "RIS")
	}
	var metadata struct {
		Sources map[string]struct {
			Status string
			SHA    string         `json:"sha256"`
			Bytes  int64          `json:"bytes"`
			Counts map[string]int `json:"counts"`
		}
	}
	if err := readJSON(filepath.Join(root, "riswhois-manifest.json"), &metadata); err != nil {
		return result, failure("RIS_SEMANTIC_INVALID", "RIS")
	}
	for i, family := range []string{"4", "6"} {
		row := metadata.Sources[family]
		if row.Status == "unknown" {
			continue
		}
		if len(row.Counts) != 4 {
			return result, failure("RIS_SEMANTIC_INVALID", "RIS")
		}
		for _, key := range []string{"as_set", "excluded", "low_visibility", "rows"} {
			if _, found := row.Counts[key]; !found {
				return result, failure("RIS_SEMANTIC_INVALID", "RIS")
			}
		}
		result[i] = map[string]any{"path": filepath.Join(root, "riswhoisdump.IPv"+family+".gz"),
			"bytes": row.Bytes, "sha256": row.SHA, "counts": row.Counts}
	}
	return result, nil
}

func runWorker(builder, dir, command, filename string, req, result any) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "request.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	if err := exec.Command(builder, command, path, dir).Run(); err != nil {
		return err
	}
	response := filepath.Join(dir, filename)
	var envelope struct {
		Error *boundError `json:"error"`
	}
	if err := readJSON(response, &envelope); err != nil {
		return err
	}
	if envelope.Error != nil {
		return envelope.Error
	}
	return readJSON(response, result)
}

// HealthyTag identifies the degraded predecessor's separately bound baseline archive.
func HealthyTag(path string) (string, error) {
	var prior struct {
		Health struct {
			Advisory  string `json:"advisory_status"`
			Baselines map[string]struct {
				Tag string `json:"last_healthy_snapshot"`
			} `json:"advisory_baselines"`
		} `json:"source_health"`
	}
	if err := readJSON(path, &prior); err != nil {
		return "", err
	}
	if prior.Health.Advisory != "DEGRADED" {
		return "", nil
	}
	tag := prior.Health.Baselines[hostSource].Tag
	if tag == "" {
		return "", errors.New("missing last healthy baseline tag")
	}
	return tag, nil
}

func candidateTag(opts Options) (string, error) {
	if opts.CandidateTag != "" {
		return opts.CandidateTag, nil
	}
	var release struct {
		Run     string `json:"workflow_run"`
		Attempt int    `json:"run_attempt"`
	}
	if err := readJSON(opts.CandidateReleaseManifest, &release); err != nil {
		return "", err
	}
	parts := strings.Split(release.Run, "/")
	return "geoip-v41-snapshot-" + parts[len(parts)-1] + "." + strconv.Itoa(release.Attempt), nil
}

func writeBinding(path, mode, ref string, doc map[string]json.RawMessage, report json.RawMessage) error {
	if mode == "check" {
		var actual, expected any
		refJSON, _ := json.Marshal(ref)
		if !json.Valid(doc["source_health"]) || json.Unmarshal(doc["source_health"], &actual) != nil ||
			json.Unmarshal(report, &expected) != nil || !reflect.DeepEqual(actual, expected) ||
			string(doc["predecessor_release_sha"]) != string(refJSON) {
			return failure("SOURCE_HEALTH_MISMATCH", "policy")
		}
		return nil
	}
	if _, exists := doc["source_health"]; exists {
		return errors.New("already finalized")
	}
	if _, exists := doc["predecessor_release_sha"]; exists {
		return errors.New("already finalized")
	}
	doc["source_health"] = report
	doc["predecessor_release_sha"], _ = json.Marshal(ref)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Run evaluates the v42 source-health gate with the existing native worker.
func Run(opts Options, stdout io.Writer) error {
	if opts.Mode != "bind" && opts.Mode != "check" {
		return errors.New("source health needs bind or check mode")
	}
	if digest := opts.ReviewedSemanticDriftSHA; digest != "" &&
		(os.Getenv("GITHUB_EVENT_NAME") == "pull_request" || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "") {
		return failure("REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison")
	}
	candidate, doc, err := loadPolicy(opts.Candidate.Manifest, opts.Candidate.Provenance)
	if err != nil {
		return err
	}
	var inputDoc map[string]json.RawMessage
	if json.Unmarshal(doc["input_sha256"], &inputDoc) != nil || inputDoc == nil ||
		doc["base_v37_sha256"] != nil || inputDoc["base_v37_geoip"] != nil ||
		string(doc["reduced"]) == "null" || verifyDigest(opts.CandidateDAT, candidate.OutputSHA) != nil {
		return errors.New("candidate DAT or build policy binding mismatch")
	}
	if err := verifyProfile(opts, candidate); err != nil {
		return err
	}
	if err := verifyPreviousRelease(opts.Previous.Manifest, opts.PreviousReleaseManifest, opts.PreviousDAT); err != nil {
		return err
	}
	previous, previousDoc, err := loadPolicy(opts.Previous.Manifest, opts.Previous.Provenance)
	if err != nil {
		return err
	}
	if previous.OutputSHA != "" && verifyDigest(opts.PreviousDAT, previous.OutputSHA) != nil {
		return failure("INPUT_BINDING_MISMATCH", "previous-dat")
	}
	// Compare both generations under the candidate block contract. A historical
	// predecessor supplies the same critical subnet without its advisory bytes.
	// The historical path still verifies all of its original inputs.
	coreUpstream := candidate.Pipeline == "v42-core-v1"
	if previous.Pipeline == "v42-core-v1" && (!previous.CoreBlocks || !coreUpstream) {
		return errors.New("Core predecessor cannot supply a historical upstream inventory")
	}
	oldSpec, oldPaths := snapshotSpecProfile(opts.Previous, candidate.CoreBlocks, coreUpstream)
	newSpec, newPaths := snapshotSpecProfile(opts.Candidate, candidate.CoreBlocks, coreUpstream)
	dir, err := os.MkdirTemp("", "v42-source-health-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	baselineDoc, baselineTag := previousDoc, opts.PreviousTag
	comparisonProvenance := opts.Previous.Provenance
	if previous.CoreBlocks && !candidate.CoreBlocks {
		var root string
		baselineDoc, baselineTag, root, comparisonProvenance, err = recoverHistoricalBlocks(opts.HistoricalBlocks, previousDoc, opts.Previous.Provenance, dir)
		if err != nil {
			return err
		}
		for _, row := range oldSpec["block"].([]map[string]any) {
			name := row["name"].(string)
			if name == hostSource || slices.Contains(pinnedBlocks, name) {
				oldPaths[name] = filepath.Join(root, name)
				row["path"] = oldPaths[name]
			}
		}
		oldSpec["provenance"] = comparisonProvenance
	}
	var availability struct {
		Rows []json.RawMessage `json:"rows"`
	}
	required := slices.Sorted(maps.Keys(newPaths))
	if err := runWorker(opts.Builder, dir, "source-health-availability", "health-availability.json", map[string]any{
		"previous": comparisonProvenance, "candidate": opts.Candidate.Provenance, "required": required, "advisory": []string{},
	}, &availability); err != nil {
		return err
	}
	integrity := true
	if len(availability.Rows) != len(required) {
		return errors.New("incomplete source availability report")
	}
	for _, raw := range availability.Rows {
		var row struct {
			Required bool `json:"required"`
			Review   bool `json:"needs_review"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		integrity = integrity && !(row.Required && row.Review)
	}
	if err := verifyPins(oldPaths, newPaths, candidate.CoreBlocks); err != nil {
		return err
	}
	var origins [2]originRecords
	specs := [2]map[string]any{oldSpec, newSpec}
	for i, snapshot := range []struct {
		input  Snapshot
		policy buildPolicy
		paths  map[string]string
	}{{opts.Previous, previous, oldPaths}, {opts.Candidate, candidate, newPaths}} {
		tsv := filepath.Join(dir, fmt.Sprintf("prefixes-%d.tsv", i))
		origins[i], err = materializedInputs(snapshot.input, snapshot.policy, snapshot.paths[telegramSource], tsv)
		if err != nil {
			return err
		}
		ris, err := risInputs(snapshot.input, filepath.Join(dir, fmt.Sprintf("ris-%d", i)))
		if err != nil {
			return err
		}
		specs[i]["prefixes"], specs[i]["ris"] = tsv, ris
	}
	overlayExclusions, err := readOverlayExclusions(opts.DataDir)
	if err != nil {
		return err
	}
	var inventory struct {
		Derived, Raw, Records, RIS []any
		DerivedSentinels           []any           `json:"derived_sentinels"`
		RawSentinels               []any           `json:"raw_sentinels"`
		RegionalASNRanges          [][2]uint64     `json:"regional_asn_ranges"`
		GuardASNs                  map[uint32]bool `json:"guard_asns"`
		FallbackPrefixes           []netip.Prefix  `json:"fallback_prefixes"`

		RoutingExtra     []netip.Prefix          `json:"routing_extra"`
		RoutingHard      []netip.Prefix          `json:"routing_hard"`
		RoutingSentinels map[string][]netip.Addr `json:"routing_sentinels"`
	}
	if err := runWorker(opts.Builder, dir, "source-health-inventory", "health.json", map[string]any{
		"snapshots":          specs,
		"sentinel_path":      filepath.Join(opts.DataDir, "v41-routing-fixtures.tsv"),
		"sentinel_sha256":    candidate.InputSHA["routing_fixtures"],
		"guard_path":         filepath.Join(opts.DataDir, "v41-global-infrastructure-asns.tsv"),
		"overlay_exclusions": overlayExclusions,
	}, &inventory); err != nil {
		return err
	}
	admission, err := loadOriginAdmission(opts.DataDir, inventory.RegionalASNRanges, inventory.GuardASNs, inventory.FallbackPrefixes)
	if err != nil {
		return err
	}
	originRows, err := compareOrigins(origins[0], origins[1], admission)
	if err != nil {
		return err
	}
	outcomeRows, err := routingOutcome(opts, origins[1], admission, inventory.RoutingExtra, inventory.RoutingHard, inventory.RoutingSentinels)
	if err != nil {
		return err
	}
	warnUnchangedWeakRISLoss(integrity, inventory.RIS, outcomeRows)
	rows := slices.Concat(inventory.Derived, originRows,
		inventory.DerivedSentinels, inventory.Raw, inventory.RawSentinels, inventory.Records, inventory.RIS, outcomeRows)
	var before, after string
	if !candidate.CoreBlocks {
		before, _, err = replay.SHA256File(oldPaths[hostSource])
		if err != nil {
			return err
		}
		after, _, err = replay.SHA256File(newPaths[hostSource])
		if err != nil {
			return err
		}
	}
	tag, err := candidateTag(opts)
	if err != nil {
		return err
	}
	var decision struct {
		Report       json.RawMessage
		ReviewDigest string `json:"semantic_review_digest"`
		Baseline     struct {
			Recovered []int
			Rows      []any
		}
	}
	if err := runWorker(opts.Builder, dir, "source-health-publication", "health-publication.json", map[string]any{
		"semantic_sources": rows, "predecessor_release_sha": opts.Predecessor, "observed_sha256": after,
		"candidate_snapshot": tag, "integrity_ok": integrity, "core_blocks": candidate.CoreBlocks,
		"input_provenance_sha256": candidate.ProvenanceSHA, "candidate_sha256": candidate.OutputSHA,
		"reviewed_semantic_drift_sha256": opts.ReviewedSemanticDriftSHA,
		"baseline": map[string]any{"previous_policy": baselineDoc, "previous_observed_sha256": before,
			"previous_snapshot": baselineTag, "healthy_archive": opts.HealthyArchive, "candidate_hosts": newPaths[hostSource]},
	}, &decision); err != nil {
		return err
	}
	for _, index := range decision.Baseline.Recovered {
		row, ok := rows[index].(map[string]any)
		if !ok {
			return errors.New("invalid recovered Source Health row")
		}
		row["needs_review"], row["recovered_against"] = false, "last_healthy"
	}
	rows = append(rows, decision.Baseline.Rows...)
	var verdict struct {
		Allowed   bool              `json:"publication_allowed"`
		Degraded  []json.RawMessage `json:"degraded_sources"`
		Routing   string            `json:"routing_critical_status"`
		Integrity string            `json:"integrity_status"`
	}
	if err := json.Unmarshal(decision.Report, &verdict); err != nil {
		return err
	}
	status := semanticStatus(rows, verdict.Allowed, len(verdict.Degraded) != 0)
	if verdict.Routing == "REVIEWED_RECOVERY" {
		status = "REVIEWED_SEMANTIC_DRIFT"
	}
	summary := map[string]any{
		"candidate_sha256": candidate.OutputSHA, "required_sources": len(required), "advisory_sources": 0,
		"minimum":      "50% of previous bytes; structural validation remains mandatory",
		"needs_review": !verdict.Allowed, "sources": availability.Rows,
		"semantic_status":  status,
		"semantic_sources": rows, "source_health": decision.Report,
	}
	if !verdict.Allowed && decision.ReviewDigest != "" {
		summary["semantic_review_digest"] = decision.ReviewDigest
	}
	if err := json.NewEncoder(stdout).Encode(summary); err != nil {
		return err
	}
	if !integrity {
		return failure("MANDATORY_SIZE_LOSS", "provenance")
	}
	if !verdict.Allowed {
		if opts.ReviewedSemanticDriftSHA != "" && verdict.Integrity == "PASS" {
			return failure("REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison")
		}
		return failure("MANDATORY_SEMANTIC_DRIFT", "comparison")
	}
	if candidate.CoreBlocks {
		// The predecessor policy was authenticated by verifyPreviousRelease.
		// Read its already verified digest from the release binding; no advisory IO.
		var release struct {
			Assets map[string]struct {
				SHA string `json:"sha256"`
			} `json:"assets"`
		}
		if err := readJSON(opts.PreviousReleaseManifest, &release); err != nil {
			return err
		}
		state := carryBlockDiagnosticState(previous.CoreBlocks, previousDoc, opts.Predecessor, opts.PreviousTag, release.Assets["geoip_RU_v41_manifest.json"].SHA)
		if err := bindBlockDiagnosticState(opts.Mode, doc, state); err != nil {
			return err
		}
	}
	return writeBinding(opts.Candidate.Manifest, opts.Mode, opts.Predecessor, doc, decision.Report)
}

func semanticStatus(rows []any, allowed, degraded bool) string {
	switch {
	case degraded:
		return "ADVISORY_SEMANTIC_DRIFT"
	case !allowed:
		return "FAIL"
	}
	unknown, warnings := false, false
	for _, item := range rows {
		row, _ := item.(map[string]any)
		unknown = unknown || row["semantic_status"] == "UNKNOWN"
		entries, _ := row["warnings"].([]any)
		warnings = warnings || len(entries) != 0
	}
	switch {
	case unknown && warnings:
		return "CHECKED_WITH_WARNINGS_AND_UNKNOWN"
	case warnings:
		return "CHECKED_WITH_WARNINGS"
	case unknown:
		return "CHECKED_WITH_UNKNOWN"
	default:
		return "CHECKED"
	}
}
