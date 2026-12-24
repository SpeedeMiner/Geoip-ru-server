package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// BuildOptions configures a production Authoritative Core policy build.
type BuildOptions struct {
	InputsDir      string
	ReplayDir      string
	BGPIndexDir    string
	DataDir        string
	RISDir         string
	HoldInputsDir  string
	NormalizedDir  string
	AsOf           string
	Profile        string
	StrictSHA256   bool
	LockFile       string
	CoreBlocks     bool
	CoreUpstream   bool
	NativeUpstream bool
	// PreparedReplay is available only for a replay generated in this process.
	PreparedReplay *ReplayPreparation
}

// BuildSelfChecks records the fail-closed pre-emission invariant checks.
type BuildSelfChecks struct {
	MandatoryNonEmpty        bool `json:"mandatory_non_empty"`
	CoreCorporateNonEmpty    bool `json:"core_corporate_non_empty"`
	PrivateNonEmptyBothFam   bool `json:"private_non_empty_both_families"`
	FinalRUNonEmptyBothFam   bool `json:"final_ru_non_empty_both_families"`
	FinalDisjointPrivate     bool `json:"final_disjoint_private"`
	FinalDisjointHardBlocks  bool `json:"final_disjoint_hard_blocks"`
	FinalDisjointMandatory   bool `json:"final_disjoint_mandatory"`
	FinalDisjointGlobalGuard bool `json:"final_disjoint_global_guard"`
	FinalDisjointAdmission   bool `json:"final_disjoint_admission"`
	StageDigestsMatchSummary bool `json:"stage_digests_match_summary"`
	AllPassed                bool `json:"all_passed"`
}

// BuildResult contains the verified 13-stage Authoritative Core policy output.
type BuildResult struct {
	Profile            string
	CoreBlocks         bool
	AsOf               string
	Snapshot           Snapshot
	SnapshotSHA256     string
	RU                 ipset.Space
	PRIVATE            ipset.Space
	EffectiveBlocked   ipset.Space
	AdmissionMask      ipset.Space
	GlobalGuardMask    ipset.Space
	UnobservedIPv6Mask ipset.Space
	PreGuardRU         ipset.Space
	Stages             map[string]ipset.Space
	StageSummaries     map[string]SpaceSummary
	SelfChecks         BuildSelfChecks
	HoldReport         *HoldReport
	inputs             policyInputs
	rawStages          map[string]policySpace
}

// StageNames returns the canonical 13 policy stage names (P01..P12 + mandatory).
func StageNames() []string {
	out := make([]string, len(policyStageNames))
	copy(out, policyStageNames[:])
	return out
}

func bindHoldInputs(snap *Snapshot, holdDir string) error {
	if holdDir == "" {
		return nil
	}
	ctxPath := filepath.Join(holdDir, "context.json")
	info, err := os.Stat(ctxPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	ctxSHA, err := replay.SHA256FileHex(ctxPath)
	if err != nil {
		return fmt.Errorf("bind hold-context: %w", err)
	}
	snap.Files["hold-context"] = InputFile{Path: ctxPath, SHA256: ctxSHA}

	entries, err := os.ReadDir(holdDir)
	if err != nil {
		return fmt.Errorf("read hold dir: %w", err)
	}
	bind := func(key, path string) error {
		if _, exists := snap.Files[key]; exists {
			return fmt.Errorf("duplicate HOLD input: %s", key)
		}
		sum, err := replay.SHA256FileHex(path)
		if err != nil {
			return err
		}
		snap.Files[key] = InputFile{Path: path, SHA256: sum}
		return nil
	}
	for _, e := range entries {
		name := e.Name()
		full := filepath.Join(holdDir, name)
		// PrepareHoldInputs writes each pinned release in its own directory.
		if e.IsDir() && holdRef.MatchString(name) {
			if err := bind("hold-manifest-"+name, filepath.Join(full, HoldReleaseManifest)); err != nil {
				return err
			}
			if err := bind("hold-dat-"+name, filepath.Join(full, HoldDATName)); err != nil {
				return err
			}
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		switch {
		case name == "v42-review-state.json":
			sum, err := replay.SHA256FileHex(full)
			if err != nil {
				return fmt.Errorf("bind hold-state: %w", err)
			}
			snap.Files["hold-state"] = InputFile{Path: full, SHA256: sum}
		case strings.HasPrefix(name, "manifest-") && strings.HasSuffix(name, ".json"):
			ref := strings.TrimSuffix(strings.TrimPrefix(name, "manifest-"), ".json")
			if err := bind("hold-manifest-"+ref, full); err != nil {
				return err
			}
		case strings.HasPrefix(name, "dat-") && strings.HasSuffix(name, ".dat"):
			ref := strings.TrimSuffix(strings.TrimPrefix(name, "dat-"), ".dat")
			if err := bind("hold-dat-"+ref, full); err != nil {
				return err
			}
		}
	}
	return nil
}

// verifyBuildSelfChecks enforces all fail-closed invariants before emission.
func verifyBuildSelfChecks(inputs policyInputs, stages map[string]policySpace) (BuildSelfChecks, map[string]ipset.Space, map[string]SpaceSummary, error) {
	spStages := make(map[string]ipset.Space, len(policyStageNames))
	summaries := make(map[string]SpaceSummary, len(policyStageNames))
	allDigestsOK := true
	for _, name := range policyStageNames {
		ps := stages[name]
		sp := ps.toIPSetSpace()
		sum := summarizePolicySpace(ps)
		if sp.BinaryDigest() != sum.SHA256 {
			allDigestsOK = false
		}
		spStages[name] = sp
		summaries[name] = sum
	}
	private := spStages["P01"]
	hard := spStages["P08"]
	admission := spStages["P09"]
	finalRU := spStages["P12"]
	mandatory := spStages["mandatory"]
	coreCorp := inputs["core-company"].toIPSetSpace()

	checks := BuildSelfChecks{
		MandatoryNonEmpty:        !mandatory.IsEmpty(),
		CoreCorporateNonEmpty:    !coreCorp.IsEmpty(),
		PrivateNonEmptyBothFam:   !private.V4.IsEmpty() && !private.V6.IsEmpty(),
		FinalRUNonEmptyBothFam:   !finalRU.V4.IsEmpty() && !finalRU.V6.IsEmpty(),
		FinalDisjointPrivate:     finalRU.Intersect(private).IsEmpty(),
		FinalDisjointHardBlocks:  finalRU.Intersect(hard).IsEmpty(),
		FinalDisjointMandatory:   finalRU.Intersect(mandatory).IsEmpty(),
		FinalDisjointAdmission:   finalRU.Intersect(admission).IsEmpty(),
		FinalDisjointGlobalGuard: finalRU.Intersect(spStages["P10"]).IsEmpty(),
		StageDigestsMatchSummary: allDigestsOK,
	}
	checks.AllPassed = checks.MandatoryNonEmpty &&
		checks.CoreCorporateNonEmpty &&
		checks.PrivateNonEmptyBothFam &&
		checks.FinalRUNonEmptyBothFam &&
		checks.FinalDisjointPrivate &&
		checks.FinalDisjointHardBlocks &&
		checks.FinalDisjointMandatory &&
		checks.FinalDisjointAdmission &&
		checks.FinalDisjointGlobalGuard &&
		checks.StageDigestsMatchSummary

	if !checks.MandatoryNonEmpty {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: mandatory exclusions set is empty")}
	}
	if !checks.CoreCorporateNonEmpty {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: CORE_CORPORATE set is empty")}
	}
	if !checks.PrivateNonEmptyBothFam {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: PRIVATE set is empty in IPv4 or IPv6")}
	}
	if !checks.FinalRUNonEmptyBothFam {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU set is empty in IPv4 or IPv6")}
	}
	if !checks.FinalDisjointPrivate {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU intersects PRIVATE")}
	}
	if !checks.FinalDisjointHardBlocks {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU intersects hard exclusions (P08)")}
	}
	if !checks.FinalDisjointMandatory {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU intersects mandatory exclusions")}
	}
	if !checks.FinalDisjointAdmission {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU intersects admission exclusions (P09)")}
	}
	if !checks.FinalDisjointGlobalGuard {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: final RU intersects global infrastructure guard (P10)")}
	}
	if !checks.StageDigestsMatchSummary {
		return checks, spStages, summaries, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("policy guard failed: stage BinaryDigest does not match summarizePolicySpace()")}
	}
	return checks, spStages, summaries, nil
}

// RunBuild executes the consolidated Authoritative Core policy pipeline using
// internal/ipset and the verified 13-stage computeAuthoritativePolicy() logic.
func RunBuild(opts BuildOptions) (*BuildResult, error) {
	profile := strings.TrimSpace(opts.Profile)
	if profile == "" {
		profile = "v42"
	}
	if profile != "v42" {
		return nil, &replay.ExitCodeError{Code: 1, Err: fmt.Errorf("geoip-ctl build supports profile v42 (v42-authoritative-core), got %q", profile)}
	}
	if opts.InputsDir == "" {
		return nil, &replay.ExitCodeError{Code: 1, Err: fmt.Errorf("inputs-dir is required")}
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(opts.InputsDir, ".github", "data")
	}
	bgpIndexDir := opts.BGPIndexDir
	if bgpIndexDir == "" {
		if opts.ReplayDir != "" {
			bgpIndexDir = filepath.Join(opts.ReplayDir, "loo-bgp-index")
		} else {
			bgpIndexDir = filepath.Join(opts.InputsDir, "loo-bgp-index")
		}
	}
	asOf := opts.AsOf
	if asOf == "" {
		mp := filepath.Join(opts.InputsDir, "geoip_RU_v41_manifest.json")
		if raw, err := os.ReadFile(mp); err == nil {
			var doc struct {
				ReviewAsOf string `json:"review_as_of"`
			}
			if json.Unmarshal(raw, &doc) == nil && doc.ReviewAsOf != "" {
				asOf = doc.ReviewAsOf
			}
		}
	}
	if asOf == "" {
		asOf = time.Now().UTC().Format(time.DateOnly)
	}
	if _, err := time.Parse(time.DateOnly, asOf); err != nil {
		return nil, &replay.ExitCodeError{Code: 1, Err: fmt.Errorf("invalid as-of date %q: %w", asOf, err)}
	}

	if (opts.CoreUpstream || opts.NativeUpstream) && !opts.CoreBlocks {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("Core upstream requires Core blocked-source build")}
	}
	if opts.CoreBlocks && !opts.StrictSHA256 {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("Core blocked-source build requires strict replay")}
	}
	if opts.StrictSHA256 {
		replayDir := opts.ReplayDir
		if replayDir == "" {
			return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("strict build requires verified replay directory")}
		}
		normDir := opts.NormalizedDir
		if normDir == "" {
			normDir = filepath.Join(replayDir, "normalized")
		}
		for _, pair := range [][2]string{
			{bgpIndexDir, filepath.Join(replayDir, "loo-bgp-index")},
			{normDir, filepath.Join(replayDir, "normalized")},
		} {
			actual, err1 := os.Stat(pair[0])
			expected, err2 := os.Stat(pair[1])
			if err1 != nil || err2 != nil || !os.SameFile(actual, expected) {
				return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("strict build must use bound replay index and normalized directories")}
			}
		}
		if opts.PreparedReplay != nil {
			if opts.PreparedReplay.prepared == nil {
				return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("incomplete prepared replay")}
			}
			if err := opts.PreparedReplay.prepared.Validate(opts.InputsDir, dataDir, replayDir, opts.LockFile, asOf, opts.CoreBlocks, opts.CoreUpstream, opts.NativeUpstream); err != nil {
				return nil, err
			}
		} else if err := replay.VerifyBuildReplayInventory(opts.InputsDir, dataDir, replayDir, opts.LockFile, asOf, opts.CoreBlocks, opts.CoreUpstream, opts.NativeUpstream); err != nil {
			return nil, err
		}
	}

	if opts.PreparedReplay != nil && !opts.StrictSHA256 {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("prepared replay requires strict build")}
	}
	hashFile := replay.SHA256FileHex
	if opts.PreparedReplay != nil {
		hashFile = opts.PreparedReplay.prepared.HashFile
	}
	snapshot, err := bindSnapshotFromDirProfileWithHash(opts.InputsDir, bgpIndexDir, dataDir, asOf, opts.CoreBlocks, hashFile, opts.ReplayDir)
	if err != nil {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("bind snapshot: %w", err)}
	}
	if opts.PreparedReplay != nil {
		snapshot.prepared = opts.PreparedReplay.prepared
	}
	if err := bindHoldInputs(&snapshot, opts.HoldInputsDir); err != nil {
		return nil, &replay.ExitCodeError{Code: 2, Err: err}
	}

	normSnap := Snapshot{AsOf: snapshot.AsOf, Files: make(map[string]InputFile, len(snapshot.Files))}
	for k, v := range snapshot.Files {
		normSnap.Files[k] = InputFile{Path: filepath.ToSlash(v.Path), SHA256: v.SHA256}
	}
	rawSnap, err := json.Marshal(normSnap)
	if err != nil {
		return nil, err
	}
	snapSHA := sha256HexBytes(append(rawSnap, '\n'))

	inputs, _, err := preparePolicySnapshotWithReplay(snapshot, opts.CoreBlocks, opts.PreparedReplay)
	if err != nil {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("prepare policy snapshot: %w", err)}
	}
	var baselineDisabled map[string]bool
	if inputs["ipv6-ris"].empty() {
		baselineDisabled = map[string]bool{"unobserved-ipv6-guard": true}
	}
	res, err := computeAuthoritativePolicy(inputs, baselineDisabled)
	if err != nil {
		return nil, &replay.ExitCodeError{Code: 3, Err: err}
	}

	checks, spStages, summaries, err := verifyBuildSelfChecks(inputs, res.stages)
	if err != nil {
		return nil, err
	}

	// PreGuardRU is RU after P01, P08, P09 and before P10/P11.
	preGuard := res.stages["P05"].union(res.stages["P07"]).
		subtract(res.stages["P01"], res.stages["P08"], res.stages["P09"]).
		toIPSetSpace()

	pSnap := policySnapshot{AsOf: snapshot.AsOf, Files: make(map[string]policyInputFile, len(snapshot.Files)), prepared: snapshot.prepared}
	for k, v := range snapshot.Files {
		pSnap.Files[k] = policyInputFile{Path: v.Path, SHA256: v.SHA256}
	}
	_, holdReport, holdErr := evaluatePolicyHOLD(pSnap)
	if holdErr != nil {
		return nil, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("evaluate hold report: %w", holdErr)}
	}

	return &BuildResult{
		Profile:            "v42-authoritative-core",
		CoreBlocks:         opts.CoreBlocks,
		AsOf:               asOf,
		Snapshot:           snapshot,
		SnapshotSHA256:     snapSHA,
		HoldReport:         holdReport,
		RU:                 spStages["P12"],
		PRIVATE:            spStages["P01"],
		EffectiveBlocked:   spStages["P08"],
		AdmissionMask:      spStages["P09"],
		GlobalGuardMask:    spStages["P10"],
		UnobservedIPv6Mask: spStages["P11"],
		PreGuardRU:         preGuard,
		Stages:             spStages,
		StageSummaries:     summaries,
		SelfChecks:         checks,
		inputs:             inputs,
		rawStages:          res.stages,
	}, nil
}

// ComputeStageSummaries converts a map of ipset.Space stages to sorted SpaceSummary.
func ComputeStageSummaries(stages map[string]ipset.Space) map[string]SpaceSummary {
	names := make([]string, 0, len(stages))
	for k := range stages {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make(map[string]SpaceSummary, len(names))
	for _, k := range names {
		sp := stages[k]
		out[k] = SpaceSummary{
			IPv4:   sp.V4.Count(),
			IPv6:   sp.V6.Count(),
			SHA256: sp.BinaryDigest(),
		}
	}
	return out
}
