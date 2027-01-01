package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// RegressionLocalizationOptions configures strictly offline localization of Precision/Recall
// regressions using Ground Truth, Leave-One-Out, build stage digests, policy tables, and
// Locked Inputs CAS / replay metadata.
type RegressionLocalizationOptions struct {
	PanelPath                string
	Panel                    []GroundTruthPanelEntry
	BaselineDAT              string
	CandidateDAT             string
	BaselineSpaces           map[string]ipset.Space
	CandidateSpaces          map[string]ipset.Space
	LOOReport                *policy.Report
	LOOReportPath            string
	CounterfactualSpaces     map[string]map[string]ipset.Space
	BaselineBuildManifest    string
	CandidateBuildManifest   string
	DataDir                  string
	BaselineReleaseManifest  string
	CandidateReleaseManifest string
	BaselineCASIndex         string
	CandidateCASIndex        string
	BaselineReplayDigests    string
	CandidateReplayDigests   string
	BaselineUnavailable      map[string]bool
	CandidateUnavailable     map[string]bool
}

// SourceAttribution identifies a suspected LOO scenario or build stage associated with a regression.
type SourceAttribution struct {
	Scenario              string `json:"scenario"`
	Basis                 string `json:"basis"`
	RestoresExpectedRoute bool   `json:"restores_expected_route"`
	Auxiliary             bool   `json:"auxiliary,omitempty"`
	Stage                 string `json:"stage,omitempty"`
	Details               string `json:"details,omitempty"`
}

// RuleMatch records a policy table row overlapping a regressed sentinel prefix.
type RuleMatch struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Prefix  string `json:"prefix"`
	RuleKey string `json:"rule_key,omitempty"`
	RawRow  string `json:"raw_row,omitempty"`
}

// CommitAttribution classifies whether a regression stems from code/policy commit changes,
// locked input drift, both, or indeterminate metadata.
type CommitAttribution struct {
	Classification        string   `json:"classification"`
	BaselineSourceCommit  string   `json:"baseline_source_commit,omitempty"`
	CandidateSourceCommit string   `json:"candidate_source_commit,omitempty"`
	ChangedCASObjects     []string `json:"changed_cas_objects,omitempty"`
	ChangedBuildInputs    []string `json:"changed_build_inputs,omitempty"`
	ChangedReplaySets     []string `json:"changed_replay_sets,omitempty"`
	FirstBadCommit        string   `json:"first_bad_commit,omitempty"`
}

// LocalizedRegression captures full source/rule/stage attribution for one regressed sentinel.
type LocalizedRegression struct {
	EntryID          string              `json:"entry_id"`
	TargetCIDR       string              `json:"target_cidr"`
	AF               string              `json:"af"`
	Stratum          string              `json:"stratum"`
	ExpectedRoute    string              `json:"expected_route"`
	RegressionKind   string              `json:"regression_kind"`
	ChangedAddresses string              `json:"changed_addresses"`
	SuspectedSources []SourceAttribution `json:"suspected_sources,omitempty"`
	MatchingRules    []RuleMatch         `json:"matching_rules,omitempty"`
}

// RegressionLocalizationReport is the top-level report returned by LocalizeRegression.
type RegressionLocalizationReport struct {
	Schema            string                `json:"schema"`
	Status            string                `json:"status"`
	BaselineMetrics   GroundTruthMetrics    `json:"baseline_metrics"`
	CandidateMetrics  GroundTruthMetrics    `json:"candidate_metrics"`
	MetricsDelta      QualityMetricsDelta   `json:"metrics_delta"`
	Regressions       []LocalizedRegression `json:"regressions"`
	DivergedStages    []string              `json:"diverged_stages,omitempty"`
	CommitAttribution CommitAttribution     `json:"commit_attribution"`
}

// FixVerificationOptions configures post-fix re-verification of a localized regression.
type FixVerificationOptions struct {
	PanelPath           string
	Panel               []GroundTruthPanelEntry
	BaselineDAT         string
	BaselineSpaces      map[string]ipset.Space
	BaselineUnavailable map[string]bool
	BaselineResults     map[string]string
	FixedDAT            string
	FixedSpaces         map[string]ipset.Space
	FixedUnavailable    map[string]bool
}

// FixVerificationReport records whether a candidate fix genuinely resolves localized regressions
// without introducing new regressions or masking failures via UNKNOWN / sample shrinkage.
type FixVerificationReport struct {
	Schema             string              `json:"schema"`
	Status             string              `json:"status"`
	Verified           bool                `json:"verified"`
	BaselineMetrics    GroundTruthMetrics  `json:"baseline_metrics"`
	FixedMetrics       GroundTruthMetrics  `json:"fixed_metrics"`
	MetricsDelta       QualityMetricsDelta `json:"metrics_delta"`
	RemainingEntryIDs  []string            `json:"remaining_entry_ids,omitempty"`
	NewRegressionIDs   []string            `json:"new_regression_ids,omitempty"`
	RUPrivateOverlapV4 string              `json:"ru_private_overlap_v4"`
	RUPrivateOverlapV6 string              `json:"ru_private_overlap_v6"`
	FailureReasons     []string            `json:"failure_reasons,omitempty"`
}

var localizationRuleFiles = []struct {
	name    string
	tabOnly bool
}{
	{"v41-regional-admission-exclusions.tsv", true},
	{"v41-reviewed-ipv6-admission-exclusions.tsv", true},
	{"v41-reviewed-unreachable.tsv", true},
	{"v41-reviewed-operator-prefixes.tsv", true},
	{"v41-reviewed-corporate-byoip.tsv", true},
	{"v41-reviewed-reachable-cdn.tsv", true},
	{"v41-static-overrides.tsv", true},
	{"v41-reviewed-rkn-ip-records.tsv", true},
	{"v41-telegram-official-cidrs.txt", false},
}

func loadSpacesFromOpt(spaces map[string]ipset.Space, datPath string) (map[string]ipset.Space, error) {
	if spaces != nil {
		return spaces, nil
	}
	if datPath == "" {
		return nil, fmt.Errorf("missing DAT path or in-memory spaces")
	}
	return LoadGroundTruthCandidate(datPath, "")
}

func readBuildStageDigests(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Stages map[string]struct {
			IntervalSHA256 string `json:"interval_sha256"`
		} `json:"stages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(doc.Stages))
	for name, st := range doc.Stages {
		out[name] = strings.ToLower(st.IntervalSHA256)
	}
	return out, nil
}

func compareBuildStages(basePath, candPath string) ([]string, error) {
	if basePath == "" || candPath == "" {
		return nil, nil
	}
	baseStages, err := readBuildStageDigests(basePath)
	if err != nil {
		return nil, err
	}
	candStages, err := readBuildStageDigests(candPath)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(baseStages)+len(candStages))
	seen := map[string]bool{}
	for k := range baseStages {
		if !seen[k] {
			names = append(names, k)
			seen[k] = true
		}
	}
	for k := range candStages {
		if !seen[k] {
			names = append(names, k)
			seen[k] = true
		}
	}
	sort.Strings(names)
	var diverged []string
	for _, name := range names {
		if baseStages[name] != candStages[name] {
			diverged = append(diverged, name)
		}
	}
	return diverged, nil
}

func scanRuleMatches(dataDir string, target netip.Prefix) []RuleMatch {
	if dataDir == "" {
		return nil
	}
	var matches []RuleMatch
	for _, rf := range localizationRuleFiles {
		path := filepath.Join(dataDir, rf.name)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		lineNum := 0
		headerSeen := false
		prefixCol := 0
		for sc.Scan() {
			lineNum++
			line := strings.TrimSuffix(sc.Text(), "\r")
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			var fields []string
			if rf.tabOnly {
				fields = strings.Split(line, "\t")
				if !headerSeen {
					headerSeen = true
					for idx, col := range fields {
						low := strings.ToLower(strings.TrimSpace(col))
						if low == "prefix" || low == "cidr" || low == "address" {
							prefixCol = idx
							fields = nil
							break
						}
					}
					if fields == nil {
						continue
					}
				}
			} else {
				fields = strings.Fields(trimmed)
			}
			if prefixCol >= len(fields) {
				continue
			}
			tok := strings.TrimSpace(fields[prefixCol])
			var p netip.Prefix
			if parsed, err := netip.ParsePrefix(tok); err == nil {
				p = parsed.Masked()
			} else if addr, err := netip.ParseAddr(tok); err == nil && addr.Zone() == "" && !addr.Is4In6() {
				p = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
			if !prefixOverlaps(p, target) {
				continue
			}
			ruleKey := tok
			if rf.tabOnly {
				if prefixCol == 0 && len(fields) > 1 {
					ruleKey = tok + "|" + strings.TrimSpace(fields[1])
				} else if prefixCol > 0 {
					ruleKey = tok + "|" + strings.TrimSpace(fields[0])
				}
			}
			matches = append(matches, RuleMatch{
				File:    rf.name,
				Line:    lineNum,
				Prefix:  p.String(),
				RuleKey: ruleKey,
				RawRow:  trimmed,
			})
		}
		_ = f.Close()
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].File != matches[j].File {
			return matches[i].File < matches[j].File
		}
		return matches[i].Line < matches[j].Line
	})
	return matches
}

func readCASIndexObjects(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var idx cas.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(idx.Objects))
	for k, v := range idx.Objects {
		out[k] = strings.ToLower(v.SHA256)
	}
	return out, nil
}

func diffStringMaps(before, after map[string]string) []string {
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var changed []string
	for k := range keys {
		if before[k] != after[k] {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

func computeCommitAttribution(opts RegressionLocalizationOptions) (CommitAttribution, error) {
	attr := CommitAttribution{Classification: "INDETERMINATE"}
	hasCodeChange := false
	hasInputDrift := false

	if opts.BaselineReleaseManifest != "" && opts.CandidateReleaseManifest != "" {
		bm, err := replay.ParseAndValidateReleaseManifest(opts.BaselineReleaseManifest, "", false)
		if err != nil {
			return attr, fmt.Errorf("parse baseline release manifest: %w", err)
		}
		cm, err := replay.ParseAndValidateReleaseManifest(opts.CandidateReleaseManifest, "", false)
		if err != nil {
			return attr, fmt.Errorf("parse candidate release manifest: %w", err)
		}
		attr.BaselineSourceCommit = bm.SourceCommit
		attr.CandidateSourceCommit = cm.SourceCommit
		if bm.SourceCommit != "" && cm.SourceCommit != "" && bm.SourceCommit != cm.SourceCommit {
			hasCodeChange = true
		}
	}

	if opts.BaselineCASIndex != "" && opts.CandidateCASIndex != "" {
		bi, err := readCASIndexObjects(opts.BaselineCASIndex)
		if err != nil {
			return attr, fmt.Errorf("parse baseline CAS index: %w", err)
		}
		ci, err := readCASIndexObjects(opts.CandidateCASIndex)
		if err != nil {
			return attr, fmt.Errorf("parse candidate CAS index: %w", err)
		}
		attr.ChangedCASObjects = diffStringMaps(bi, ci)
		if len(attr.ChangedCASObjects) > 0 {
			hasInputDrift = true
		}
	}

	if opts.BaselineReplayDigests != "" && opts.CandidateReplayDigests != "" {
		readDigests := func(path string) (replay.DigestsManifest, error) {
			var dm replay.DigestsManifest
			raw, err := os.ReadFile(path)
			if err != nil {
				return dm, err
			}
			err = json.Unmarshal(raw, &dm)
			return dm, err
		}
		bd, err := readDigests(opts.BaselineReplayDigests)
		if err != nil {
			return attr, fmt.Errorf("parse baseline replay digests: %w", err)
		}
		cd, err := readDigests(opts.CandidateReplayDigests)
		if err != nil {
			return attr, fmt.Errorf("parse candidate replay digests: %w", err)
		}
		attr.ChangedBuildInputs = diffStringMaps(bd.BuildInputs, cd.BuildInputs)
		if len(attr.ChangedBuildInputs) > 0 {
			hasInputDrift = true
		}
		bSets := make(map[string]string, len(bd.Sets))
		cSets := make(map[string]string, len(cd.Sets))
		for k, v := range bd.Sets {
			bSets[k] = strings.ToLower(v.BinaryDigestSHA256)
		}
		for k, v := range cd.Sets {
			cSets[k] = strings.ToLower(v.BinaryDigestSHA256)
		}
		attr.ChangedReplaySets = diffStringMaps(bSets, cSets)
	}

	switch {
	case hasCodeChange && hasInputDrift:
		attr.Classification = "BOTH"
	case hasCodeChange:
		attr.Classification = "CODE_OR_POLICY_COMMIT"
	case hasInputDrift:
		attr.Classification = "LOCKED_INPUT_DRIFT"
	}
	return attr, nil
}

func entryMatchesExpectedRoute(entry GroundTruthPanelEntry, spaces map[string]ipset.Space) bool {
	af := entry.AF
	total := spaceCountForAF(entry.EffectiveSpace, af)
	ruHit := spaceCountForAF(entry.EffectiveSpace.Intersect(spaces["RU"]), af)
	privHit := spaceCountForAF(entry.EffectiveSpace.Intersect(spaces["PRIVATE"]), af)
	switch entry.ExpectedRoute {
	case "DIRECT":
		return ruHit == total
	case "PROXY":
		return ruHit == "0"
	case "PRIVATE":
		return ruHit == "0" && privHit == total
	default:
		return true
	}
}

func loadLOOReport(rep *policy.Report, path string) (*policy.Report, error) {
	if rep != nil {
		return rep, nil
	}
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var parsed policy.Report
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return &parsed, nil
}

// LocalizeRegression diagnoses Precision/Recall regressions offline using Ground Truth,
// LOO counterfactuals/deltas, build stage digests, policy rule tables, and CAS/replay metadata.
func LocalizeRegression(opts RegressionLocalizationOptions) (*RegressionLocalizationReport, error) {
	panel := opts.Panel
	if len(panel) == 0 {
		if opts.PanelPath == "" {
			return nil, fmt.Errorf("panel or panel path is required")
		}
		var err error
		panel, err = ReadGroundTruthPanel(opts.PanelPath)
		if err != nil {
			return nil, err
		}
	}
	baseSpaces, err := loadSpacesFromOpt(opts.BaselineSpaces, opts.BaselineDAT)
	if err != nil {
		return nil, fmt.Errorf("load baseline: %w", err)
	}
	candSpaces, err := loadSpacesFromOpt(opts.CandidateSpaces, opts.CandidateDAT)
	if err != nil {
		return nil, fmt.Errorf("load candidate: %w", err)
	}
	looReport, err := loadLOOReport(opts.LOOReport, opts.LOOReportPath)
	if err != nil {
		return nil, fmt.Errorf("load LOO report: %w", err)
	}
	divergedStages, err := compareBuildStages(opts.BaselineBuildManifest, opts.CandidateBuildManifest)
	if err != nil {
		return nil, fmt.Errorf("compare build stages: %w", err)
	}
	commitAttr, err := computeCommitAttribution(opts)
	if err != nil {
		return nil, err
	}

	baseEval := EvaluateGroundTruthWithAvailability(panel, baseSpaces, opts.BaselineUnavailable)
	candEval := EvaluateGroundTruthWithAvailability(panel, candSpaces, opts.CandidateUnavailable)
	delta := CompareQualityMetrics(baseEval.Overall, candEval.Overall)

	entryByID := make(map[string]GroundTruthPanelEntry, len(panel))
	for _, e := range panel {
		entryByID[e.EntryID] = e
	}

	changes := CompareGroundTruth(panel, baseSpaces, candSpaces)
	kinds := []string{"new_false_proxy", "new_false_direct", "new_private_leak", "new_private_missing"}
	var regressions []LocalizedRegression
	allLocalized := true

	scenarioNames := make([]string, 0, len(opts.CounterfactualSpaces))
	for name := range opts.CounterfactualSpaces {
		scenarioNames = append(scenarioNames, name)
	}
	sort.Strings(scenarioNames)

	for _, kind := range kinds {
		for _, ch := range changes[kind] {
			entry := entryByID[ch.EntryID]
			if opts.CandidateUnavailable[entry.EntryID] || opts.BaselineUnavailable[entry.EntryID] {
				continue
			}
			var sources []SourceAttribution
			for _, name := range scenarioNames {
				cf := opts.CounterfactualSpaces[name]
				if entryMatchesExpectedRoute(entry, cf) {
					sources = append(sources, SourceAttribution{
						Scenario:              name,
						Basis:                 "COUNTERFACTUAL_EXACT",
						RestoresExpectedRoute: true,
						Details:               "Counterfactual scenario restores expected route for sentinel",
					})
				}
			}
			if looReport != nil {
				for _, row := range looReport.Scenarios {
					if row.Status != "measured" || len(row.Deltas) == 0 {
						continue
					}
					var matchedStage string
					stageNames := make([]string, 0, len(row.Deltas))
					for s := range row.Deltas {
						stageNames = append(stageNames, s)
					}
					sort.Strings(stageNames)
					for _, s := range stageNames {
						d := row.Deltas[s]
						var hasDelta bool
						if entry.AF == "ipv4" {
							hasDelta = (d.Gain.IPv4 != "" && d.Gain.IPv4 != "0") ||
								(d.Loss.IPv4 != "" && d.Loss.IPv4 != "0")
						} else {
							hasDelta = (d.Gain.IPv6 != "" && d.Gain.IPv6 != "0") ||
								(d.Loss.IPv6 != "" && d.Loss.IPv6 != "0")
						}
						if hasDelta {
							matchedStage = s
							break
						}
					}
					if matchedStage == "" {
						continue
					}
					sources = append(sources, SourceAttribution{
						Scenario:              row.Case,
						Basis:                 "LOO_DELTA_MATCH",
						RestoresExpectedRoute: false,
						Auxiliary:             true,
						Stage:                 matchedStage,
						Details:               fmt.Sprintf("Auxiliary signal: non-zero %s delta in LOO report at stage %s (does not uniquely attribute sentinel)", entry.AF, matchedStage),
					})
				}
			}
			if len(divergedStages) > 0 {
				sources = append(sources, SourceAttribution{
					Scenario:              divergedStages[0],
					Basis:                 "STAGE_DIVERGENCE",
					RestoresExpectedRoute: false,
					Auxiliary:             true,
					Stage:                 divergedStages[0],
					Details:               fmt.Sprintf("Auxiliary signal: earliest diverged policy stage (all: %s)", strings.Join(divergedStages, ", ")),
				})
			}

			rules := scanRuleMatches(opts.DataDir, entry.Prefix)
			hasExactSource := false
			for _, s := range sources {
				if s.Basis == "COUNTERFACTUAL_EXACT" && s.RestoresExpectedRoute {
					hasExactSource = true
					break
				}
			}
			if !hasExactSource && len(rules) == 0 {
				allLocalized = false
			}
			regressions = append(regressions, LocalizedRegression{
				EntryID:          entry.EntryID,
				TargetCIDR:       entry.TargetCIDR,
				AF:               entry.AF,
				Stratum:          entry.Stratum,
				ExpectedRoute:    entry.ExpectedRoute,
				RegressionKind:   kind,
				ChangedAddresses: ch.ChangedAddresses,
				SuspectedSources: sources,
				MatchingRules:    rules,
			})
		}
	}

	sort.Slice(regressions, func(i, j int) bool {
		if regressions[i].EntryID != regressions[j].EntryID {
			return regressions[i].EntryID < regressions[j].EntryID
		}
		return regressions[i].RegressionKind < regressions[j].RegressionKind
	})

	status := "NO_REGRESSION"
	if len(regressions) > 0 {
		if allLocalized {
			status = "REGRESSION_LOCALIZED"
		} else {
			status = "REGRESSION_UNLOCALIZED"
		}
	}
	return &RegressionLocalizationReport{
		Schema:            "v42-regression-localization-v1",
		Status:            status,
		BaselineMetrics:   baseEval.Overall,
		CandidateMetrics:  candEval.Overall,
		MetricsDelta:      delta,
		Regressions:       regressions,
		DivergedStages:    divergedStages,
		CommitAttribution: commitAttr,
	}, nil
}

// BisectCommitRegression performs deterministic binary search over an ordered slice of commits
// [oldest...newest] where commits[0] is known good and commits[len-1] is known bad.
func BisectCommitRegression(commits []string, eval func(commit string) (regressed bool, err error)) (string, int, error) {
	if len(commits) < 2 {
		return "", 0, fmt.Errorf("bisect requires at least 2 commits")
	}
	if eval == nil {
		return "", 0, fmt.Errorf("bisect evaluator is required")
	}
	lo, hi := 0, len(commits)-1
	steps := 0
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		steps++
		bad, err := eval(commits[mid])
		if err != nil {
			return "", steps, fmt.Errorf("bisect eval %s: %w", commits[mid], err)
		}
		if bad {
			hi = mid
		} else {
			lo = mid
		}
	}
	return commits[hi], steps, nil
}

// VerifyRegressionFix re-evaluates a fixed candidate against the panel and enforces
// that all localized regressions are resolved with zero new regressions, zero RU∩PRIVATE
// overlap, Precision == 100% (when labeled > 0), Recall >= baseline, and no source-failure masking.
func VerifyRegressionFix(loc *RegressionLocalizationReport, opts FixVerificationOptions) (*FixVerificationReport, error) {
	if loc == nil {
		return nil, fmt.Errorf("localization report is required")
	}
	panel := opts.Panel
	if len(panel) == 0 && opts.PanelPath != "" {
		var err error
		panel, err = ReadGroundTruthPanel(opts.PanelPath)
		if err != nil {
			return nil, err
		}
	}
	if len(panel) == 0 {
		return nil, fmt.Errorf("panel is required for fix verification")
	}
	fixedSpaces, err := loadSpacesFromOpt(opts.FixedSpaces, opts.FixedDAT)
	if err != nil {
		return nil, fmt.Errorf("load fixed candidate: %w", err)
	}
	fixedEval := EvaluateGroundTruthWithAvailability(panel, fixedSpaces, opts.FixedUnavailable)

	var baseSpaces map[string]ipset.Space
	var baseResultByID map[string]string
	baselineMetrics := loc.BaselineMetrics
	if opts.BaselineSpaces != nil || opts.BaselineDAT != "" {
		baseSpaces, err = loadSpacesFromOpt(opts.BaselineSpaces, opts.BaselineDAT)
		if err != nil {
			return nil, fmt.Errorf("load baseline candidate: %w", err)
		}
		baseEval := EvaluateGroundTruthWithAvailability(panel, baseSpaces, opts.BaselineUnavailable)
		baseResultByID = make(map[string]string, len(baseEval.Entries))
		for _, row := range baseEval.Entries {
			baseResultByID[row.EntryID] = row.Result
		}
		baselineMetrics = baseEval.Overall
	} else if len(opts.BaselineResults) > 0 {
		baseResultByID = opts.BaselineResults
	}

	delta := CompareQualityMetrics(baselineMetrics, fixedEval.Overall)

	entryByID := make(map[string]GroundTruthPanelEntry, len(panel))
	for _, e := range panel {
		entryByID[e.EntryID] = e
	}
	regressedSet := make(map[string]bool, len(loc.Regressions))
	var remaining []string
	for _, r := range loc.Regressions {
		regressedSet[r.EntryID] = true
		entry, ok := entryByID[r.EntryID]
		if !ok {
			remaining = append(remaining, r.EntryID)
			continue
		}
		if opts.FixedUnavailable[r.EntryID] || !entryMatchesExpectedRoute(entry, fixedSpaces) {
			remaining = append(remaining, r.EntryID)
		}
	}
	sort.Strings(remaining)

	newRegSet := map[string]bool{}
	if baseSpaces != nil {
		changes := CompareGroundTruth(panel, baseSpaces, fixedSpaces)
		for _, kind := range []string{"new_false_proxy", "new_false_direct", "new_private_leak", "new_private_missing"} {
			for _, ch := range changes[kind] {
				if regressedSet[ch.EntryID] || opts.BaselineUnavailable[ch.EntryID] || opts.FixedUnavailable[ch.EntryID] {
					continue
				}
				newRegSet[ch.EntryID] = true
			}
		}
	}
	for _, row := range fixedEval.Entries {
		if regressedSet[row.EntryID] {
			continue
		}
		if row.Result == "FP" || row.Result == "FN" || row.Result == "PRIVATE_LEAK" || row.Result == "PRIVATE_MISSING" {
			if baseResultByID != nil {
				if baseResultByID[row.EntryID] != row.Result {
					newRegSet[row.EntryID] = true
				}
			} else {
				newRegSet[row.EntryID] = true
			}
		}
	}
	newRegressions := make([]string, 0, len(newRegSet))
	for id := range newRegSet {
		newRegressions = append(newRegressions, id)
	}
	sort.Strings(newRegressions)

	ovV4 := fixedEval.RUPrivateOverlap["ipv4"]
	ovV6 := fixedEval.RUPrivateOverlap["ipv6"]
	var reasons []string
	status := "VERIFIED_FIXED"
	switch {
	case delta.SourceFailureMasked:
		status = "SOURCE_UNAVAILABLE_MASKED"
		reasons = append(reasons, fmt.Sprintf("unknown=%d (baseline %d), sample_size=%d (baseline %d)",
			fixedEval.Overall.Unknown, baselineMetrics.Unknown, fixedEval.Overall.SampleSize, baselineMetrics.SampleSize))
	case len(remaining) > 0:
		status = "FIX_INCOMPLETE"
		reasons = append(reasons, fmt.Sprintf("unresolved regressions: %s", strings.Join(remaining, ", ")))
	case len(newRegressions) > 0:
		status = "NEW_REGRESSION"
		reasons = append(reasons, fmt.Sprintf("new failing sentinels: %s", strings.Join(newRegressions, ", ")))
	case ovV4 != "0" || ovV6 != "0":
		status = "INVARIANT_VIOLATION"
		reasons = append(reasons, fmt.Sprintf("RU∩PRIVATE non-zero: ipv4=%s ipv6=%s", ovV4, ovV6))
	case fixedEval.Overall.FP > 0:
		status = "FIX_INCOMPLETE"
		reasons = append(reasons, fmt.Sprintf("precision below 100%% (FP=%d)", fixedEval.Overall.FP))
	case baselineMetrics.Recall.Value != nil && fixedEval.Overall.Recall.Value != nil &&
		*fixedEval.Overall.Recall.Value < *baselineMetrics.Recall.Value:
		status = "FIX_INCOMPLETE"
		reasons = append(reasons, "recall below baseline")
	}

	return &FixVerificationReport{
		Schema:             "v42-fix-verification-v1",
		Status:             status,
		Verified:           status == "VERIFIED_FIXED",
		BaselineMetrics:    baselineMetrics,
		FixedMetrics:       fixedEval.Overall,
		MetricsDelta:       delta,
		RemainingEntryIDs:  remaining,
		NewRegressionIDs:   newRegressions,
		RUPrivateOverlapV4: ovV4,
		RUPrivateOverlapV6: ovV6,
		FailureReasons:     reasons,
	}, nil
}
