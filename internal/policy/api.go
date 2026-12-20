package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Exported report types matching PR #190 v42-policy-shadow-materialized-v1 schema.
type (
	InputFile    = policyInputFile
	Snapshot     = policySnapshot
	Report       = policyReport
	Row          = policyRow
	SpaceSummary = policySpaceSummary
	Delta        = policyDelta
	Timings      = policyTimings
)

// LOOOptions configures a native Go Source LOO evaluation.
type LOOOptions struct {
	NativeCore     bool
	SnapshotPath   string
	SnapshotSHA256 string
	InputsDir      string
	ReplayOutDir   string
	BGPIndexDir    string
	DataDir        string
	AsOf           string
	Workers        int
	IncludeTimings bool
	Cases          []string
	OraclePath     string
	OracleSHA256   string
}

var replayFileBindings = map[string]string{
	"iana-v4":                        "iana-ipv4-special-registry.csv",
	"iana-v6":                        "iana-ipv6-special-registry.csv",
	"loyalsoldier-private":           "loyalsoldier-private.dat",
	"telegram":                       "telegram-official-cidrs.txt",
	"hard-blocks":                    "geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
	"ipverse":                        "as-ip-blocks.tar.gz",
	"historical-baseline":            "geoip_RU_v38_approved_blocked_baseline.txt",
	"historical-dns":                 "geoip_RU_v38_pinned_antifilter-ip.lst",
	"historical-resolver":            "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
	"historical-subnet":              "geoip_RU_v38_pinned_antifilter-subnet.lst",
	"current-dns":                    "antifilter-ip.lst",
	"delegated-afrinic-latest":       "delegated-afrinic-latest",
	"delegated-apnic-latest":         "delegated-apnic-latest",
	"delegated-arin-extended-latest": "delegated-arin-extended-latest",
	"delegated-lacnic-latest":        "delegated-lacnic-latest",
	"delegated-ripencc-latest":       "delegated-ripencc-latest",
}

var registryFileBindings = map[string]string{
	"service-registry":     "v42-verified-service-overlay.tsv",
	"company-policy":       "geoip_RU_company_asn_policy.tsv",
	"static-registry":      "v41-static-overrides.tsv",
	"operators":            "v41-reviewed-operator-prefixes.tsv",
	"byoip":                "v41-reviewed-corporate-byoip.tsv",
	"cdn":                  "v41-reviewed-reachable-cdn.tsv",
	"regional-exclusions":  "v41-regional-admission-exclusions.tsv",
	"ipv6-exclusions":      "v41-reviewed-ipv6-admission-exclusions.tsv",
	"reviewed-unreachable": "v41-reviewed-unreachable.tsv",
	"retention":            "v41-temporary-release-retention.tsv",
	"hold-policy":          "v42-temporary-hold-policy.json",
	"golden":               "v41-routing-fixtures.tsv",
}

var indexFileBindings = []string{
	"index-manifest.json",
	"regional_asn_observations.jsonl",
	"global_asn_ipverse.jsonl",
	"ipverse_conflicts.tsv",
	"global_asns.txt",
	"target_asns.txt",
	"ipv6_guard_ipverse_prefixes.txt",
}

func hashRegularFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BindSnapshotFromDir binds and hashes all replay, registry, and BGP index inputs
// directly in Go (mirroring audit_v42_policy_shadow.bind_snapshot).
func BindSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf string, replayOutDir ...string) (Snapshot, error) {
	return bindSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf, false, replayOutDir...)
}

// BindCoreBlockSnapshotFromDir binds only the routing-critical blocked sources
// from an already verified Core block replay.
func BindCoreBlockSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf, replayOutDir string) (Snapshot, error) {
	if replayOutDir == "" {
		return Snapshot{}, fmt.Errorf("Core blocked-source snapshot requires bound replay output")
	}
	return bindSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf, true, replayOutDir)
}

// BindNativeCoreSnapshotFromDir binds the DAT-free Core inventory after replay verification.
func BindNativeCoreSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf, replayOutDir string) (Snapshot, error) {
	if replayOutDir == "" {
		return Snapshot{}, fmt.Errorf("native Core snapshot requires bound replay output")
	}
	return bindSnapshotFromDirProfile(replayDir, bgpIndexDir, dataDir, asOf, true, true, replayOutDir)
}

// Historical snapshots retain all five advisory bindings; a Core blocked-source
// build must not stat, hash or parse those files.
func blockAdvisoryBinding(key string) bool {
	switch key {
	case "historical-baseline", "historical-dns", "historical-resolver", "historical-subnet", "current-dns":
		return true
	}
	return false
}

func bindSnapshotFromDir(replayDir, bgpIndexDir, dataDir, asOf string, coreBlocks bool, replayOutDir ...string) (Snapshot, error) {
	return bindSnapshotFromDirProfile(replayDir, bgpIndexDir, dataDir, asOf, coreBlocks, false, replayOutDir...)
}

func bindSnapshotFromDirProfile(replayDir, bgpIndexDir, dataDir, asOf string, coreBlocks, native bool, replayOutDir ...string) (Snapshot, error) {
	if _, err := time.Parse(time.DateOnly, asOf); err != nil {
		return Snapshot{}, fmt.Errorf("invalid as-of date %q: %w", asOf, err)
	}
	if bgpIndexDir == "" {
		bgpIndexDir = filepath.Join(replayDir, "loo-bgp-index")
	}
	derivedDir := ""
	if len(replayOutDir) > 0 && replayOutDir[0] != "" {
		derivedDir = replayOutDir[0]
	}
	files := make(map[string]InputFile, len(replayFileBindings)+len(registryFileBindings)+len(indexFileBindings)+6)
	bind := func(key, path string) error {
		sum, err := hashRegularFile(path)
		if err != nil {
			return fmt.Errorf("bind %s (%s): %w", key, filepath.ToSlash(path), err)
		}
		files[key] = InputFile{Path: path, SHA256: sum}
		return nil
	}
	for k, name := range replayFileBindings {
		if native && k == "loyalsoldier-private" {
			continue
		}
		if coreBlocks && blockAdvisoryBinding(k) {
			continue
		}
		path := filepath.Join(replayDir, name)
		if k == "hard-blocks" && derivedDir != "" {
			cand := filepath.Join(derivedDir, name)
			if coreBlocks {
				path = cand
			} else if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
				path = cand
			}
		}
		if err := bind(k, path); err != nil {
			return Snapshot{}, err
		}
	}
	for k, name := range registryFileBindings {
		if err := bind(k, filepath.Join(dataDir, name)); err != nil {
			return Snapshot{}, err
		}
	}
	for _, name := range indexFileBindings {
		if err := bind(name, filepath.Join(bgpIndexDir, name)); err != nil {
			return Snapshot{}, err
		}
	}
	for _, family := range []int{4, 6} {
		rawPath := filepath.Join(replayDir, "ris", fmt.Sprintf("riswhoisdump.IPv%d.gz", family))
		if info, err := os.Stat(rawPath); err == nil && info.Mode().IsRegular() {
			if err := bind(fmt.Sprintf("ris%d", family), rawPath); err != nil {
				return Snapshot{}, err
			}
			tsvName := fmt.Sprintf("ris_routes_v%d.tsv", family)
			if err := bind(tsvName, filepath.Join(bgpIndexDir, tsvName)); err != nil {
				return Snapshot{}, err
			}
			if family == 6 {
				for _, form := range []string{"strong", "weak"} {
					gName := fmt.Sprintf("ipv6_guard_ris_%s_prefixes.txt", form)
					if err := bind(gName, filepath.Join(bgpIndexDir, gName)); err != nil {
						return Snapshot{}, err
					}
				}
			}
		}
	}
	return Snapshot{AsOf: asOf, Files: files}, nil
}

// WriteSnapshotJSON writes a canonical LF JSON snapshot binding manifest.
func WriteSnapshotJSON(path string, snap Snapshot) (string, error) {
	// Normalize paths with ToSlash for manifest determinism across OSes.
	norm := Snapshot{AsOf: snap.AsOf, Files: make(map[string]InputFile, len(snap.Files))}
	for k, v := range snap.Files {
		norm.Files[k] = InputFile{Path: filepath.ToSlash(v.Path), SHA256: v.SHA256}
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0644); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ScenarioNames returns the sorted full catalog of source LOO scenarios.
func ScenarioNames() []string {
	catalog := policyScenarioCatalog()
	names := make([]string, 0, len(catalog))
	for name := range catalog {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// RunSourceLOO executes the consolidated native Go Source LOO evaluation
// backed by internal/ipset and preserving the exact PR #190 report schema and
// BinaryDigest encoding.
func RunSourceLOO(opts LOOOptions) (*Report, error) {
	if opts.NativeCore && opts.SnapshotPath != "" {
		return nil, errors.New("native Core LOO requires binding a replay directory, not a supplied snapshot")
	}
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if (opts.OraclePath == "") != (opts.OracleSHA256 == "") {
		return nil, errors.New("oracle path and oracle SHA-256 must both be set or both empty")
	}
	var requested policyCases
	requested = append(requested, opts.Cases...)
	cases, err := parsePolicyCases(requested)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	var snapshot Snapshot
	snapSHA := strings.ToLower(opts.SnapshotSHA256)
	if opts.SnapshotPath != "" {
		if snapSHA == "" {
			return nil, errors.New("snapshot-sha256 is required with snapshot path")
		}
		snapshot, err = readPolicySnapshot(opts.SnapshotPath, snapSHA)
		if err != nil {
			return nil, err
		}
	} else {
		if opts.InputsDir == "" || opts.DataDir == "" || opts.AsOf == "" {
			return nil, errors.New("either snapshot path or (inputs-dir, data-dir, as-of) is required")
		}
		if opts.NativeCore {
			snapshot, err = BindNativeCoreSnapshotFromDir(opts.InputsDir, opts.BGPIndexDir, opts.DataDir, opts.AsOf, opts.ReplayOutDir)
		} else {
			snapshot, err = BindSnapshotFromDir(opts.InputsDir, opts.BGPIndexDir, opts.DataDir, opts.AsOf, opts.ReplayOutDir)
		}
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(append(raw, '\n'))
		snapSHA = hex.EncodeToString(sum[:])
	}

	var inputs policyInputs
	var variants map[string]policyCounterfactual
	if opts.NativeCore {
		inputs, variants, err = preparePolicySnapshotProfile(snapshot, true)
	} else {
		inputs, variants, err = preparePolicySnapshot(snapshot)
	}
	if err != nil {
		return nil, err
	}
	if opts.NativeCore {
		// The resolver-only feed is absent from the native Core inventory and
		// cannot influence the baseline or its counterfactuals.
		variants["antifilter-ipresolve-raw"] = policyCounterfactual{status: "retired"}
	}
	var baselineDisabled map[string]bool
	skipIPv6 := inputs["ipv6-ris"].empty()
	if skipIPv6 {
		baselineDisabled = map[string]bool{"unobserved-ipv6-guard": true}
	}
	for i, scenario := range cases {
		if variant, ok := variants[scenario.name]; ok {
			cases[i].status = variant.status
			cases[i].counterfactual = variant
		}
		if skipIPv6 && !scenario.disabled["unobserved-ipv6-guard"] {
			cases[i].counterfactual.skipIPv6 = true
		}
	}
	loadNS := time.Since(start).Nanoseconds()

	var oracleNS int64
	var oracle map[string]policyResult
	if opts.OraclePath != "" {
		start = time.Now()
		oracle, err = loadPolicyOracle(opts.OraclePath, opts.OracleSHA256, cases)
		if err != nil {
			return nil, err
		}
		oracleNS = time.Since(start).Nanoseconds()
	}

	start = time.Now()
	base, err := computeAuthoritativePolicy(inputs, baselineDisabled)
	if err != nil {
		return nil, err
	}
	baselineNS := time.Since(start).Nanoseconds()

	start = time.Now()
	baseline := summarizePolicyRow("baseline", base, base, oracle)
	if baselineDisabled["unobserved-ipv6-guard"] {
		baseline.IPv6Guard = "skipped"
	}
	compareNS := time.Since(start).Nanoseconds()

	report := &Report{
		Schema:         "v42-policy-shadow-materialized-v1",
		Status:         "measured",
		SnapshotSHA256: snapSHA,
		OracleSHA256:   strings.ToLower(opts.OracleSHA256),
		Baseline:       baseline,
	}
	timings := Timings{
		LoadNS:       loadNS,
		OracleLoadNS: oracleNS,
		BaselineNS:   baselineNS,
		CompareNS:    compareNS,
	}

	intervals := 0
	measured := 0
	for _, space := range inputs {
		intervals += len(space[0]) + len(space[1])
	}
	for _, scenario := range cases {
		if scenario.status == "measured" {
			measured++
		}
	}
	memoryWorkers := max(1, int((256<<20)/max(1, int64(intervals)*1024)))
	timings.Workers = min(runtime.GOMAXPROCS(0), opts.Workers, 4, measured, memoryWorkers)
	if timings.Workers < 1 {
		timings.Workers = 1
	}

	start = time.Now()
	rows, computed, compared := evaluatePolicyCases(inputs, base, cases, oracle, timings.Workers)
	report.Scenarios = rows
	timings.ScenariosNS = time.Since(start).Nanoseconds()
	timings.ComputeNS = computed.Nanoseconds()
	timings.CompareNS += compared.Nanoseconds()

	for _, row := range report.Scenarios {
		if row.Status == "not_implemented" {
			report.Status = "partial"
		}
	}
	if baseline.Status != "measured" || slices.ContainsFunc(report.Scenarios, func(row policyRow) bool {
		return row.Status == "error" || row.Status == "oracle_mismatch"
	}) {
		report.Status = "error"
	}
	if opts.IncludeTimings {
		report.Timings = &timings
	}
	return report, nil
}
