package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxPolicyInputBytes  = 64 << 20
	maxPolicyOracleBytes = 256 << 20
)

type policyCases []string

func (cases *policyCases) String() string { return strings.Join(*cases, ";") }
func (cases *policyCases) Set(value string) error {
	*cases = append(*cases, value)
	return nil
}

type policyCase struct {
	name           string
	disabled       map[string]bool
	status         string
	counterfactual policyCounterfactual
}

func policyScenarioCatalog() map[string]string {
	catalog := map[string]string{
		"global-guard": "measured", "unobserved-ipv6-guard": "measured",
		"ipverse-raw": "requires_builder_hook", "loyalsoldier-private": "requires_builder_hook",
		"antifilter-ip-raw": "requires_builder_hook", "v38-legacy-advisory": "requires_builder_hook",
	}
	for _, operand := range policyOperands {
		if operand.source != "" {
			catalog[operand.source] = "measured"
		}
	}
	// Validated advisory inputs carry no admission or deny authority in Core.
	for _, name := range []string{"v2fly", "loyalsoldier", "loyalsoldier-by", "hydra", "w1zardz-ru", "resolver-only", "ipsum"} {
		catalog[name] = "measured"
	}
	// A materialized-only invocation cannot prepare raw counterfactuals.
	for _, name := range []string{
		"iana-v4", "iana-v6", "ris-raw", "antifilter-ipresolve-raw",
		"raw:delegated-afrinic-latest", "raw:delegated-apnic-latest", "raw:delegated-arin-extended-latest",
		"raw:delegated-lacnic-latest", "raw:delegated-ripencc-latest",
	} {
		catalog[name] = "not_implemented"
	}
	for _, name := range []string{
		"davoyan-geoip.dat", "digne-geoip.dat", "escapingworm-operator-cidr.txt",
		"golukon-geoip.dat", "grimbird-geoip.dat", "hxehex-cidrwhitelist.txt", "hxehex-ipwhitelist.txt",
		"kirill-geoip.dat", "kyoresuas-ru-standard-ipv4.txt", "kyoresuas-ru-standard-ipv6.txt",
		"kyoresuas-services.json",
	} {
		catalog["retired:"+name] = "retired"
	}
	return catalog
}

func parsePolicyCases(requested policyCases) ([]policyCase, error) {
	catalog := policyScenarioCatalog()
	if len(requested) == 0 {
		for name := range catalog {
			requested = append(requested, name)
		}
	}
	if len(requested) > 128 {
		return nil, errors.New("too many policy cases")
	}
	cases := make([]policyCase, 0, len(requested))
	seen := make(map[string]bool, len(requested))
	for _, name := range requested {
		sources := strings.Split(name, ",")
		slices.Sort(sources)
		disabled := make(map[string]bool, len(sources))
		status := "measured"
		for _, source := range sources {
			disposition, known := catalog[source]
			if !known || disabled[source] {
				return nil, errors.New("unknown or repeated disabled policy source")
			}
			disabled[source] = true
			if disposition != "measured" {
				if len(sources) > 1 {
					return nil, errors.New("combined cases require materialized sources")
				}
				status = disposition
			}
		}
		canonical := strings.Join(sources, ",")
		if seen[canonical] {
			return nil, errors.New("duplicate policy case")
		}
		seen[canonical] = true
		cases = append(cases, policyCase{name: canonical, disabled: disabled, status: status})
	}
	slices.SortFunc(cases, func(a, b policyCase) int { return strings.Compare(a.name, b.name) })
	return cases, nil
}

func scanPolicyFile(path, expectedDigest string, maxBytes int64, visit func(string) error) error {
	digest, err := hex.DecodeString(expectedDigest)
	if err != nil || len(digest) != sha256.Size {
		return errors.New("a pinned SHA-256 is required for each policy input")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return errors.New("policy input must be a bounded regular file")
	}
	limited := &io.LimitedReader{R: file, N: maxBytes + 1}
	hash := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(limited, hash))
	scanner.Buffer(make([]byte, 1024), 4<<20)
	for line := 1; scanner.Scan(); line++ {
		if err := visit(scanner.Text()); err != nil {
			return fmt.Errorf("policy input line %d: %w", line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if limited.N == 0 || !slices.Equal(hash.Sum(nil), digest) {
		return errors.New("policy input size or SHA-256 mismatch")
	}
	return nil
}

func readPolicyPrefix(sets map[string]policySpace, empty map[string]bool, key, value string) error {
	space, seen := sets[key]
	if value == "-" {
		if seen {
			return errors.New("repeated or contradictory empty set declaration")
		}
		sets[key] = policySpace{}
		empty[key] = true
		return nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix != prefix.Masked() || empty[key] {
		return errors.New("invalid, noncanonical or contradictory policy prefix")
	}
	sets[key] = addPolicyPrefix(space, prefix)
	return nil
}

func loadPolicyInputs(path, digest string) (policyInputs, error) {
	sets := make(policyInputs, len(policyOperands))
	empty := make(map[string]bool)
	known := make(map[string]bool, len(policyOperands))
	for _, operand := range policyOperands {
		known[operand.name] = true
	}
	err := scanPolicyFile(path, digest, maxPolicyInputBytes, func(line string) error {
		key, value, ok := strings.Cut(line, "\t")
		if !ok || !known[key] {
			return errors.New("unknown or missing policy operand")
		}
		return readPolicyPrefix(sets, empty, key, value)
	})
	if err != nil {
		return nil, err
	}
	for _, operand := range policyOperands {
		space, ok := sets[operand.name]
		if !ok {
			return nil, fmt.Errorf("missing policy operand %q", operand.name)
		}
		sets[operand.name] = normalizePolicySpace(space)
	}
	for _, name := range []string{"ipv6-rir", "ipv6-ipverse", "ipv6-ris"} {
		if len(sets[name][1]) == 0 || len(sets[name][0]) != 0 {
			return nil, fmt.Errorf("incomplete IPv6 guard evidence for %q", name)
		}
	}
	return sets, nil
}

func loadPolicyOracle(path, digest string, cases []policyCase) (map[string]policyResult, error) {
	expected := map[string]policyResult{"baseline": {stages: make(map[string]policySpace)}}
	for _, scenario := range cases {
		if scenario.status == "measured" {
			expected[scenario.name] = policyResult{stages: make(map[string]policySpace)}
		}
	}
	empty := make(map[string]map[string]bool, len(expected))
	err := scanPolicyFile(path, digest, maxPolicyOracleBytes, func(line string) error {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || !slices.Contains(policyStageNames[:], fields[1]) {
			return errors.New("invalid policy oracle row")
		}
		result, ok := expected[fields[0]]
		if !ok {
			return errors.New("unknown or unmeasured policy oracle case")
		}
		if empty[fields[0]] == nil {
			empty[fields[0]] = make(map[string]bool)
		}
		return readPolicyPrefix(result.stages, empty[fields[0]], fields[1], fields[2])
	})
	if err != nil {
		return nil, err
	}
	for name, result := range expected {
		for _, stage := range policyStageNames {
			space, ok := result.stages[stage]
			if !ok {
				return nil, fmt.Errorf("missing oracle stage %s for %s", stage, name)
			}
			result.stages[stage] = normalizePolicySpace(space)
		}
	}
	return expected, nil
}

type policySpaceSummary struct {
	IPv4   string `json:"ipv4_addresses"`
	IPv6   string `json:"ipv6_addresses"`
	SHA256 string `json:"interval_sha256"`
}

func summarizePolicySpace(space policySpace) policySpaceSummary {
	digest := sha256.New()
	for family, set := range space {
		var header [9]byte
		header[0] = byte(family*2 + 4)
		binary.BigEndian.PutUint64(header[1:], uint64(len(set)))
		digest.Write(header[:])
		var buf [32]byte
		for _, value := range set {
			binary.BigEndian.PutUint64(buf[:8], value.first.hi)
			binary.BigEndian.PutUint64(buf[8:16], value.first.lo)
			binary.BigEndian.PutUint64(buf[16:24], value.last.hi)
			binary.BigEndian.PutUint64(buf[24:], value.last.lo)
			digest.Write(buf[:])
		}
	}
	return policySpaceSummary{space[0].size(), space[1].size(), hex.EncodeToString(digest.Sum(nil))}
}

type policyDelta struct {
	Gain policySpaceSummary `json:"gain"`
	Loss policySpaceSummary `json:"loss"`
}

type policyMismatch struct {
	Stage      string    `json:"stage"`
	Set        string    `json:"set"`
	GoOnly     [2]string `json:"go_minus_python_ipv4_ipv6"`
	PythonOnly [2]string `json:"python_minus_go_ipv4_ipv6"`
}

type policyRow struct {
	Case        string                        `json:"case"`
	Status      string                        `json:"status"`
	IPv6Guard   string                        `json:"ipv6_guard,omitempty"`
	GlobalGuard string                        `json:"global_guard,omitempty"`
	Stages      map[string]policySpaceSummary `json:"stages,omitempty"`
	Deltas      map[string]policyDelta        `json:"deltas,omitempty"`
	Mismatches  []policyMismatch              `json:"oracle_mismatches,omitempty"`
	Error       string                        `json:"error,omitempty"`
}

func comparePolicySpace(stage, kind string, got, want policySpace) []policyMismatch {
	goOnly, pythonOnly := got.subtract(want), want.subtract(got)
	if goOnly.empty() && pythonOnly.empty() {
		return nil
	}
	return []policyMismatch{{stage, kind,
		[2]string{goOnly[0].size(), goOnly[1].size()},
		[2]string{pythonOnly[0].size(), pythonOnly[1].size()}}}
}

func summarizePolicyRow(name string, base, actual policyResult, oracle map[string]policyResult) policyRow {
	row := policyRow{Case: name, Status: "measured", IPv6Guard: "applied", GlobalGuard: "applied", Stages: make(map[string]policySpaceSummary)}
	if name != "baseline" {
		row.Deltas = make(map[string]policyDelta)
	}
	for _, stage := range policyStageNames {
		set := actual.stages[stage]
		row.Stages[stage] = summarizePolicySpace(set)
		if oracle != nil {
			row.Mismatches = append(row.Mismatches, comparePolicySpace(stage, "stage", set, oracle[name].stages[stage])...)
		}
		if name == "baseline" {
			continue
		}
		gain, loss := set.subtract(base.stages[stage]), base.stages[stage].subtract(set)
		row.Deltas[stage] = policyDelta{summarizePolicySpace(gain), summarizePolicySpace(loss)}
		if oracle != nil {
			full, other := oracle["baseline"].stages[stage], oracle[name].stages[stage]
			row.Mismatches = append(row.Mismatches, comparePolicySpace(stage, "gain", gain, other.subtract(full))...)
			row.Mismatches = append(row.Mismatches, comparePolicySpace(stage, "loss", loss, full.subtract(other))...)
		}
	}
	if len(row.Mismatches) != 0 {
		row.Status = "oracle_mismatch"
	}
	return row
}

type policyTimings struct {
	LoadNS       int64 `json:"inputs_load_ns"`
	OracleLoadNS int64 `json:"oracle_load_ns"`
	ComputeNS    int64 `json:"scenario_compute_worker_ns"`
	BaselineNS   int64 `json:"baseline_ns"`
	ScenariosNS  int64 `json:"scenarios_wall_ns"`
	CompareNS    int64 `json:"comparison_worker_ns"`
	Workers      int   `json:"workers"`
}

type policyReport struct {
	Schema         string         `json:"schema"`
	Status         string         `json:"status"`
	SnapshotSHA256 string         `json:"snapshot_sha256,omitempty"`
	InputsSHA256   string         `json:"inputs_sha256,omitempty"`
	OracleSHA256   string         `json:"oracle_sha256,omitempty"`
	Baseline       policyRow      `json:"baseline"`
	Scenarios      []policyRow    `json:"scenarios,omitempty"`
	Timings        *policyTimings `json:"timings,omitempty"`
}

func evaluatePolicyCases(inputs policyInputs, base policyResult, cases []policyCase, oracle map[string]policyResult, workers int) ([]policyRow, time.Duration, time.Duration) {
	rows := make([]policyRow, len(cases))
	computations := make([]time.Duration, len(cases))
	comparisons := make([]time.Duration, len(cases))
	pending := make(chan int)
	var pool sync.WaitGroup
	for range workers {
		pool.Go(func() {
			for i := range pending {
				scenario := cases[i]
				start := time.Now()
				active, disabled := inputs, scenario.disabled
				if scenario.counterfactual.replace != nil {
					active = maps.Clone(inputs)
					maps.Copy(active, scenario.counterfactual.replace)
				}
				if scenario.counterfactual.skipIPv6 {
					disabled = maps.Clone(disabled)
					disabled["unobserved-ipv6-guard"] = true
				}
				other, err := computeAuthoritativePolicy(active, disabled)
				computations[i] = time.Since(start)
				if err != nil {
					rows[i] = policyRow{Case: scenario.name, Status: "error", Error: err.Error()}
					continue
				}
				start = time.Now()
				rows[i] = summarizePolicyRow(scenario.name, base, other, oracle)
				if scenario.disabled["global-guard"] {
					rows[i].GlobalGuard = "omitted"
				}
				if scenario.disabled["unobserved-ipv6-guard"] {
					rows[i].IPv6Guard = "omitted"
				}
				if scenario.counterfactual.skipIPv6 {
					rows[i].IPv6Guard = "skipped"
				}
				comparisons[i] = time.Since(start)
			}
		})
	}
	for i, scenario := range cases {
		if scenario.status == "measured" {
			pending <- i
		} else {
			rows[i] = policyRow{Case: scenario.name, Status: scenario.status}
		}
	}
	close(pending)
	pool.Wait()
	var computed, compared time.Duration
	for i, elapsed := range comparisons {
		computed += computations[i]
		compared += elapsed
	}
	return rows, computed, compared
}

func runPolicyShadowCLI(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	inputPath := flags.String("inputs", "", "pinned materialized operand TSV")
	snapshotPath := flags.String("snapshot", "", "pinned native Core snapshot inputs")
	snapshotSHA := flags.String("snapshot-sha256", "", "SHA-256 of the snapshot input manifest")
	inputSHA := flags.String("inputs-sha256", "", "SHA-256 of the operand TSV")
	oraclePath := flags.String("oracle", "", "independent Python stage TSV")
	oracleSHA := flags.String("oracle-sha256", "", "SHA-256 of the oracle TSV")
	requestedWorkers := flags.Int("workers", 4, "scenario workers, capped by available CPU and input size")
	includeTimings := flags.Bool("timings", false, "include profiling timings")
	var requestedCases policyCases
	flags.Var(&requestedCases, "case", "one or more comma-separated materialized source omissions (repeatable)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*inputPath == "") == (*snapshotPath == "") ||
		(*snapshotPath == "") != (*snapshotSHA == "") || *requestedWorkers < 1 ||
		(*oraclePath == "") != (*oracleSHA == "") || (command == "policy-shadow" && len(requestedCases) != 0) {
		return errors.New("invalid policy shadow arguments")
	}
	var cases []policyCase
	var err error
	if command == "source-loo" {
		cases, err = parsePolicyCases(requestedCases)
		if err != nil {
			return err
		}
	}
	start := time.Now()
	var inputs policyInputs
	var baselineDisabled map[string]bool
	if *snapshotPath != "" {
		snapshot, err := readPolicySnapshot(*snapshotPath, *snapshotSHA)
		if err != nil {
			return err
		}
		var variants map[string]policyCounterfactual
		inputs, variants, err = preparePolicySnapshot(snapshot)
		if err != nil {
			return err
		}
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
	} else {
		inputs, err = loadPolicyInputs(*inputPath, *inputSHA)
		if err != nil {
			return err
		}
	}
	loadNS := time.Since(start).Nanoseconds()
	var oracleNS int64
	var oracle map[string]policyResult
	if *oraclePath != "" {
		start = time.Now()
		oracle, err = loadPolicyOracle(*oraclePath, *oracleSHA, cases)
		if err != nil {
			return err
		}
		oracleNS = time.Since(start).Nanoseconds()
	}
	start = time.Now()
	base, err := computeAuthoritativePolicy(inputs, baselineDisabled)
	if err != nil {
		return err
	}
	baselineNS := time.Since(start).Nanoseconds()
	start = time.Now()
	baseline := summarizePolicyRow("baseline", base, base, oracle)
	if baselineDisabled["unobserved-ipv6-guard"] {
		baseline.IPv6Guard = "skipped"
	}
	compareNS := time.Since(start).Nanoseconds()
	report := policyReport{Schema: "v42-policy-shadow-materialized-v1", Status: "measured", InputsSHA256: strings.ToLower(*inputSHA), SnapshotSHA256: strings.ToLower(*snapshotSHA),
		OracleSHA256: strings.ToLower(*oracleSHA), Baseline: baseline}
	timings := policyTimings{LoadNS: loadNS, OracleLoadNS: oracleNS, BaselineNS: baselineNS, CompareNS: compareNS}
	if len(cases) != 0 {
		// Conservative cap for scenario-local intermediate intervals. This cap
		// supplements scheduler CPU limits and can be lowered at invocation.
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
		timings.Workers = min(runtime.GOMAXPROCS(0), *requestedWorkers, 4, measured, memoryWorkers)
		start = time.Now()
		rows, computed, compared := evaluatePolicyCases(inputs, base, cases, oracle, timings.Workers)
		report.Scenarios = rows
		timings.ScenariosNS = time.Since(start).Nanoseconds()
		timings.ComputeNS = computed.Nanoseconds()
		timings.CompareNS += compared.Nanoseconds()
	}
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
	if *includeTimings {
		report.Timings = &timings
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	if report.Status == "error" {
		return errors.New("policy baseline or scenario failed")
	}
	return nil
}
