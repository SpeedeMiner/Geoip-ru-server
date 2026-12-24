package policy

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"runtime"
	"slices"
	"strings"
	"time"
)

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
