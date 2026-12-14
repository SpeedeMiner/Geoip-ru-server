package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	exitOK        = 0
	exitIOError   = 1
	exitIntegrity = 2
	exitGuard     = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl <replay|audit-loo|verify-golden> [flags]")
		return exitIOError
	}
	switch args[0] {
	case "replay":
		return runReplay(args[1:], stdout, stderr)
	case "audit-loo":
		return runAuditLOO(args[1:], stdout, stderr)
	case "verify-golden":
		return runVerifyGolden(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q (expected replay, audit-loo, or verify-golden)\n", args[0])
		return exitIOError
	}
}

func mapErrCode(err error) int {
	var ec *replay.ExitCodeError
	if errors.As(err, &ec) {
		return ec.Code
	}
	return exitIOError
}

func writeJSONSummary(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func runReplay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputsDir := fs.String("inputs-dir", "", "input directory with locked raw files")
	outDir := fs.String("out-dir", "", "output directory for replay artifacts")
	dataDir := fs.String("data-dir", "", "repository .github/data directory (defaults to <inputs-dir>/.github/data)")
	lockFile := fs.String("lock-file", "", "optional explicit inputs.lock.json path")
	asOf := fs.String("as-of", "", "review UTC date YYYY-MM-DD")
	workers := fs.Int("workers", 4, "worker count (reserved for parallel stages)")
	strictSHA := fs.Bool("strict-sha256", true, "fail closed on SHA-256 verification errors")
	jsonSummary := fs.Bool("json-summary", false, "emit compact JSON summary to stdout")
	buildIndex := fs.Bool("build-index", true, "build immutable BGP index inside <out-dir>/loo-bgp-index (always rebuilt in strict mode)")
	extractNorm := fs.Bool("extract-normalized", false, "also run normalized extraction into <out-dir>/normalized")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	_ = workers
	start := time.Now()
	manifest, err := replay.Run(replay.Options{
		InputsDir:    *inputsDir,
		OutDir:       *outDir,
		DataDir:      *dataDir,
		LockFile:     *lockFile,
		AsOf:         *asOf,
		StrictSHA256: *strictSHA,
		BuildIndex:   *buildIndex,
		ExtractNorm:  *extractNorm,
	})
	if err != nil {
		fmt.Fprintf(stderr, "replay error: %v\n", err)
		return mapErrCode(err)
	}
	summary := map[string]any{
		"command":         "replay",
		"status":          "PASS",
		"as_of":           manifest.AsOf,
		"strict_sha256":   manifest.StrictSHA256,
		"checked_inputs":  manifest.VerifiedInputs,
		"verified_inputs": manifest.VerifiedInputs,
		"sets_count":      len(manifest.Sets),
		"wall_seconds":    time.Since(start).Seconds(),
		"digests_file":    filepath.ToSlash(filepath.Join(*outDir, "replay-digests.json")),
	}
	if *jsonSummary {
		writeJSONSummary(stdout, summary)
	} else {
		fmt.Fprintf(stdout, "REPLAY PASS as_of=%s checked_inputs=%d sets=%d wall=%.3fs\n", manifest.AsOf, manifest.VerifiedInputs, len(manifest.Sets), time.Since(start).Seconds())
	}
	return exitOK
}

func runAuditLOO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-loo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputsDir := fs.String("inputs-dir", "", "replay workspace directory")
	replayDir := fs.String("replay-dir", "", "optional geoip-ctl replay output directory (for derived hard-blocks)")
	outDir := fs.String("out-dir", "", "output directory (writes loo-report.json if set)")
	bgpIndexDir := fs.String("bgp-index-dir", "", "immutable BGP index directory (defaults to <inputs-dir>/loo-bgp-index)")
	dataDir := fs.String("data-dir", "", "repository .github/data directory")
	asOf := fs.String("as-of", "", "review UTC date YYYY-MM-DD")
	snapshot := fs.String("snapshot", "", "optional pre-bound snapshot.json path")
	snapshotSHA := fs.String("snapshot-sha256", "", "SHA-256 of snapshot.json")
	oracle := fs.String("oracle", "", "optional independent Python oracle TSV")
	oracleSHA := fs.String("oracle-sha256", "", "SHA-256 of oracle TSV")
	workers := fs.Int("workers", 4, "scenario workers")
	strictSHA := fs.Bool("strict-sha256", true, "strict SHA-256 binding")
	timings := fs.Bool("timings", true, "include timing breakdown")
	jsonSummary := fs.Bool("json-summary", false, "emit summary JSON to stdout instead of full report")
	reportOut := fs.String("report-out", "", "explicit output path for full report JSON")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	_ = strictSHA
	start := time.Now()
	derivedDir := *replayDir
	if derivedDir == "" && *bgpIndexDir != "" {
		derivedDir = filepath.Dir(*bgpIndexDir)
	}
	report, err := policy.RunSourceLOO(policy.LOOOptions{
		SnapshotPath:   *snapshot,
		SnapshotSHA256: *snapshotSHA,
		InputsDir:      *inputsDir,
		ReplayOutDir:   derivedDir,
		BGPIndexDir:    *bgpIndexDir,
		DataDir:        *dataDir,
		AsOf:           *asOf,
		Workers:        *workers,
		IncludeTimings: *timings,
		OraclePath:     *oracle,
		OracleSHA256:   *oracleSHA,
	})
	if err != nil {
		fmt.Fprintf(stderr, "audit-loo error: %v\n", err)
		return exitIntegrity
	}
	raw, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(stderr, "marshal report error: %v\n", err)
		return exitIOError
	}
	raw = append(raw, '\n')
	dest := *reportOut
	if dest == "" && *outDir != "" {
		if err := os.MkdirAll(*outDir, 0755); err != nil {
			fmt.Fprintf(stderr, "mkdir out-dir error: %v\n", err)
			return exitIOError
		}
		dest = filepath.Join(*outDir, "loo-report.json")
	}
	if dest != "" {
		if err := os.WriteFile(dest, raw, 0644); err != nil {
			fmt.Fprintf(stderr, "write report error: %v\n", err)
			return exitIOError
		}
	}
	if *jsonSummary {
		writeJSONSummary(stdout, map[string]any{
			"command":      "audit-loo",
			"status":       report.Status,
			"scenarios":    len(report.Scenarios),
			"wall_seconds": time.Since(start).Seconds(),
			"report_file":  filepath.ToSlash(dest),
		})
	} else if dest == "" {
		_, _ = stdout.Write(raw)
	} else {
		fmt.Fprintf(stdout, "AUDIT-LOO %s scenarios=%d wall=%.3fs report=%s\n", report.Status, len(report.Scenarios), time.Since(start).Seconds(), filepath.ToSlash(dest))
	}
	if report.Status == "error" {
		return exitIntegrity
	}
	return exitOK
}

func runVerifyGolden(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-golden", flag.ContinueOnError)
	fs.SetOutput(stderr)
	goldenDir := fs.String("golden-dir", "", "golden snapshot directory (manifest.v1.json + expected_loo.tsv)")
	reportPath := fs.String("report", "", "path to loo-report.json")
	releaseManifest := fs.String("release-manifest", "", "optional geoip_RU_v41_release_manifest.json path")
	compareIntervals := fs.String("compare-intervals", "", "optional reference interval dir for bidirectional SymDiff")
	outDir := fs.String("out-dir", "", "actual intervals directory when --compare-intervals is used")
	inputsDir := fs.String("inputs-dir", "", "alias for --out-dir")
	workers := fs.Int("workers", 4, "unused unified flag")
	strictSHA := fs.Bool("strict-sha256", true, "fail closed on SHA-256 mismatch")
	jsonSummary := fs.Bool("json-summary", false, "emit JSON summary to stdout")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	_ = workers
	_ = strictSHA
	if (*goldenDir == "") != (*reportPath == "") {
		fmt.Fprintln(stderr, "verify-golden requires --golden-dir and --report together")
		return exitIOError
	}
	if *goldenDir == "" {
		if *compareIntervals == "" {
			fmt.Fprintln(stderr, "verify-golden requires --golden-dir and --report (or --compare-intervals)")
			return exitIOError
		}
		actual := *outDir
		if actual == "" {
			actual = *inputsDir
		}
		comp, err := golden.CompareIntervalDirs(*compareIntervals, actual)
		if err != nil {
			if *jsonSummary {
				payload := map[string]any{
					"command": "verify-golden",
					"status":  "FAIL",
					"reason":  err.Error(),
				}
				if comp != nil {
					payload["compared_files"] = comp.ComparedFiles
					payload["ipv4_ranges_compared"] = comp.IPv4RangesCompared
					payload["ipv6_ranges_compared"] = comp.IPv6RangesCompared
					payload["symdiff_ipv4"] = comp.SymDiffIPv4
					payload["symdiff_ipv6"] = comp.SymDiffIPv6
					if len(comp.Mismatches) > 0 {
						payload["interval_mismatches"] = comp.Mismatches
					}
				}
				writeJSONSummary(stdout, payload)
			} else {
				fmt.Fprintf(stderr, "compare-intervals error: %v\n", err)
				if comp != nil {
					for _, m := range comp.Mismatches {
						fmt.Fprintf(stderr, "INTERVAL MISMATCH %s: extra_v4=%v missing_v4=%v extra_v6=%v missing_v6=%v\n",
							m.File, m.ExtraV4, m.MissingV4, m.ExtraV6, m.MissingV6)
					}
				}
			}
			return exitIntegrity
		}
		if *jsonSummary {
			writeJSONSummary(stdout, map[string]any{
				"command":              "verify-golden",
				"status":               "PASS",
				"compared_files":       comp.ComparedFiles,
				"ipv4_ranges_compared": comp.IPv4RangesCompared,
				"ipv6_ranges_compared": comp.IPv6RangesCompared,
				"symdiff_ipv4":         comp.SymDiffIPv4,
				"symdiff_ipv6":         comp.SymDiffIPv6,
				"interval_symdiff":     "ZERO",
			})
		} else {
			fmt.Fprintf(stdout, "VERIFY-INTERVALS PASS compared_files=%d ipv4_ranges_compared=%d ipv6_ranges_compared=%d symdiff_ipv4=%d symdiff_ipv6=%d SymDiff(IPv4)=ZERO SymDiff(IPv6)=ZERO\n",
				comp.ComparedFiles, comp.IPv4RangesCompared, comp.IPv6RangesCompared, comp.SymDiffIPv4, comp.SymDiffIPv6)
		}
		return exitOK
	}

	actual := *outDir
	if actual == "" {
		actual = *inputsDir
	}
	res, err := golden.Verify(golden.VerifyOptions{
		GoldenDir:          *goldenDir,
		ReportPath:         *reportPath,
		ReleaseManifest:    *releaseManifest,
		CompareIntervals:   *compareIntervals,
		ActualIntervalsDir: actual,
	})
	if *jsonSummary {
		writeJSONSummary(stdout, res)
	} else if err != nil {
		fmt.Fprintf(stderr, "VERIFY-GOLDEN FAIL: %v\n", err)
	} else if res.ComparedFiles > 0 {
		fmt.Fprintf(stdout, "VERIFY-GOLDEN PASS snapshot=%s rows=%d compared_files=%d ipv4_ranges_compared=%d ipv6_ranges_compared=%d symdiff_ipv4=%d symdiff_ipv6=%d\n",
			res.SnapshotID, res.CheckedRows, res.ComparedFiles, res.IPv4RangesCompared, res.IPv6RangesCompared, res.SymDiffIPv4, res.SymDiffIPv6)
	} else {
		fmt.Fprintf(stdout, "VERIFY-GOLDEN PASS snapshot=%s rows=%d\n", res.SnapshotID, res.CheckedRows)
	}
	if err != nil {
		return exitIntegrity
	}
	return exitOK
}
