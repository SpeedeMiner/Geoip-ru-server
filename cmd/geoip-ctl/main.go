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

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/sourcehealth/worker"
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
		fmt.Fprintln(stderr, "usage: geoip-ctl <replay|build|audit-loo|verify-golden|drift-gate|audit-wave|validate-evidence-json|restore-ris|restore-snapshot|cas|bundle|release-manifest|hold|ipverse-verify|ris|rulesets|fetch|validate|report|pubgen|client-dns> [flags]")
		return exitIOError
	}
	switch args[0] {
	case "replay":
		return runReplay(args[1:], stdout, stderr)
	case "build":
		return runBuild(args[1:], stdout, stderr)
	case "audit-loo":
		return runAuditLOO(args[1:], stdout, stderr)
	case "restore-snapshot":
		return runRestoreSnapshot(args[1:], stderr)
	case "restore-ris":
		return runRestoreRIS(args[1:], stderr)
	case "source-health-availability", "source-health-inventory", "source-health-publication":
		if err := worker.Run(args[0], args[1:]); err != nil {
			fmt.Fprintln(stderr, err)
			return exitIOError
		}
		return exitOK
	case "source-health":
		return runSourceHealth(args[1:], stdout, stderr)
	case "validate-evidence-json":
		return runValidateEvidenceJSON(args[1:], stderr)
	case "audit-wave":
		return runAuditWave(args[1:], stdout, stderr)
	case "drift-gate":
		return runDriftGate(args[1:], stdout, stderr)
	case "verify-golden":
		return runVerifyGolden(args[1:], stdout, stderr)
	case "cas":
		return runCAS(args[1:], stdout, stderr)
	case "bundle":
		return runBundle(args[1:], stdout, stderr)
	case "release-manifest":
		return runReleaseManifest(args[1:], stdout, stderr)
	case "hold":
		return runHold(args[1:], stdout, stderr)
	case "ipverse-verify":
		return runIPverseVerify(args[1:], stdout, stderr)
	case "ris":
		return runRIS(args[1:], stdout, stderr)
	case "rulesets":
		return runRulesets(args[1:], stdout, stderr)
	case "fetch":
		return runFetch(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "maint":
		return runMaint(args[1:], stdout, stderr)
	case "pubgen":
		return runPubgen(args[1:], stdout, stderr)
	case "client-dns":
		return runClientDNS(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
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
	coreBlocks := fs.Bool("core-blocks", false, "prepare only routing-critical blocked sources (requires strict replay and normalized extraction)")
	coreUpstream := fs.Bool("core-upstream", false, "use the complete Core generation inventory (requires --core-blocks)")
	nativeUpstream := fs.Bool("native-upstream", false, "use DAT-free native generation inventory")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	_ = workers
	start := time.Now()
	manifest, err := replay.Run(replay.Options{
		InputsDir:      *inputsDir,
		OutDir:         *outDir,
		DataDir:        *dataDir,
		LockFile:       *lockFile,
		AsOf:           *asOf,
		StrictSHA256:   *strictSHA,
		BuildIndex:     *buildIndex,
		ExtractNorm:    *extractNorm,
		CoreBlocks:     *coreBlocks,
		CoreUpstream:   *coreUpstream,
		NativeUpstream: *nativeUpstream,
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
	nativeCore := fs.Bool("native-core", false, "bind DAT-free native Core replay inputs")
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
		NativeCore:     *nativeCore,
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
	artifactsSHA := fs.String("artifacts-sha256", "", "optional artifacts.sha256 path to verify")
	buildManifest := fs.String("build-manifest", "", "optional build-manifest.json path to verify")
	outDir := fs.String("out-dir", "", "actual intervals/artifacts directory when --compare-intervals, --artifacts-sha256, or --build-manifest is used")
	inputsDir := fs.String("inputs-dir", "", "alias for --out-dir")
	workers := fs.Int("workers", 4, "unused unified flag")
	strictSHA := fs.Bool("strict-sha256", true, "fail closed on SHA-256 mismatch")
	jsonSummary := fs.Bool("json-summary", false, "emit JSON summary to stdout")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitIOError
	}
	_ = workers
	_ = strictSHA
	if (*goldenDir == "") != (*reportPath == "") {
		fmt.Fprintln(stderr, "verify-golden requires --golden-dir and --report together")
		return exitIOError
	}
	if *goldenDir == "" {
		if *releaseManifest != "" || *artifactsSHA != "" || *buildManifest != "" {
			fmt.Fprintln(stderr, "verify-golden manifest checks require --golden-dir and --report")
			return exitIOError
		}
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
	var checkedFiles, checkedStages int
	if err == nil && (*artifactsSHA != "" || *buildManifest != "") {
		artDir := actual
		if artDir == "" {
			if *artifactsSHA != "" {
				artDir = filepath.Dir(*artifactsSHA)
			} else {
				artDir = filepath.Dir(*buildManifest)
			}
		}
		expectedDat := ""
		if manRaw, rerr := os.ReadFile(filepath.Join(*goldenDir, "manifest.v1.json")); rerr == nil {
			var m golden.Manifest
			if json.Unmarshal(manRaw, &m) == nil {
				expectedDat = m.DatSHA256
			}
		}
		if *artifactsSHA != "" {
			checkedFiles, err = golden.VerifyArtifactsSHA256(*artifactsSHA, artDir, expectedDat)
			if err != nil {
				err = fmt.Errorf("artifacts.sha256: %w", err)
			}
		}
		if err == nil && *buildManifest != "" {
			checkedStages, err = golden.VerifyBuildManifest(*buildManifest, artDir, *reportPath)
			if err != nil {
				err = fmt.Errorf("build-manifest: %w", err)
			}
		}
	}
	if err != nil {
		res.Status = "FAIL"
		res.Reason = err.Error()
	}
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
	if !*jsonSummary {
		if *artifactsSHA != "" {
			fmt.Fprintf(stdout, "VERIFY-ARTIFACTS-SHA256 PASS files=%d\n", checkedFiles)
		}
		if *buildManifest != "" {
			fmt.Fprintf(stdout, "VERIFY-BUILD-MANIFEST PASS stages=%d\n", checkedStages)
		}
	}

	return exitOK
}

func runBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputsDir := fs.String("inputs-dir", "", "raw locked inputs directory")
	replayDir := fs.String("replay-dir", "", "optional prepared geoip-ctl replay directory")
	replayOutDir := fs.String("replay-out-dir", "", "run strict native replay in this directory before building")
	lockFile := fs.String("lock-file", "", "optional explicit inputs.lock.json path (same as replay)")
	dataDir := fs.String("data-dir", "", "repository .github/data directory (defaults to <inputs-dir>/.github/data)")
	outDir := fs.String("out-dir", "", "output directory for client artifacts and manifests")
	asOf := fs.String("as-of", "", "review UTC date YYYY-MM-DD")
	profile := fs.String("profile", "v42", "policy profile (v42)")
	risDir := fs.String("ris-dir", "", "optional RISwhois directory")
	holdDir := fs.String("hold-inputs-dir", "", "optional verified HOLD inputs directory")
	normDir := fs.String("normalized-dir", "", "optional normalized extraction directory (defaults to <replay-dir>/normalized if present)")
	singBox := fs.String("sing-box", "", "optional path to pinned sing-box binary (uses native pure-Go SRS v1 encoder if empty)")
	mihomo := fs.String("mihomo", "", "path to pinned mihomo binary (required unless --skip-mrs)")
	mihomoSHA := fs.String("mihomo-sha256", "", "optional expected SHA-256 of mihomo binary")
	skipMRS := fs.Bool("skip-mrs", false, "skip geoip_RU.mrs emission (unit tests only)")
	emitCompat := fs.Bool("emit-compat-reports", true, "emit downstream compatibility reports and geoip_RU_v41_manifest.json")
	coreBlocks := fs.Bool("core-blocks", false, "build from strict Core blocked-source prep")
	coreUpstream := fs.Bool("core-upstream", false, "build from the complete Core generation inventory (requires --core-blocks)")
	nativeUpstream := fs.Bool("native-upstream", false, "use DAT-free native generation inventory")
	sizeMetrics := fs.String("size-metrics", "", "optional output path for v41-size-metrics.json")
	strictSHA := fs.Bool("strict-sha256", true, "fail closed on SHA-256 verification errors")
	workers := fs.Int("workers", 4, "worker count (reserved)")
	verifyParityDir := fs.String("verify-parity-against", "", "optional Python reference output dir for 8-file byte parity and SymDiff")
	jsonSummary := fs.Bool("json-summary", false, "emit compact JSON summary to stdout")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	var replayDirSet, replayOutDirSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "replay-dir" {
			replayDirSet = true
		}
		if f.Name == "replay-out-dir" {
			replayOutDirSet = true
		}
	})
	if replayDirSet && replayOutDirSet || replayOutDirSet && *replayOutDir == "" {
		fmt.Fprintln(stderr, "build error: --replay-out-dir must be nonempty and cannot be combined with --replay-dir")
		return exitIOError
	}
	_ = workers
	if *inputsDir == "" || *outDir == "" {
		fmt.Fprintln(stderr, "build error: --inputs-dir and --out-dir are required")
		return exitIOError
	}
	start := time.Now()
	dataDirResolved := *dataDir
	if dataDirResolved == "" {
		dataDirResolved = filepath.Join(*inputsDir, ".github", "data")
	}

	effectiveReplayDir := *replayDir
	var prepared *policy.ReplayPreparation
	if effectiveReplayDir == "" {
		if *replayOutDir != "" {
			effectiveReplayDir = *replayOutDir
			prepared = policy.NewReplayPreparation()
		} else {
			tmpReplay, err := os.MkdirTemp("", "geoip-ctl-build-replay-*")
			if err != nil {
				fmt.Fprintf(stderr, "build error: create temp replay dir: %v\n", err)
				return exitIOError
			}
			defer os.RemoveAll(tmpReplay)
			effectiveReplayDir = tmpReplay
		}
		replayOpts := replay.Options{
			InputsDir:      *inputsDir,
			OutDir:         effectiveReplayDir,
			DataDir:        dataDirResolved,
			LockFile:       *lockFile,
			AsOf:           *asOf,
			StrictSHA256:   *strictSHA,
			BuildIndex:     true,
			ExtractNorm:    true,
			CoreBlocks:     *coreBlocks,
			CoreUpstream:   *coreUpstream,
			NativeUpstream: *nativeUpstream,
		}
		if prepared != nil {
			replayOpts.CapturePrepared = true
			replayOpts.CaptureFiles = prepared.CaptureFiles(*inputsDir, dataDirResolved, effectiveReplayDir)
			replayOpts.VisitRIR = prepared.VisitRIR
			replayOpts.VisitIANA = prepared.VisitIANA
		}
		manifest, err := replay.Run(replayOpts)
		if err != nil {
			fmt.Fprintf(stderr, "build replay error: %v\n", err)
			return mapErrCode(err)
		}
		if prepared != nil {
			if err := prepared.Complete(manifest); err != nil {
				fmt.Fprintf(stderr, "build replay preparation error: %v\n", err)
				return mapErrCode(err)
			}
			*asOf = manifest.AsOf
		}
	}

	effectiveNormDir := *normDir
	if effectiveNormDir == "" {
		cand := filepath.Join(effectiveReplayDir, "normalized")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			effectiveNormDir = cand
		}
	}

	buildOpts := policy.BuildOptions{
		InputsDir:      *inputsDir,
		ReplayDir:      effectiveReplayDir,
		DataDir:        dataDirResolved,
		RISDir:         *risDir,
		HoldInputsDir:  *holdDir,
		NormalizedDir:  effectiveNormDir,
		AsOf:           *asOf,
		Profile:        *profile,
		StrictSHA256:   *strictSHA,
		LockFile:       *lockFile,
		CoreBlocks:     *coreBlocks,
		CoreUpstream:   *coreUpstream,
		NativeUpstream: *nativeUpstream,
		PreparedReplay: prepared,
	}
	res, err := policy.RunBuild(buildOpts)
	if err != nil {
		fmt.Fprintf(stderr, "build policy error: %v\n", err)
		return mapErrCode(err)
	}

	compilerOpts := emit.EmitOptions{
		OutDir:               *outDir,
		SingBoxPath:          *singBox,
		MihomoPath:           *mihomo,
		ExpectedMihomoSHA256: *mihomoSHA,
		SkipMRS:              *skipMRS,
		SizeMetricsPath:      *sizeMetrics,
	}
	buildMan, err := emit.EmitAll(res, compilerOpts)
	if err != nil {
		fmt.Fprintf(stderr, "build emit error: %v\n", err)
		return mapErrCode(err)
	}

	if *emitCompat {
		datMeta := buildMan.Artifacts["geoip_RU.dat"]
		coreRaw := ""
		if *coreUpstream || *nativeUpstream {
			coreRaw = filepath.Join(effectiveReplayDir, replay.CoreNormalizedRawDir)
		}
		if err := policy.EmitCompatReports(res, policy.CompatReportOptions{
			OutDir:        *outDir,
			InputsDir:     *inputsDir,
			ReplayDir:     effectiveReplayDir,
			DataDir:       dataDirResolved,
			NormalizedDir: effectiveNormDir,
			CoreRawDir:    coreRaw,
			DatSHA256:     datMeta.SHA256,
			DatBytes:      datMeta.Bytes,
		}); err != nil {
			fmt.Fprintf(stderr, "build compat reports error: %v\n", err)
			return mapErrCode(err)
		}
	}

	var parityRep *emit.ParityReport
	if *verifyParityDir != "" {
		var perr error
		parityRep, perr = emit.VerifyParityAgainst(*outDir, *verifyParityDir, res)
		if perr != nil {
			if *jsonSummary {
				writeJSONSummary(stdout, map[string]any{
					"command":      "build",
					"status":       "FAIL",
					"reason":       perr.Error(),
					"parity":       parityRep,
					"wall_seconds": time.Since(start).Seconds(),
				})
			} else {
				fmt.Fprintf(stderr, "BUILD PARITY FAIL: %v\n", perr)
				if parityRep != nil {
					for _, s := range parityRep.Sets {
						if !s.Match {
							fmt.Fprintf(stderr, "SYMDIFF %s: extra_v4=%v missing_v4=%v extra_v6=%v missing_v6=%v\n",
								s.Set, s.ExtraV4, s.MissingV4, s.ExtraV6, s.MissingV6)
						}
					}
					for _, f := range parityRep.Files {
						if !f.Match {
							fmt.Fprintf(stderr, "FILE MISMATCH %s: go=%s ref=%s err=%s\n", f.File, f.GoSHA256, f.RefSHA256, f.Error)
						}
					}
				}
			}
			return exitIntegrity
		}
	}

	summary := map[string]any{
		"command":           "build",
		"status":            "PASS",
		"profile":           res.Profile,
		"as_of":             res.AsOf,
		"dat_sha256":        buildMan.Artifacts["geoip_RU.dat"].SHA256,
		"artifacts_sha256":  buildMan.ArtifactsSHA256,
		"artifacts_count":   len(buildMan.Artifacts),
		"stages_count":      len(buildMan.Stages),
		"self_checks":       res.SelfChecks,
		"wall_seconds":      time.Since(start).Seconds(),
		"build_manifest":    filepath.ToSlash(filepath.Join(*outDir, "build-manifest.json")),
		"artifacts_sumfile": filepath.ToSlash(filepath.Join(*outDir, "artifacts.sha256")),
	}
	if parityRep != nil {
		summary["parity"] = parityRep
	}
	if *jsonSummary {
		writeJSONSummary(stdout, summary)
	} else {
		fmt.Fprintf(stdout, "BUILD PASS profile=%s as_of=%s artifacts=%d dat_sha256=%s wall=%.3fs\n",
			res.Profile, res.AsOf, len(buildMan.Artifacts), buildMan.Artifacts["geoip_RU.dat"].SHA256, time.Since(start).Seconds())
		if parityRep != nil {
			fmt.Fprintf(stdout, "PARITY PASS files=%d/%d ipv4_ranges_compared=%d ipv6_ranges_compared=%d SymDiff(IPv4)=ZERO SymDiff(IPv6)=ZERO\n",
				parityRep.MatchedFiles, parityRep.ComparedFiles, parityRep.IPv4RangesCompared, parityRep.IPv6RangesCompared)
		}
	}
	return exitOK
}
