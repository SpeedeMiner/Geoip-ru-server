package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func parseEntryIDSet(values []string) map[string]bool {
	var out map[string]bool
	for _, raw := range values {
		for _, tok := range strings.Split(raw, ",") {
			id := strings.TrimSpace(tok)
			if id == "" {
				continue
			}
			if out == nil {
				out = map[string]bool{}
			}
			out[id] = true
		}
	}
	return out
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl audit <normalized|discovery-gaps|direct-provenance|bgp-observations|prefix-candidates|asn-regressions|ground-truth|ris-visibility|rpki-validity|localize-regression|verify-fix> [flags]")
		return exitIOError
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "rpki-validity":
		fs := flag.NewFlagSet("audit rpki-validity", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.RPKIValidityOptions{}
		fs.StringVar(&opts.DAT, "dat", "", "local geoip_RU.dat")
		fs.StringVar(&opts.RISv4, "ris-v4", "", "local IPv4 RIS TSV or gzip dump")
		fs.StringVar(&opts.RISv6, "ris-v6", "", "local IPv6 RIS TSV or gzip dump")
		fs.StringVar(&opts.VRPJSON, "vrp-json", "", "local VRP JSON")
		fs.StringVar(&opts.Output, "output", "", "optional JSON report file")
		fs.IntVar(&opts.Limit, "limit", 200, "maximum invalid findings")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() != 0 || opts.Limit < 1 {
			fmt.Fprintln(stderr, "ERROR: unexpected arguments or --limit must be positive")
			return exitIOError
		}
		rep, err := audit.RunRPKIValidity(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "normalized":
		fs := flag.NewFlagSet("audit normalized", flag.ContinueOnError)
		fs.SetOutput(stderr)
		norm := fs.String("normalized", "", "normalized directory")
		raw := fs.String("core-raw", "", "isolated Core raw directory")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *norm == "" {
			return exitIOError
		}
		files, err := replay.ReadDiagnosticNormalized(*norm, *raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		writeJSONSummary(stdout, files)
		return exitOK

	case "discovery-gaps":
		fs := flag.NewFlagSet("audit discovery-gaps", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		opts := audit.PositiveDiscoveryOptions{}
		fs.StringVar(&opts.ReleaseDir, "release-dir", "", "pinned release and restored hard input directory")
		fs.StringVar(&opts.ReleaseManifestSHA256, "release-manifest-sha256", "", "independent release manifest digest")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "release-bound registry inputs")
		fs.StringVar(&opts.RawDir, "raw-dir", "", "pinned positive upstream inputs")
		fs.StringVar(&opts.Provenance, "provenance", "", "pinned upstream provenance TSV")
		fs.StringVar(&opts.ProvenanceSHA256, "provenance-sha256", "", "independent provenance digest")
		fs.StringVar(&opts.ObservedAt, "observed-at", "", "capture time (RFC3339)")
		fs.StringVar(&opts.RISDir, "ris-dir", "", "optional scoped BGP index directory")
		fs.StringVar(&opts.RISIPv4SHA256, "ris-ipv4-sha256", "", "pinned IPv4 BGP index digest")
		fs.StringVar(&opts.RISIPv6SHA256, "ris-ipv6-sha256", "", "pinned IPv6 BGP index digest")
		fs.StringVar(&opts.RISObservedAt, "ris-observed-at", "", "independent BGP capture time (RFC3339)")
		fs.StringVar(&opts.EffectivePath, "effective-exclusions", "", "optional same-generation effective exclusions")
		fs.StringVar(&opts.EffectiveSHA256, "effective-exclusions-sha256", "", "independent effective exclusions digest")
		fs.StringVar(&opts.ReviewEvidence, "review-evidence", "", "optional pinned locally reviewed exact-prefix evidence JSON")
		fs.StringVar(&opts.ReviewEvidenceSHA256, "review-evidence-sha256", "", "independent review evidence digest")
		fs.StringVar(&opts.GeoIPInputDir, "geoip-input-dir", "", "optional pinned offline country inputs")
		fs.StringVar(&opts.GeoIPInputSHA256, "geoip-input-sha256", "", "independent geoip-inputs.json digest")
		privateReport := fs.String("geoip-private-report", "", "local-only GeoLite comparison output (new private file)")

		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || opts.ReleaseDir == "" || opts.RawDir == "" || opts.Provenance == "" {
			return exitIOError
		}
		if (opts.GeoIPInputDir == "") != (opts.GeoIPInputSHA256 == "") || (*privateReport != "" && (opts.GeoIPInputDir == "" || os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("CI") != "")) {
			return exitIOError
		}
		opts.GeoIPPrivateReview = *privateReport != ""
		rep, err := audit.BuildPositiveDiscovery(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		if opts.GeoIPPrivateReview {
			data, err := json.MarshalIndent(rep.PrivateGeoIP, "", "  ")
			if err != nil {
				return exitIOError
			}
			f, err := os.OpenFile(*privateReport, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return exitIOError
			}
			_, err = f.Write(append(data, '\n'))
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				_ = os.Remove(*privateReport)
				return exitIOError
			}
		}
		writeJSONSummary(stdout, rep.PositiveDiscoveryReport)
		return exitOK

	case "direct-provenance":
		fs := flag.NewFlagSet("audit direct-provenance", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.DirectProvenanceOptions{}
		fs.StringVar(&opts.Catalog, "catalog", "", "")
		fs.StringVar(&opts.CollectSnapshot, "collect-snapshot", "", "")
		fs.StringVar(&opts.Snapshot, "snapshot", "", "")
		fs.StringVar(&opts.Previous, "previous", "", "")
		fs.StringVar(&opts.PreviousChecksum, "previous-checksum", "", "")
		fs.StringVar(&opts.PreviousRelease, "previous-release", "", "")
		fs.StringVar(&opts.Candidate, "candidate", "", "")
		fs.StringVar(&opts.Inputs, "inputs", "", "")
		fs.StringVar(&opts.Normalized, "normalized", "", "")
		fs.StringVar(&opts.Base, "base", "", "")
		fs.StringVar(&opts.RISDir, "ris-dir", "", "")
		fs.StringVar(&opts.BGPIndexDir, "bgp-index-dir", "", "")
		fs.StringVar(&opts.Output, "output", "", "")
		fs.StringVar(&opts.Summary, "summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunDirectProvenance(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "bgp-observations":
		fs := flag.NewFlagSet("audit bgp-observations", flag.ContinueOnError)
		fs.SetOutput(stderr)
		archive := fs.String("archive", "", "")
		asnCSV := fs.String("asns", "", "comma-separated ASNs")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		var asns []uint32
		for _, tok := range strings.FieldsFunc(*asnCSV, func(r rune) bool { return r == ',' || r == ' ' }) {
			n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(tok), "AS"), 10, 32)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: invalid ASN %q\n", tok)
				return exitIOError
			}
			asns = append(asns, uint32(n))
		}
		if err := audit.RunBGPObservations(*archive, asns, *out, *sum); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "prefix-candidates":
		fs := flag.NewFlagSet("audit prefix-candidates", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dat := fs.String("dat", "", "")
		cands := fs.String("candidates", "", "")
		snap := fs.String("provider-snapshot", "", "")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunPrefixCandidates(*dat, *cands, *snap, *out, *sum); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "ris-visibility":
		fs := flag.NewFlagSet("audit ris-visibility", flag.ContinueOnError)
		fs.SetOutput(stderr)
		prev := fs.String("previous", "", "verified previous DAT")
		cand := fs.String("candidate", "", "candidate DAT")
		ris4 := fs.String("ris4", "", "RIS IPv4 dump")
		ris6 := fs.String("ris6", "", "RIS IPv6 dump")
		out := fs.String("output", "", "advisory report")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunRISVisibilityAudit(*prev, *cand, *ris4, *ris6, *out); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "asn-regressions":
		fs := flag.NewFlagSet("audit asn-regressions", flag.ContinueOnError)
		fs.SetOutput(stderr)
		wl := fs.String("watchlist", "", "")
		cand := fs.String("candidate", "", "")
		prev := fs.String("previous", "", "")
		prevRel := fs.String("previous-release", "", "")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunASNRegressions(*wl, *cand, *prev, *prevRel, *out, *sum); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "ground-truth":
		fs := flag.NewFlagSet("audit ground-truth", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.GroundTruthOptions{}
		fs.StringVar(&opts.Panel, "panel", "", "")
		fs.BoolVar(&opts.ValidatePanel, "validate-panel", false, "")
		fs.StringVar(&opts.Candidate, "candidate", "", "")
		fs.StringVar(&opts.CandidatePrivate, "candidate-private", "", "")
		fs.StringVar(&opts.Baseline, "baseline", "", "")
		fs.StringVar(&opts.BaselinePrivate, "baseline-private", "", "")
		fs.BoolVar(&opts.FailOnRegression, "fail-on-regression", false, "")
		fs.StringVar(&opts.JSONOut, "json-out", "", "")
		fs.StringVar(&opts.MDOut, "md-out", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		_, err := audit.RunGroundTruth(opts, stdout)
		if errors.Is(err, audit.ErrGroundTruthGateFailed) {
			return exitIntegrity
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "localize-regression":
		fs := flag.NewFlagSet("audit localize-regression", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.RegressionLocalizationOptions{}
		var counterfactuals, baseUnavailable, candUnavailable stringSliceFlag
		fs.StringVar(&opts.PanelPath, "panel", ".github/eval/v42-ground-truth-panel.tsv", "ground truth panel TSV path")
		fs.StringVar(&opts.BaselineDAT, "baseline-dat", "", "baseline geoip_RU.dat path")
		fs.StringVar(&opts.CandidateDAT, "candidate-dat", "", "candidate geoip_RU.dat path")
		fs.StringVar(&opts.LOOReportPath, "loo-report", "", "optional loo-report.json path")
		fs.Var(&counterfactuals, "counterfactual", "counterfactual DAT as name=path (repeatable)")
		fs.Var(&baseUnavailable, "baseline-unavailable", "comma-separated or repeatable entry_id values unavailable in baseline")
		fs.Var(&candUnavailable, "candidate-unavailable", "comma-separated or repeatable entry_id values unavailable in candidate")
		fs.StringVar(&opts.BaselineBuildManifest, "baseline-build-manifest", "", "optional baseline build-manifest.json")
		fs.StringVar(&opts.CandidateBuildManifest, "candidate-build-manifest", "", "optional candidate build-manifest.json")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "policy tables directory")
		fs.StringVar(&opts.BaselineReleaseManifest, "baseline-release-manifest", "", "optional baseline release manifest JSON")
		fs.StringVar(&opts.CandidateReleaseManifest, "candidate-release-manifest", "", "optional candidate release manifest JSON")
		fs.StringVar(&opts.BaselineCASIndex, "baseline-cas-index", "", "optional baseline CAS index JSON")
		fs.StringVar(&opts.CandidateCASIndex, "candidate-cas-index", "", "optional candidate CAS index JSON")
		fs.StringVar(&opts.BaselineReplayDigests, "baseline-replay-digests", "", "optional baseline replay-digests.json")
		fs.StringVar(&opts.CandidateReplayDigests, "candidate-replay-digests", "", "optional candidate replay-digests.json")
		out := fs.String("output", "", "optional JSON output path")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		if opts.BaselineDAT == "" || opts.CandidateDAT == "" {
			fmt.Fprintln(stderr, "ERROR: --baseline-dat and --candidate-dat are required")
			return exitIOError
		}
		if len(counterfactuals) > 0 {
			opts.CounterfactualSpaces = make(map[string]map[string]ipset.Space, len(counterfactuals))
			for _, spec := range counterfactuals {
				name, path, ok := strings.Cut(spec, "=")
				name = strings.TrimSpace(name)
				path = strings.TrimSpace(path)
				if !ok || name == "" || path == "" {
					fmt.Fprintf(stderr, "ERROR: invalid --counterfactual %q (expected name=path)\n", spec)
					return exitIOError
				}
				spaces, err := audit.LoadGroundTruthCandidate(path, "")
				if err != nil {
					fmt.Fprintf(stderr, "ERROR: load counterfactual %q: %v\n", name, err)
					return exitIOError
				}
				opts.CounterfactualSpaces[name] = spaces
			}
		}
		opts.BaselineUnavailable = parseEntryIDSet(baseUnavailable)
		opts.CandidateUnavailable = parseEntryIDSet(candUnavailable)
		rep, err := audit.LocalizeRegression(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		encoded, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		encoded = append(encoded, '\n')
		if *out != "" {
			if err := os.WriteFile(*out, encoded, 0o644); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		} else {
			_, _ = stdout.Write(encoded)
		}
		return exitOK

	case "verify-fix":
		fs := flag.NewFlagSet("audit verify-fix", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.FixVerificationOptions{}
		var baseUnavailable, fixedUnavailable stringSliceFlag
		locPath := fs.String("localization", "", "regression localization report JSON path")
		fs.StringVar(&opts.PanelPath, "panel", ".github/eval/v42-ground-truth-panel.tsv", "ground truth panel TSV path")
		fs.StringVar(&opts.BaselineDAT, "baseline-dat", "", "optional baseline geoip_RU.dat path")
		fs.StringVar(&opts.FixedDAT, "fixed-dat", "", "fixed candidate geoip_RU.dat path")
		fs.Var(&baseUnavailable, "baseline-unavailable", "comma-separated or repeatable entry_id values unavailable in baseline")
		fs.Var(&fixedUnavailable, "fixed-unavailable", "comma-separated or repeatable entry_id values unavailable in fixed candidate")
		out := fs.String("output", "", "optional JSON output path")
		failOnUnverified := fs.Bool("fail-on-unverified", false, "return integrity error when fix verification fails")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		if *locPath == "" || opts.FixedDAT == "" {
			fmt.Fprintln(stderr, "ERROR: --localization and --fixed-dat are required")
			return exitIOError
		}
		rawLoc, err := os.ReadFile(*locPath)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: read localization report: %v\n", err)
			return exitIOError
		}
		var loc audit.RegressionLocalizationReport
		if err := json.Unmarshal(rawLoc, &loc); err != nil {
			fmt.Fprintf(stderr, "ERROR: parse localization report: %v\n", err)
			return exitIOError
		}
		opts.BaselineUnavailable = parseEntryIDSet(baseUnavailable)
		opts.FixedUnavailable = parseEntryIDSet(fixedUnavailable)
		rep, err := audit.VerifyRegressionFix(&loc, opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		encoded, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		encoded = append(encoded, '\n')
		if *out != "" {
			if err := os.WriteFile(*out, encoded, 0o644); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		} else {
			_, _ = stdout.Write(encoded)
		}
		if *failOnUnverified && !rep.Verified {
			return exitIntegrity
		}
		return exitOK

	default:
		fmt.Fprintf(stderr, "unknown audit subcommand %q\n", sub)
		return exitIOError
	}
}

func runReportIPv6Evidence(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("report ipv6-evidence", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "")
	risDump := fs.String("ris-dump", "", "")
	out := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if err := audit.RunIPv6Evidence(*root, *risDump, *out); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func runReportPRDelta(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report pr-delta", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := audit.PRDeltaOptions{}
	fs.StringVar(&opts.Candidate, "candidate", "", "")
	fs.StringVar(&opts.Reference, "reference", "", "")
	fs.StringVar(&opts.ReferenceChecksum, "reference-checksum", "", "")
	fs.StringVar(&opts.CandidateManifest, "candidate-manifest", "", "")
	fs.StringVar(&opts.ReviewedIPv6, "reviewed-ipv6", "", "")
	fs.StringVar(&opts.ExactOutput, "exact-output", "", "")
	fs.StringVar(&opts.ProviderSnapshot, "provider-snapshot", "", "")
	fs.StringVar(&opts.CurrentMetrics, "current-metrics", "", "")
	fs.StringVar(&opts.PreviousMetrics, "previous-metrics", "", "")
	fs.StringVar(&opts.PreviousManifest, "previous-manifest", "", "DAT-bound published baseline manifest")
	fs.StringVar(&opts.Revision, "revision", "", "")
	fs.StringVar(&opts.Summary, "summary", "", "")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if err := audit.RunPRDelta(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func runReportDeltaTrace(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report delta-trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	delta := fs.String("delta", "", "")
	mode := fs.String("mode", "all", "removed-v4|added|all")
	var sources stringSliceFlag
	fs.Var(&sources, "source", "label=path")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if err := audit.TraceDeltaOverlaps(*delta, *mode, sources, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}
