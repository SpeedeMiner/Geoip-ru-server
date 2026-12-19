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
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl audit <normalized|core-report|discovery-report|discovery-gaps|core-shadow|core-block-ab|block-feed-delta|direct-provenance|global-infra-shadow|bgp-observations|prefix-candidates|asn-regressions|ground-truth|geosite-compat|compaction|cdn-public> [flags]")
		return exitIOError
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "normalized":
		fs := flag.NewFlagSet("audit normalized", flag.ContinueOnError)
		fs.SetOutput(stderr)
		norm := fs.String("normalized", "", "normalized directory")
		raw := fs.String("core-raw", "", "isolated Core raw directory (required for v42-core-v1)")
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

	case "core-report":
		fs := flag.NewFlagSet("audit core-report", flag.ContinueOnError)
		fs.SetOutput(stderr)
		norm := fs.String("normalized", "", "Core normalized directory (v42-core-v1)")
		raw := fs.String("core-raw", "", "isolated 3-file Core raw directory")
		out := fs.String("output", "", "optional JSON output file")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *norm == "" || *raw == "" {
			return exitIOError
		}
		rep, err := audit.BuildCoreReport(*norm, *raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		if *out != "" {
			data, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		}
		writeJSONSummary(stdout, rep)
		return exitOK

	case "discovery-report":
		fs := flag.NewFlagSet("audit discovery-report", flag.ContinueOnError)
		fs.SetOutput(stderr)
		raw := fs.String("raw-dir", "", "isolated Discovery raw directory")
		prov := fs.String("provenance", "", "Discovery provenance TSV")
		out := fs.String("output", "", "optional JSON output file")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *raw == "" || *prov == "" {
			return exitIOError
		}
		rep, err := audit.BuildDiscoveryReport(*raw, *prov)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		if *out != "" {
			data, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		}
		writeJSONSummary(stdout, rep)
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

	case "core-shadow":
		fs := flag.NewFlagSet("audit core-shadow", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.CoreShadowOptions{}
		out := fs.String("output", "", "optional JSON output file")
		fs.StringVar(&opts.SnapshotID, "snapshot-id", "", "pinned snapshot ID")
		fs.StringVar(&opts.InputsDir, "inputs-dir", "", "restored locked inputs directory")
		fs.StringVar(&opts.ReplayDir, "replay-dir", "", "verified historical replay directory")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "repository .github/data directory")
		fs.StringVar(&opts.ArtifactsDir, "artifacts-dir", "", "candidate client artifacts directory")
		fs.StringVar(&opts.ReferenceDir, "reference-dir", "", "pinned release reference directory")
		fs.StringVar(&opts.ReleaseManifest, "release-manifest", "", "pinned release manifest path")
		fs.StringVar(&opts.ReleaseManifestSHA256, "release-manifest-sha256", "", "pinned release manifest SHA-256")
		fs.StringVar(&opts.AsOf, "as-of", "", "review UTC date YYYY-MM-DD")
		fs.StringVar(&opts.ToolPath, "tool-path", "", "optional geoip-ctl binary path for digest binding")
		fs.StringVar(&opts.SingBoxPath, "sing-box", "", "pinned sing-box compiler path")
		fs.StringVar(&opts.MihomoPath, "mihomo", "", "pinned mihomo compiler path")
		fs.StringVar(&opts.PinnedPreOverlaySHA, "pinned-pre-overlay-sha256", "", "pinned pre-overlay SHA-256")
		fs.StringVar(&opts.PolicyGoldenDir, "policy-golden-dir", "", "versioned policy golden directory")
		fs.StringVar(&opts.PolicyLOOReport, "policy-loo-report", "", "LOO report for the versioned policy golden")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		rep, err := audit.RunCoreShadowAB(opts)
		if rep != nil && *out != "" {
			if data, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
				_ = os.WriteFile(*out, append(data, '\n'), 0o644)
			}
		}
		if rep != nil {
			writeJSONSummary(stdout, rep)
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		return exitOK

	case "core-block-ab":
		fs := flag.NewFlagSet("audit core-block-ab", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.CoreBlockABOptions{}
		fs.StringVar(&opts.SnapshotDir, "snapshot-dir", "", "authenticated historical snapshot assets")
		fs.StringVar(&opts.ManifestSHA, "release-manifest-sha256", "", "pinned release manifest SHA-256")
		fs.StringVar(&opts.SourceSHA, "source-sha", "", "pinned snapshot source commit")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "common registry directory")
		fs.StringVar(&opts.ToolPath, "tool-path", "", "geoip-ctl binary path")
		fs.StringVar(&opts.SingBox, "sing-box", "", "pinned sing-box binary")
		fs.StringVar(&opts.Mihomo, "mihomo", "", "pinned mihomo binary")
		fs.StringVar(&opts.Worker, "source-health-worker", "", "native F-043 worker for historical recovery regression")
		fs.StringVar(&opts.HistoricalRef, "historical-release-sha", "", "pinned historical release commit")
		fs.StringVar(&opts.HistoricalTag, "historical-tag", "", "pinned historical snapshot tag")
		fs.StringVar(&opts.HealthyArchive, "healthy-archive", "", "pinned historical last-healthy block archive")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		rep, err := audit.RunCoreBlockAB(opts)
		if rep != nil {
			writeJSONSummary(stdout, rep)
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return mapErrCode(err)
		}
		return exitOK

	case "block-feed-delta":
		fs := flag.NewFlagSet("audit block-feed-delta", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.BlockFeedDeltaOptions{Stdout: stdout}
		fs.StringVar(&opts.Repository, "repository", "", "")
		fs.StringVar(&opts.CandidateDir, "candidate", "", "")
		fs.StringVar(&opts.PreviousRelease, "previous-release", "", "")
		fs.StringVar(&opts.OutputPath, "output", "", "")
		fs.StringVar(&opts.SummaryPath, "summary", "", "")
		fs.StringVar(&opts.ArchiveCache, "archive-cache", "", "")
		fs.IntVar(&opts.HistoryDepth, "history-depth", 6, "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunBlockFeedDeltaWithOptions(opts); err != nil {
			fmt.Fprintf(stderr, "Unable to write block-feed report: %v\n", err)
			return exitIOError
		}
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

	case "global-infra-shadow":
		fs := flag.NewFlagSet("audit global-infra-shadow", flag.ContinueOnError)
		fs.SetOutput(stderr)
		root := fs.String("root", ".", "")
		data := fs.String("data", ".github/data", "")
		reg := fs.String("registry", "", "")
		risDir := fs.String("ris-dir", "", "")
		bgpDir := fs.String("bgp-index-dir", "", "")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := audit.RunGlobalInfraShadow(*root, *data, *reg, *risDir, *bgpDir, *out, *sum); err != nil {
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

	case "geosite-compat":
		fs := flag.NewFlagSet("audit geosite-compat", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.GeositeCompatOptions{}
		var hardCIDRs stringSliceFlag
		fs.StringVar(&opts.AsOf, "as-of", "", "")
		fs.StringVar(&opts.RollingTag, "rolling-tag", "", "")
		fs.StringVar(&opts.GeositeTag, "geosite-tag", "", "")
		fs.StringVar(&opts.Contract, "contract", "", "")
		fs.StringVar(&opts.Artifacts, "artifacts", "", "")
		fs.StringVar(&opts.Manifest, "manifest", "", "")
		fs.StringVar(&opts.GeoIPReadme, "geoip-readme", "", "")
		fs.StringVar(&opts.GeositeReadme, "geosite-readme", "", "")
		fs.StringVar(&opts.Panel, "panel", "", "")
		fs.Var(&hardCIDRs, "hard-cidrs", "")
		fs.StringVar(&opts.SingBox, "sing-box", "", "")
		fs.StringVar(&opts.Mihomo, "mihomo", "", "")
		fs.StringVar(&opts.RUSRSJSON, "ru-srs-json", "", "")
		fs.StringVar(&opts.PrivateSRSJSON, "private-srs-json", "", "")
		fs.StringVar(&opts.RUMRSCIDRs, "ru-mrs-cidrs", "", "")
		fs.StringVar(&opts.JSONOut, "json-out", "", "")
		fs.StringVar(&opts.MDOut, "md-out", "", "")
		fs.BoolVar(&opts.FailOnBreaking, "fail-on-breaking", false, "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		opts.HardCIDRs = hardCIDRs
		_, err := audit.RunGeositeCompat(opts)
		if errors.Is(err, audit.ErrGeositeUnbound) {
			return exitIntegrity
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "compaction":
		fs := flag.NewFlagSet("audit compaction", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.CompactionOptions{}
		fs.StringVar(&opts.Snapshot, "snapshot", "", "")
		fs.StringVar(&opts.Restored, "restored", "", "")
		fs.StringVar(&opts.Providers, "providers", "", "")
		fs.StringVar(&opts.DataDir, "data-dir", "", "")
		fs.IntVar(&opts.Limit, "limit", 15, "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if opts.Limit < 1 {
			fmt.Fprintln(stderr, "ERROR: --limit must be positive")
			return exitIOError
		}
		if _, err := audit.RunCompactionAudit(opts, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "cdn-public":
		fs := flag.NewFlagSet("audit cdn-public", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := audit.CDNPublicOptions{}
		fs.StringVar(&opts.Repo, "repo", "SpeedeMiner/Geoip-ru-server", "")
		fs.StringVar(&opts.CDNSHA, "cdn-sha", "", "")
		fs.StringVar(&opts.ReleaseSHA, "release-sha", "", "")
		fs.BoolVar(&opts.Edges, "edges", false, "")
		fs.BoolVar(&opts.CompareRelease, "compare-release", false, "")
		fs.BoolVar(&opts.VerifySnapshot, "verify-snapshot", false, "")
		fs.StringVar(&opts.SnapshotTag, "snapshot-tag", "", "")
		fs.BoolVar(&opts.FallbackOnly, "fallback-only", false, "")
		fs.BoolVar(&opts.HistoricalSnapshot, "historical-snapshot", false, "")
		fs.BoolVar(&opts.VerifyGitTree, "verify-git-tree", false, "")
		fs.BoolVar(&opts.DiagnosePlanes, "diagnose-planes", false, "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if _, err := audit.RunCDNPublic(opts, stdout); err != nil {
			if !errors.Is(err, audit.ErrCDNPlanesFailed) {
				fmt.Fprintf(stderr, "GeoIP CDN audit failed: %v\n", err)
			}
			return exitIOError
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
