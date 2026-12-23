package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
)

func appendTextFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, text)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl validate <download|services-input|service-inventory|telegram|publication-bounds|priority-loss|block-feed-counts|routing-matrix|reviewed-ipv6|base-artifacts|overlay|release-gate|pre-publish> [flags]")
		return exitIOError
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "pre-publish":
		return runValidatePrePublish(rest, stdout, stderr)
	case "download":
		return runValidateDownload(rest, stdout, stderr)
	case "services-input":
		return runValidateServicesInput(rest, stdout, stderr)
	case "service-inventory":
		return runValidateServiceInventory(rest, stdout, stderr)
	case "telegram":
		fs := flag.NewFlagSet("validate telegram", flag.ContinueOnError)
		fs.SetOutput(stderr)
		geoip := fs.String("geoip", "", "path to geoip_RU.dat")
		feed := fs.String("official-feed", "", "path to official Telegram CIDRs")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "ERROR: unexpected positional arguments")
			return exitIOError
		}
		n, err := gate.ValidateTelegram(*geoip, *feed)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "Telegram check: PASS (%d CIDRs)\n", n)
		return exitOK
	case "publication-bounds":
		fs := flag.NewFlagSet("validate publication-bounds", flag.ContinueOnError)
		fs.SetOutput(stderr)
		candidate := fs.String("candidate", "", "candidate DAT")
		reference := fs.String("reference", "", "reference DAT")
		reviewed := fs.String("reviewed-sha256", "", "reviewed candidate SHA-256")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if *candidate == "" || *reference == "" {
			fmt.Fprintln(stderr, "ERROR: --candidate and --reference are required")
			return exitIOError
		}
		if _, err := gate.ValidatePublicationBounds(*candidate, *reference, *reviewed, true, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "priority-loss":
		fs := flag.NewFlagSet("validate priority-loss", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := gate.PriorityLossOptions{}
		fs.StringVar(&opts.CandidateDAT, "candidate-dat", "", "")
		fs.StringVar(&opts.PreviousOrigins, "previous-origins", "", "")
		fs.StringVar(&opts.CandidateOrigins, "candidate-origins", "", "")
		fs.StringVar(&opts.PreviousRIR, "previous-rir", "", "")
		fs.StringVar(&opts.CandidateRIR, "candidate-rir", "", "")
		fs.StringVar(&opts.PriorityASNs, "priority-asns", "", "")
		fs.StringVar(&opts.Manifest, "manifest", "", "")
		fs.StringVar(&opts.CompanyPrefixes, "company-prefixes", "", "")
		fs.StringVar(&opts.ReviewedSHA256, "reviewed-sha256", "", "")
		fs.BoolVar(&opts.AutoCoveredASNLoss, "auto-covered-asn-loss", false, "")
		fs.BoolVar(&opts.ReportOnly, "report-only", false, "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := gate.RunPriorityLoss(opts, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "block-feed-counts":
		return runValidateBlockFeedCounts(rest, stdout, stderr)
	case "routing-matrix":
		fs := flag.NewFlagSet("validate routing-matrix", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dat := fs.String("dat", "", "")
		ruSRS := fs.String("ru-srs-source", "", "")
		privSRS := fs.String("private-srs-source", "", "")
		ruMRS := fs.String("ru-mrs-source", "", "")
		fixtures := fs.String("fixtures", "", "")
		feed := fs.String("telegram-feed", "", "")
		summary := fs.String("summary", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := gate.ValidateRoutingMatrix(*dat, *ruSRS, *privSRS, *ruMRS, *fixtures, *feed, *summary, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "reviewed-ipv6":
		fs := flag.NewFlagSet("validate reviewed-ipv6", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := gate.ReviewedIPv6Options{}
		fs.StringVar(&opts.NormalizedDir, "normalized", "", "bound normalized directory for v42-core-v1")
		fs.StringVar(&opts.TablePath, "table", "", "")
		fs.StringVar(&opts.RegionalTablePath, "regional-table", "", "")
		fs.StringVar(&opts.CorePath, "core", "", "")
		fs.StringVar(&opts.ManifestPath, "manifest", "", "")
		fs.StringVar(&opts.GeoIPPath, "geoip", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		regN, v6N, err := gate.VerifyReviewedIPv6Candidate(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "Reviewed foreign admission: verified %d IPv4 and %d IPv6 exact records\n", regN, v6N)
		return exitOK
	case "base-artifacts":
		fs := flag.NewFlagSet("validate base-artifacts", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := gate.BaseArtifactsOptions{}
		fs.BoolVar(&opts.CoreBlocks, "core-blocks", false, "validate Core-only block evidence")
		fs.BoolVar(&opts.CoreUpstream, "core-upstream", false, "validate the complete Core generation inventory")
		fs.BoolVar(&opts.NativeUpstream, "native-upstream", false, "validate the DAT-free native generation inventory")
		fs.StringVar(&opts.Mode, "mode", "v42", "")
		fs.StringVar(&opts.NormalizedDir, "normalized", "", "")
		fs.StringVar(&opts.SourceFile, "source-file", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		pos := fs.Args()
		if len(pos) != 15 {
			fmt.Fprintf(stderr, "ERROR: validate base-artifacts expects 15 positional paths, got %d\n", len(pos))
			return exitIOError
		}
		opts.Output, opts.Manifest, opts.CompanyManifest = pos[0], pos[1], pos[2]
		opts.BGPStats, opts.RIRStats, opts.SourceCounts = pos[3], pos[4], pos[5]
		opts.QualityReport, opts.Provenance, opts.CategoryAudit = pos[6], pos[7], pos[8]
		opts.ByKzASNs, opts.BlockedIPs, opts.BlockedReview = pos[9], pos[10], pos[11]
		opts.BlockedStats, opts.BlockedChecksums, opts.InputProvenance = pos[12], pos[13], pos[14]
		if err := gate.ValidateBaseArtifacts(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintln(stdout, "Validated v42 normalized inputs and company metrics")
		return exitOK
	case "overlay":
		return runValidateOverlay(rest, stdout, stderr)
	case "release-gate":
		return runValidateReleaseGate(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown validate subcommand %q\n", sub)
		return exitIOError
	}
}

func runValidateBlockFeedCounts(args []string, stdout, stderr io.Writer) int {
	// Parse manually to support multi-value --feeds IP IPRESOLVE SUBNET and --provenance PREV CAND
	// matching the exact CLI contract of validate_v41_block_feed_counts.py.
	var prev, cand, reviewed, prevProv, candProv string
	var feeds [3]string
	var hasFeeds, coreBlocks bool
	var subnet string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--previous":
			i++
			if i >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --previous requires a path")
				return exitIOError
			}
			prev = args[i]
		case "--candidate":
			i++
			if i >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --candidate requires a path")
				return exitIOError
			}
			cand = args[i]
		case "--reviewed-sha256":
			i++
			if i >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --reviewed-sha256 requires a value")
				return exitIOError
			}
			reviewed = args[i]
		case "--core-blocks":
			coreBlocks = true
		case "--subnet":
			i++
			if i >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --subnet requires a path")
				return exitIOError
			}
			subnet = args[i]
		case "--feeds":
			if i+3 >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --feeds requires 3 paths")
				return exitIOError
			}
			feeds = [3]string{args[i+1], args[i+2], args[i+3]}
			hasFeeds = true
			i += 3
		case "--provenance":
			if i+2 >= len(args) {
				fmt.Fprintln(stderr, "ERROR: --provenance requires 2 paths")
				return exitIOError
			}
			prevProv, candProv = args[i+1], args[i+2]
			i += 2
		default:
			fmt.Fprintf(stderr, "ERROR: unknown flag %q\n", args[i])
			return exitIOError
		}
	}
	if coreBlocks {
		if prev == "" || cand == "" || subnet == "" || hasFeeds {
			fmt.Fprintln(stderr, "ERROR: Core counts require --previous, --candidate, --subnet and no --feeds")
			return exitIOError
		}
		if err := gate.ValidateCoreBlockFeedCounts(prev, cand, subnet, prevProv, candProv, reviewed, stdout); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	}
	if prev == "" || cand == "" || !hasFeeds || subnet != "" {
		fmt.Fprintln(stderr, "ERROR: --previous, --candidate, and --feeds are required")
		return exitIOError
	}
	if err := gate.ValidateBlockFeedCounts(prev, cand, feeds, prevProv, candProv, reviewed, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func runValidateOverlay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate overlay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := gate.OverlayOptions{}
	bindOverlayFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if err := gate.ValidateOverlay(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func bindOverlayFlags(fs *flag.FlagSet, opts *gate.OverlayOptions) {
	fs.StringVar(&opts.GlobalGuardRoot, "global-guard-root", "", "")
	fs.StringVar(&opts.RISDir, "ris-dir", "", "")
	fs.StringVar(&opts.Engine, "engine", "go", "")
	fs.StringVar(&opts.BGPIndexDir, "bgp-index-dir", "", "")
	fs.StringVar(&opts.NormalizedDir, "normalized", "", "")
	fs.StringVar(&opts.BasePath, "base", "", "")
	fs.StringVar(&opts.GeoIPPath, "geoip", "", "")
	fs.StringVar(&opts.TelegramFeedPath, "telegram-feed", "", "")
	fs.StringVar(&opts.BlockedUnionPath, "blocked-union", "", "")
	fs.StringVar(&opts.BlockedExactPath, "blocked-exact", "", "")
	fs.StringVar(&opts.BlockedResolvedPath, "blocked-resolved", "", "")
	fs.StringVar(&opts.CompanyAllPath, "company-all", "", "")
	fs.StringVar(&opts.CompanyCorePath, "company-core", "", "")
	fs.StringVar(&opts.CompanySharedPath, "company-shared", "", "")
	fs.StringVar(&opts.RegionalOriginPrefixesPath, "regional-origin-prefixes", "", "")
	fs.StringVar(&opts.RegionalAdmissionPath, "regional-admission-exclusions", "", "")
	fs.StringVar(&opts.ReviewedIPv6AdmissionPath, "reviewed-ipv6-admission-exclusions", "", "")
	fs.StringVar(&opts.ReviewedOperatorPrefixesPath, "reviewed-operator-prefixes", "", "")
	fs.StringVar(&opts.TemporaryRetentionPath, "temporary-retention", "", "")
	fs.StringVar(&opts.EffectiveBlockedPath, "effective-blocked", "", "")
	fs.StringVar(&opts.ManifestPath, "manifest", "", "")
	fs.StringVar(&opts.QualityPath, "quality", "", "")
	fs.StringVar(&opts.RIRPath, "rir", "", "")
	fs.StringVar(&opts.VerifiedServiceOverlayPath, "verified-service-overlay", "", "")
	fs.StringVar(&opts.DataDir, "data-dir", "", "")
}

func runValidatePrePublish(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate pre-publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := gate.PrePublishOptions{}
	o := &opts.Overlay
	bindOverlayFlags(fs, o)
	r := &opts.ReleaseGate
	fs.StringVar(&r.CurrentSubnetFeedPath, "current-subnet-feed", "", "")
	fs.StringVar(&r.ConfirmedIPRecordsPath, "confirmed-ip-records", "", "")
	fs.StringVar(&opts.CandidatePath, "candidate", "", "candidate DAT, defaults to --geoip")
	fs.StringVar(&opts.ReferencePath, "reference", "", "reference DAT")
	fs.StringVar(&opts.ReviewedSHA256, "reviewed-sha256", "", "reviewed candidate SHA-256")
	// Accept the legacy release-gate flag names for the shared paths.
	fs.StringVar(&o.BlockedExactPath, "hard", "", "")
	fs.StringVar(&o.CompanyCorePath, "core", "", "")
	fs.StringVar(&o.CompanySharedPath, "shared", "", "")
	fs.StringVar(&o.EffectiveBlockedPath, "effective", "", "")
	fs.StringVar(&o.TelegramFeedPath, "official-feed", "", "")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if fs.NArg() != 0 || opts.ReferencePath == "" {
		fmt.Fprintln(stderr, "ERROR: --reference is required and positional arguments are not accepted")
		return exitIOError
	}
	// The two validators receive exactly the same shared input paths.
	r.GlobalGuardRoot, r.RISDir, r.Engine = o.GlobalGuardRoot, o.RISDir, o.Engine
	r.BGPIndexDir, r.NormalizedDir, r.BasePath = o.BGPIndexDir, o.NormalizedDir, o.BasePath
	r.GeoIPPath, r.ManifestPath, r.QualityPath = o.GeoIPPath, o.ManifestPath, o.QualityPath
	r.HardPath, r.TelegramFeedPath = o.BlockedExactPath, o.TelegramFeedPath
	r.RegionalAdmissionPath, r.ReviewedIPv6AdmissionPath = o.RegionalAdmissionPath, o.ReviewedIPv6AdmissionPath
	r.ReviewedOperatorPrefixesPath, r.TemporaryRetentionPath = o.ReviewedOperatorPrefixesPath, o.TemporaryRetentionPath
	r.EffectiveBlockedPath, r.CorePath, r.SharedPath = o.EffectiveBlockedPath, o.CompanyCorePath, o.CompanySharedPath
	r.RegionalOriginPrefixesPath, r.RIRPath = o.RegionalOriginPrefixesPath, o.RIRPath
	r.VerifiedServiceOverlayPath, r.DataDir = o.VerifiedServiceOverlayPath, o.DataDir
	if err := gate.RunPrePublish(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: pre-publish validation: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func runValidateReleaseGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate release-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := gate.ReleaseGateOptions{}
	fs.StringVar(&opts.GlobalGuardRoot, "global-guard-root", "", "")
	fs.StringVar(&opts.RISDir, "ris-dir", "", "")
	fs.StringVar(&opts.Engine, "engine", "go", "")
	fs.StringVar(&opts.BGPIndexDir, "bgp-index-dir", "", "")
	fs.StringVar(&opts.NormalizedDir, "normalized", "", "")
	fs.StringVar(&opts.BasePath, "base", "", "")
	fs.StringVar(&opts.GeoIPPath, "geoip", "", "")
	fs.StringVar(&opts.ManifestPath, "manifest", "", "")
	fs.StringVar(&opts.QualityPath, "quality", "", "")
	fs.StringVar(&opts.HardPath, "hard", "", "")
	fs.StringVar(&opts.TelegramFeedPath, "telegram-feed", "", "")
	fs.StringVar(&opts.CurrentSubnetFeedPath, "current-subnet-feed", "", "")
	fs.StringVar(&opts.ConfirmedIPRecordsPath, "confirmed-ip-records", "", "")
	fs.StringVar(&opts.RegionalAdmissionPath, "regional-admission-exclusions", "", "")
	fs.StringVar(&opts.ReviewedIPv6AdmissionPath, "reviewed-ipv6-admission-exclusions", "", "")
	fs.StringVar(&opts.ReviewedOperatorPrefixesPath, "reviewed-operator-prefixes", "", "")
	fs.StringVar(&opts.TemporaryRetentionPath, "temporary-retention", "", "")
	fs.StringVar(&opts.EffectiveBlockedPath, "effective", "", "")
	fs.StringVar(&opts.CorePath, "core", "", "")
	fs.StringVar(&opts.SharedPath, "shared", "", "")
	fs.StringVar(&opts.RegionalOriginPrefixesPath, "regional-origin-prefixes", "", "")
	fs.StringVar(&opts.RIRPath, "rir", "", "")
	fs.StringVar(&opts.VerifiedServiceOverlayPath, "verified-service-overlay", "", "")
	fs.StringVar(&opts.DataDir, "data-dir", "", "")
	if err := fs.Parse(restArgs(args)); err != nil {
		return exitIOError
	}
	if err := gate.ValidateReleaseGate(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: v41 pre-publication policy gate: %v\n", err)
		return exitIOError
	}
	return exitOK
}

func restArgs(a []string) []string { return a }

func runReport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl report <corporate-review|ipv6-evidence|pr-delta|delta-trace> [flags]")
		return exitIOError
	}
	switch args[0] {
	case "ipv6-evidence":
		return runReportIPv6Evidence(args[1:], stderr)
	case "pr-delta":
		return runReportPRDelta(args[1:], stdout, stderr)
	case "delta-trace":
		return runReportDeltaTrace(args[1:], stdout, stderr)
	case "corporate-review":
	default:
		fmt.Fprintf(stderr, "usage: geoip-ctl report <corporate-review|ipv6-evidence|pr-delta|delta-trace> [flags]\n")
		return exitIOError
	}
	fs := flag.NewFlagSet("report corporate-review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := gate.CorporateReviewOptions{}
	fs.StringVar(&opts.OverridesPath, "overrides", "", "")
	fs.StringVar(&opts.RetentionPath, "retention", "", "")
	fs.StringVar(&opts.OriginsPath, "origins", "", "")
	fs.StringVar(&opts.RIRPath, "rir", "", "")
	fs.StringVar(&opts.HardPath, "hard", "", "")
	fs.StringVar(&opts.CorePath, "core", "", "")
	fs.StringVar(&opts.GeoIPPath, "geoip", "", "")
	fs.StringVar(&opts.PreviousGeoIPPath, "previous-geoip", "", "")
	fs.StringVar(&opts.ArchivePath, "archive", "", "")
	fs.StringVar(&opts.IPListPath, "ip-list", "", "")
	fs.StringVar(&opts.IPResolvePath, "ipresolve", "", "")
	fs.StringVar(&opts.PolicyManifestPath, "policy-manifest", "", "")
	fs.StringVar(&opts.PolicySHA256, "policy-sha256", "", "")
	fs.StringVar(&opts.GeographicIPv4Path, "geographic-ipv4", "", "")
	fs.StringVar(&opts.GeographicIPv6Path, "geographic-ipv6", "", "")
	fs.StringVar(&opts.CorporateBYOIPPath, "corporate-byoip", "", "")
	fs.StringVar(&opts.OutputPath, "output", "", "")
	fs.StringVar(&opts.SummaryPath, "summary", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return exitIOError
	}
	if opts.OutputPath == "" {
		fmt.Fprintln(stderr, "ERROR: --output is required")
		return exitIOError
	}
	if err := gate.RunCorporateReview(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}
