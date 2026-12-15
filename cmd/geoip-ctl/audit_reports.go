package main

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl audit <block-feed-delta|direct-provenance|global-infra-shadow|bgp-observations|prefix-candidates|asn-regressions> [flags]")
		return exitIOError
	}
	sub, rest := args[0], args[1:]
	switch sub {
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
