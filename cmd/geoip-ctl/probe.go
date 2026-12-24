package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/probe"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/probe/vpn"
)

func runProbe(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl probe <cheburcheck|rkn-test|external-sources|globalping|reachability-review|vpn-gate|vpn-watchdog-preflight|vpn-mark-failure> [flags]")
		return exitIOError
	}
	ctx := context.Background()
	sub, rest := args[0], args[1:]
	switch sub {
	case "cheburcheck":
		fs := flag.NewFlagSet("probe cheburcheck", flag.ContinueOnError)
		fs.SetOutput(stderr)
		target := fs.String("target-id", "", "")
		reqStatus := fs.Bool("require-status", false, "")
		report := fs.String("report", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.RunCheburcheck(ctx, nil, *target, *reqStatus, *report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "rkn-test":
		fs := flag.NewFlagSet("probe rkn-test", flag.ContinueOnError)
		fs.SetOutput(stderr)
		target := fs.String("target-id", "", "")
		report := fs.String("report", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.RunRKNTest(ctx, nil, *target, *report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "external-sources":
		fs := flag.NewFlagSet("probe external-sources", flag.ContinueOnError)
		fs.SetOutput(stderr)
		target := fs.String("target-id", "", "")
		report := fs.String("report", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.RunExternalSources(ctx, nil, *target, *report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "globalping":
		fs := flag.NewFlagSet("probe globalping", flag.ContinueOnError)
		fs.SetOutput(stderr)
		target := fs.String("target-id", "", "")
		report := fs.String("report", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.RunGlobalping(ctx, nil, *target, *report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "reachability-review":
		fs := flag.NewFlagSet("probe reachability-review", flag.ContinueOnError)
		fs.SetOutput(stderr)
		outDir := fs.String("output-dir", "", "")
		target := fs.String("target-id", "", "")
		dryRunFixture := fs.String("dry-run-fixture", "", "isolated stdout-only fixture path")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() > 0 {
			fmt.Fprintln(stderr, "ERROR: unexpected positional arguments for reachability-review")
			return exitIOError
		}
		if *dryRunFixture != "" {
			if *outDir != "" || *target != "" {
				fmt.Fprintln(stderr, "ERROR: --dry-run-fixture cannot be combined with live/mutating flags (--output-dir, --target-id)")
				return exitIOError
			}
			if err := probe.RunReachabilityReviewDryRunFixture(*dryRunFixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if err := probe.RunReachabilityReview(ctx, *outDir, *target); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "vpn-gate":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl probe vpn-gate <prepare|measure> --work <dir> --report <file> | --dry-run-fixture <file>")
			return exitIOError
		}
		if rest[0] == "--dry-run-fixture" || (len(rest[0]) > 0 && rest[0][0] == '-') {
			fs := flag.NewFlagSet("probe vpn-gate", flag.ContinueOnError)
			fs.SetOutput(stderr)
			dryRunFixture := fs.String("dry-run-fixture", "", "isolated stdout-only fixture path")
			work := fs.String("work", "", "")
			report := fs.String("report", "", "")
			if err := fs.Parse(rest); err != nil {
				return exitIOError
			}
			if *dryRunFixture == "" {
				fmt.Fprintln(stderr, "ERROR: --dry-run-fixture requires a fixture path")
				return exitIOError
			}
			if *work != "" || *report != "" || fs.NArg() > 0 {
				fmt.Fprintln(stderr, "ERROR: --dry-run-fixture cannot be combined with live/mutating flags (--work, --report) or sub-modes")
				return exitIOError
			}
			if err := vpn.RunVPNGateDryRunFixture(*dryRunFixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		mode := rest[0]
		fs := flag.NewFlagSet("probe vpn-gate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		work := fs.String("work", "", "")
		report := fs.String("report", "", "")
		dryRunFixture := fs.String("dry-run-fixture", "", "")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if *dryRunFixture != "" {
			fmt.Fprintln(stderr, "ERROR: --dry-run-fixture cannot be combined with live sub-mode "+mode)
			return exitIOError
		}
		var err error
		switch mode {
		case "prepare":
			err = vpn.RunVPNGatePrepare(*work, *report)
		case "measure":
			err = vpn.RunVPNGateMeasure(*work, *report)
		default:
			fmt.Fprintf(stderr, "unknown vpn-gate mode %q\n", mode)
			return exitIOError
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "vpn-watchdog-preflight":
		fs := flag.NewFlagSet("probe vpn-watchdog-preflight", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dryRunFixture := fs.String("dry-run-fixture", "", "isolated stdout-only fixture path")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() > 0 {
			fmt.Fprintln(stderr, "ERROR: unexpected positional arguments for vpn-watchdog-preflight")
			return exitIOError
		}
		if *dryRunFixture != "" {
			if err := vpn.RunVPNWatchdogPreflightDryRunFixture(*dryRunFixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if err := vpn.RunVPNWatchdogPreflight(ctx); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintln(stdout, "VPN watchdog preflight: PASS")
		return exitOK

	case "vpn-mark-failure":
		fs := flag.NewFlagSet("probe vpn-mark-failure", flag.ContinueOnError)
		fs.SetOutput(stderr)
		report := fs.String("report", "", "")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.MarkVPNFailure(*report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	default:
		fmt.Fprintf(stderr, "unknown probe subcommand %q\n", sub)
		return exitIOError
	}
}
