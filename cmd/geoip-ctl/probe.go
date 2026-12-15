package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/probe"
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
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := probe.RunReachabilityReview(ctx, *outDir, *target); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "vpn-gate":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl probe vpn-gate <prepare|measure> --work <dir> --report <file>")
			return exitIOError
		}
		mode := rest[0]
		fs := flag.NewFlagSet("probe vpn-gate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		work := fs.String("work", "", "")
		report := fs.String("report", "", "")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		var err error
		switch mode {
		case "prepare":
			err = probe.RunVPNGatePrepare(*work, *report)
		case "measure":
			err = probe.RunVPNGateMeasure(*work, *report)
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
		if err := probe.RunVPNWatchdogPreflight(ctx); err != nil {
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
