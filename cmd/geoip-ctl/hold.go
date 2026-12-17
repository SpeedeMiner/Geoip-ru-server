package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

func runHold(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "prepare" {
		fmt.Fprintln(stderr, "usage: geoip-ctl hold prepare --repository <repo> --output <dir> [--policy <path>] [--replay-policy-manifest <path>]")
		return exitIOError
	}
	fs := flag.NewFlagSet("hold prepare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repository", "", "GitHub repository owner/name")
	output := fs.String("output", "", "new output directory for verified HOLD inputs")
	policyPath := fs.String("policy", ".github/data/v42-temporary-hold-policy.json", "path to v42-temporary-hold-policy.json")
	replayManifest := fs.String("replay-policy-manifest", "", "optional replay policy manifest JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return exitIOError
	}
	if *repo == "" || *output == "" {
		fmt.Fprintln(stderr, "HOLD inputs unavailable: --repository and --output are required")
		return exitIOError
	}
	_, err := policy.PrepareHoldInputs(policy.HoldPrepareOptions{
		OutputDir:            *output,
		Repository:           *repo,
		PolicyPath:           *policyPath,
		ReplayPolicyManifest: *replayManifest,
	})
	if err != nil {
		fmt.Fprintf(stderr, "HOLD inputs unavailable: %v\n", err)
		return exitIOError
	}
	_ = stdout
	return exitOK
}
