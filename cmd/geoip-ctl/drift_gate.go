package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
)

func runDriftGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drift-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts gate.Options
	fs.StringVar(&opts.Candidate, "candidate", "", "candidate artifact directory")
	fs.StringVar(&opts.Reference, "same-input-reference", "", "historical or equivalent artifact directory on identical inputs")
	fs.StringVar(&opts.Manifest, "release-manifest", "", "pinned same-input release manifest")
	fs.StringVar(&opts.ManifestSHA256, "release-manifest-sha256", "", "expected SHA-256 of the release manifest")
	fs.StringVar(&opts.Inputs, "inputs-dir", "", "verify the locked raw input inventory")
	fs.StringVar(&opts.InputLock, "input-lock", "", "explicit input lock file")
	fs.StringVar(&opts.HardExclusions, "hard-exclusions", "", "mandatory hard-exclusion CIDRs")
	fs.StringVar(&opts.Protected, "protected", "", "CIDRs required in RU")
	fs.StringVar(&opts.SourceInventory, "source-inventory", "", "paired, materialized source CIDR inventories")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitIOError
	}
	report, err := gate.Check(opts)
	if err != nil {
		writeJSONSummary(stdout, report)
		fmt.Fprintf(stderr, "drift-gate: %v\n", err)
		return mapErrCode(err)
	}
	writeJSONSummary(stdout, report)
	return exitOK
}
