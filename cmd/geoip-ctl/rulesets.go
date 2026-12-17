package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
)

func runRulesets(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl rulesets <verify-dat|verify-mrs> [flags]")
		return exitIOError
	}
	switch args[0] {
	case "verify-dat":
		fs := flag.NewFlagSet("rulesets verify-dat", flag.ContinueOnError)
		fs.SetOutput(stderr)
		full := fs.String("full", "geoip_RU.dat", "path to Full DAT")
		manifest := fs.String("manifest", "geoip_RU_v41_manifest.json", "path to v41 manifest JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return exitIOError
		}
		if _, err := emit.VerifyDAT(*full, *manifest); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintln(stdout, "DAT check: PASS")
		return exitOK
	case "verify-mrs":
		fs := flag.NewFlagSet("rulesets verify-mrs", flag.ContinueOnError)
		fs.SetOutput(stderr)
		full := fs.String("full", "geoip_RU.dat", "path to Full DAT")
		manifest := fs.String("manifest", "geoip_RU_v41_manifest.json", "path to v41 manifest JSON")
		ruSRS := fs.String("ru-srs", "geoip_RU.srs", "path to geoip_RU.srs")
		mihomo := fs.String("mihomo", "", "path to pinned mihomo binary")
		singBox := fs.String("sing-box", "", "path to verified sing-box binary")
		output := fs.String("output", "", "existing output directory")
		verifyOnly := fs.Bool("verify-only", false, "validate existing MRS and sidecar")
		if err := fs.Parse(args[1:]); err != nil {
			return exitIOError
		}
		if *mihomo == "" || *singBox == "" || *output == "" {
			fmt.Fprintln(stderr, "ERROR: --mihomo, --sing-box, and --output are required")
			return exitIOError
		}
		if err := emit.VerifyMRS(emit.VerifyMRSOptions{
			FullDAT:    *full,
			Manifest:   *manifest,
			RUSRS:      *ruSRS,
			MihomoBin:  *mihomo,
			SingBoxBin: *singBox,
			OutputDir:  *output,
			VerifyOnly: *verifyOnly,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "%s: exact IPv4/IPv6 coverage verified against the Full DAT RU and geoip_RU.srs\n", emit.MihomoRUFile)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown rulesets subcommand %q\n", args[0])
		return exitIOError
	}
}
