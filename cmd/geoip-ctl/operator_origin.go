package main

import (
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"io"
)

func runOperatorOrigin(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("maint operator-origin-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registry := fs.String("registry", ".github/data/v41-reviewed-operator-prefixes.tsv", "operator registry")
	archive := fs.String("archive", "", "ipverse archive")
	ris := fs.String("ris-dir", "", "RIS dump directory")
	output := fs.String("output", "", "advisory report")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if *archive == "" || *ris == "" || *output == "" {
		fmt.Fprintln(stderr, "archive, ris-dir and output required")
		return exitIOError
	}
	if err := maint.RunOperatorOriginAudit(*registry, *archive, *ris, *output); err != nil {
		fmt.Fprintln(stderr, err)
		return exitIOError
	}
	return exitOK
}
