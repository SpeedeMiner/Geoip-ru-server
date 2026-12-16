package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/upstream"
)

func runFetch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl fetch <upstream|locked> [flags]")
		return exitIOError
	}
	switch args[0] {
	case "upstream":
		fs := flag.NewFlagSet("fetch upstream", flag.ContinueOnError)
		fs.SetOutput(stderr)
		catalog := fs.String("catalog", "", "path to v41-upstream-sources.json")
		prov := fs.String("provenance", "", "path to geoip_RU_input_provenance.tsv")
		root := fs.String("root", ".", "destination directory")
		profile := fs.String("profile", "legacy", "profile (legacy, v42, reference, core-v42, discovery-v42)")
		if err := fs.Parse(args[1:]); err != nil {
			return exitIOError
		}
		if *catalog == "" || *prov == "" {
			fmt.Fprintln(stderr, "ERROR: --catalog and --provenance are required")
			return exitIOError
		}
		if err := upstream.Fetch(upstream.FetchOptions{
			CatalogPath:    *catalog,
			ProvenancePath: *prov,
			RootDir:        *root,
			Profile:        *profile,
			Log:            stdout,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "locked":
		fs := flag.NewFlagSet("fetch locked", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lock := fs.String("lock", "", "path to source lock JSON")
		prov := fs.String("provenance", "", "path to provenance TSV")
		root := fs.String("root", ".", "destination directory")
		if err := fs.Parse(args[1:]); err != nil {
			return exitIOError
		}
		if *lock == "" || *prov == "" {
			fmt.Fprintln(stderr, "ERROR: --lock and --provenance are required")
			return exitIOError
		}
		if err := upstream.FetchLocked(*lock, *prov, *root, nil); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown fetch subcommand %q\n", args[0])
		return exitIOError
	}
}

func runValidateDownload(args []string, stdout, stderr io.Writer) int {
	// Support positional <file> appearing before or after flags.
	var flagArgs, posArgs []string
	valueFlags := map[string]bool{
		"--registry": true, "-registry": true,
		"--antifilter": true, "-antifilter": true,
		"--iana": true, "-iana": true,
		"--sha256": true, "-sha256": true,
		"--as-of": true, "-as-of": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 0 && a[0] == '-' {
			flagArgs = append(flagArgs, a)
			if valueFlags[a] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	fs := flag.NewFlagSet("validate download", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registry := fs.String("registry", "", "afrinic|apnic|arin|lacnic|ripencc")
	antifilter := fs.String("antifilter", "", "ip|subnet")
	iana := fs.Int("iana", 0, "4|6")
	ipverse := fs.Bool("ipverse", false, "validate ipverse tar.gz")
	telegram := fs.Bool("telegram", false, "validate official Telegram CIDRs")
	sha := fs.String("sha256", "", "expected pinned SHA-256")
	asOfStr := fs.String("as-of", "", "reference UTC date YYYY-MM-DD")
	if err := fs.Parse(flagArgs); err != nil {
		return exitIOError
	}
	if len(posArgs) != 1 {
		fmt.Fprintln(stderr, "usage: geoip-ctl validate download [flags] <file>")
		return exitIOError
	}
	file := posArgs[0]
	ianaSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "iana" {
			ianaSet = true
		}
	})
	var asOf time.Time
	if *asOfStr != "" {
		t, err := time.Parse(time.DateOnly, *asOfStr)
		if err != nil {
			fmt.Fprintf(stderr, "invalid upstream: invalid --as-of date %q\n", *asOfStr)
			return exitIOError
		}
		asOf = t
	}
	if err := upstream.ValidateNotErrorPage(file); err != nil {
		fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
		return exitIOError
	}
	switch {
	case *registry != "":
		n, err := upstream.ValidateRIR(file, *registry, 100, asOf)
		if err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "%s: validated %d delegated records\n", *registry, n)
	case *antifilter != "":
		valid, usable, err := upstream.ValidateAntifilter(file, *antifilter, 0)
		if err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "Antifilter %s: %d distinct valid records, %d usable under existing scope\n", *antifilter, valid, usable)
	case ianaSet:
		priv, reach, err := upstream.ValidateIANA(file, *iana)
		if err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "IANA IPv%d: validated %d non-global and %d reachable prefixes\n", *iana, priv, reach)
	case *ipverse:
		if err := replay.ValidateIPverseArchive(file, 0, 0, 0); err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
	case *telegram:
		if _, err := upstream.ValidateTelegram(file); err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
	case *sha != "":
		if err := upstream.ValidateSHA256(file, *sha); err != nil {
			fmt.Fprintf(stderr, "invalid upstream: %v\n", err)
			return exitIOError
		}
	}
	return exitOK
}

func runValidateServicesInput(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: geoip-ctl validate services-input <file>")
		return exitIOError
	}
	svcs, unique, err := upstream.ValidateServicesInput(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "invalid service catalog: %v\n", err)
		return exitIOError
	}
	fmt.Fprintf(stdout, "{\"services\": %d, \"unique_prefixes\": %d}\n", svcs, unique)
	return exitOK
}

func runValidateServiceInventory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate service-inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inv := fs.String("inventory", "", "path to v41-service-inventory.tsv")
	summary := fs.String("summary", "", "optional summary markdown file to append to")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if *inv == "" {
		fmt.Fprintln(stderr, "ERROR: --inventory is required")
		return exitIOError
	}
	rows, err := upstream.ReadServiceInventory(*inv, time.Time{})
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	report := upstream.FormatServiceInventoryReport(rows)
	if *summary != "" {
		if err := appendTextFile(*summary, report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
	}
	fmt.Fprint(stdout, report)
	return exitOK
}
