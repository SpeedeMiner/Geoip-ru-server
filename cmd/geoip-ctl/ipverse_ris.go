package main

import (
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"io"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func runIPverseVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ipverse-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provenance := fs.String("provenance", "", "path to geoip_RU_input_provenance.tsv")
	archive := fs.String("archive", "", "path to as-ip-blocks.tar.gz to verify")
	sourceURL := fs.Bool("source-url", false, "print the recorded HTTPS source URL")
	snapshotTagFile := fs.String("snapshot-tag-file", "", "path to geoip_RU_ipverse_snapshot_tag.txt to validate and print")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if *provenance == "" {
		fmt.Fprintln(stderr, "ERROR: --provenance is required")
		return exitIOError
	}
	modes := 0
	if *archive != "" {
		modes++
	}
	if *sourceURL {
		modes++
	}
	if *snapshotTagFile != "" {
		modes++
	}
	if modes != 1 {
		fmt.Fprintln(stderr, "ERROR: specify exactly one of --archive, --source-url, or --snapshot-tag-file")
		return exitIOError
	}
	switch {
	case *archive != "":
		if err := replay.VerifyIPverseArchive(*provenance, *archive); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		_, sha, size, _ := replay.IPverseProvenanceRecord(*provenance)
		fmt.Fprintf(stdout, "Verified ipverse archive: %d bytes, SHA256=%s\n", size, sha)
		return exitOK
	case *sourceURL:
		u, _, _, err := replay.IPverseProvenanceRecord(*provenance)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintln(stdout, u)
		return exitOK
	default:
		tag, err := replay.ReadSnapshotTagFile(*snapshotTagFile)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprint(stdout, tag)
		return exitOK
	}
}

func runRIS(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "index" {
		fs := flag.NewFlagSet("ris index", flag.ContinueOnError)
		archive := fs.String("archive", "", "verified IPverse archive")
		dir := fs.String("ris-dir", "", "verified RIS directory")
		out := fs.String("output-dir", "", "new index directory")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *archive == "" || *dir == "" || *out == "" {
			return exitIOError
		}
		_, err := bgpindex.Build(bgpindex.Config{IPverseArchive: *archive, RISIPv4: filepath.Join(*dir, "riswhoisdump.IPv4.gz"), RISIPv6: filepath.Join(*dir, "riswhoisdump.IPv6.gz"), OutDir: *out, MinPeers: 5, MinRISIPv6PrefixLen: 12})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitIOError
		}
		return exitOK
	}
	if len(args) == 0 || args[0] != "capture" {
		fmt.Fprintln(stderr, "usage: geoip-ctl ris capture --policy <tsv> --archive <tar.gz> --output-dir <dir> [--summary <path>]")
		return exitIOError
	}
	fs := flag.NewFlagSet("ris capture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "path to geoip_RU_company_asn_policy.tsv")
	archivePath := fs.String("archive", "", "path to as-ip-blocks.tar.gz")
	outDir := fs.String("output-dir", "", "output directory for RIS snapshot artifacts")
	summary := fs.String("summary", "", "optional markdown summary path to append to")
	if err := fs.Parse(args[1:]); err != nil {
		return exitIOError
	}
	if *policyPath == "" || *archivePath == "" || *outDir == "" {
		fmt.Fprintln(stderr, "ERROR: --policy, --archive, and --output-dir are required")
		return exitIOError
	}
	if err := replay.CaptureRIS(replay.CaptureRISOptions{
		PolicyPath:  *policyPath,
		ArchivePath: *archivePath,
		OutputDir:   *outDir,
		SummaryPath: *summary,
	}, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}
