package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
)

func runCAS(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl cas <resolve|seed|restore|restore-archives> [flags]")
		return exitIOError
	}
	tr := cas.NewDefaultTransport()
	switch args[0] {
	case "resolve":
		return runCASResolve(args[1:], tr, stdout, stderr)
	case "seed":
		return runCASSeed(args[1:], tr, stdout, stderr)
	case "restore":
		return runCASRestore(args[1:], tr, stdout, stderr)
	case "restore-archives":
		return runCASRestoreArchives(args[1:], tr, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown cas subcommand %q (expected resolve, seed, restore, or restore-archives)\n", args[0])
		return exitIOError
	}
}

func runCASResolve(args []string, tr cas.Transport, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if tr.Getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" {
		fmt.Fprintln(stderr, "CAS publication resolution: BLOCKED (unexpected CAS trigger)")
		return exitIOError
	}
	manual := cas.Pin{
		SnapshotTag:    tr.Getenv("SNAPSHOT_TAG"),
		ReleaseCommit:  tr.Getenv("RELEASE_COMMIT"),
		ManifestSHA256: tr.Getenv("MANIFEST_SHA256"),
	}
	pin, err := cas.ResolveDispatch(
		tr.Getenv("PRODUCTION_RUN_ID"),
		tr.Getenv("PRODUCTION_RUN_ATTEMPT"),
		manual,
		tr,
		stdout,
	)
	if err != nil {
		var rf *cas.ResolutionFailure
		if errors.As(err, &rf) {
			fmt.Fprintf(stderr, "CAS publication resolution: BLOCKED (%s)\n", rf.Reason)
		} else {
			fmt.Fprintln(stderr, "CAS publication resolution: BLOCKED (Error)")
		}
		return exitIOError
	}
	outPath := tr.Getenv("GITHUB_OUTPUT")
	if outPath == "" {
		fmt.Fprintln(stderr, "CAS publication resolution: BLOCKED (missing GITHUB_OUTPUT)")
		return exitIOError
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		fmt.Fprintln(stderr, "CAS publication resolution: BLOCKED (OSError)")
		return exitIOError
	}
	defer f.Close()
	if pin == nil {
		_, _ = fmt.Fprintln(f, "eligible=false")
		fmt.Fprintln(stdout, "CAS: SKIP (no publication)")
		return exitOK
	}
	_, _ = fmt.Fprintf(f, "eligible=true\nsnapshot_tag=%s\nrelease_commit=%s\nmanifest_sha256=%s\n",
		pin.SnapshotTag, pin.ReleaseCommit, pin.ManifestSHA256)
	fmt.Fprintln(stdout, "CAS publication pin: VERIFIED")
	return exitOK
}

func runCASSeed(args []string, tr cas.Transport, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas seed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tag := fs.String("snapshot-tag", "", "exact snapshot tag")
	commit := fs.String("release-commit", "", "exact release commit SHA")
	digest := fs.String("manifest-sha256", "", "independently pinned manifest SHA-256")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	pin := cas.Pin{SnapshotTag: *tag, ReleaseCommit: *commit, ManifestSHA256: *digest}
	automatic := tr.Getenv("CAS_AUTOMATIC_SEED") == "true"
	if err := cas.Seed(pin, automatic, tr, stdout); err != nil {
		fmt.Fprintf(stderr, "LOCKED_INPUTS_CAS seed error: %v\n", err)
		return exitIOError
	}
	fmt.Fprintf(stdout, "LOCKED_INPUTS_CAS seed: verified %s\n", pin.ManifestSHA256)
	return exitOK
}

func runCASRestore(args []string, tr cas.Transport, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tag := fs.String("snapshot-tag", "", "exact snapshot tag")
	commit := fs.String("release-commit", "", "exact release commit SHA")
	digest := fs.String("manifest-sha256", "", "independently pinned manifest SHA-256")
	output := fs.String("output", "", "new output directory")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if *output == "" {
		fmt.Fprintln(stderr, "restore requires new output")
		return exitIOError
	}
	pin := cas.Pin{SnapshotTag: *tag, ReleaseCommit: *commit, ManifestSHA256: *digest}
	if err := cas.Restore(pin, *output, tr); err != nil {
		fmt.Fprintf(stderr, "LOCKED_INPUTS_CAS restore error: %v\n", err)
		return exitIOError
	}
	fmt.Fprintf(stdout, "LOCKED_INPUTS_CAS restore: verified %s\n", pin.ManifestSHA256)
	return exitOK
}

func runCASRestoreArchives(args []string, tr cas.Transport, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas restore-archives", flag.ContinueOnError)
	fs.SetOutput(stderr)
	store := fs.String("store", "", "optional immutable archive cache directory")
	useCAS := fs.Bool("cas", false, "try public CAS for pinned archive bytes")
	reduced := fs.Bool("reduced", false, "restore full v42 archive set including registry/ipverse/ris")
	previousCoreBlocks := fs.Bool("previous-core-blocks", false, "predecessor uses Core block archive")
	candidateCoreBlocks := fs.Bool("candidate-core-blocks", false, "candidate uses Core block archive")
	previousCoreUpstream := fs.Bool("previous-core-upstream", false, "predecessor uses Core upstream archive")
	candidateCoreUpstream := fs.Bool("candidate-core-upstream", false, "candidate uses Core upstream archive")
	previousNativeUpstream := fs.Bool("previous-native-upstream", false, "predecessor uses native upstream archive")
	candidateNativeUpstream := fs.Bool("candidate-native-upstream", false, "candidate uses native upstream archive")
	previousCatalog := fs.String("previous-catalog", "", "catalog from predecessor source commit")
	catalog := fs.String("catalog", "", "path to v41-upstream-sources.json")
	baseURL := fs.String("url", "", "pinned snapshot releases/download/<tag> URL")
	manifest := fs.String("manifest", "", "previous release manifest JSON path")
	output := fs.String("output", "", "output directory for restored archives and bundles")
	prevProv := fs.String("previous-provenance", "", "previous geoip_RU_input_provenance.tsv path")
	candProv := fs.String("candidate-provenance", "", "candidate geoip_RU_input_provenance.tsv path")
	candUp := fs.String("candidate-upstream", "", "candidate v41-upstream-inputs.tar.gz path")
	candBlk := fs.String("candidate-block", "", "candidate v41-block-inputs.tar.gz path")
	candReg := fs.String("candidate-registry", "", "candidate v41-registry-inputs.tar.gz path")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	opts := cas.RestoreArchivesOptions{
		StoreDir:                *store,
		UseCAS:                  *useCAS,
		Reduced:                 *reduced,
		PreviousCoreBlocks:      *previousCoreBlocks,
		CandidateCoreBlocks:     *candidateCoreBlocks,
		PreviousCoreUpstream:    *previousCoreUpstream,
		CandidateCoreUpstream:   *candidateCoreUpstream,
		PreviousNativeUpstream:  *previousNativeUpstream,
		CandidateNativeUpstream: *candidateNativeUpstream,
		PreviousCatalogPath:     *previousCatalog,
		CatalogPath:             *catalog,
		BaseURL:                 *baseURL,
		ManifestPath:            *manifest,
		OutputDir:               *output,
		PreviousProvenance:      *prevProv,
		CandidateProvenance:     *candProv,
		CandidateUpstream:       *candUp,
		CandidateBlock:          *candBlk,
		CandidateRegistry:       *candReg,
		Transport:               tr,
		Stdout:                  stdout,
	}
	if err := cas.RestoreSnapshotArchives(opts); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}
