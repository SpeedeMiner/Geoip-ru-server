package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func runBundle(args []string, stdout, stderr io.Writer) int {
	var coreBlockInputs, nativeUpstreamInputs bool
	var positional []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--native-upstream":
			nativeUpstreamInputs = true
		case "--core-block-inputs":
			coreBlockInputs = true
		default:
			positional = append(positional, args[i])
		}
	}
	if nativeUpstreamInputs && coreBlockInputs {
		fmt.Fprintln(stderr, "registry bundle rejected: bundle scopes are mutually exclusive")
		return exitIntegrity
	}
	if len(positional) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl bundle [--native-upstream | --core-block-inputs] <create|verify|restore> ...")
		return exitIntegrity
	}
	scope := replay.BundleScopeRegistry
	if coreBlockInputs {
		scope = replay.BundleScopeCoreBlock
	} else if nativeUpstreamInputs {
		scope = replay.BundleScopeNativeUpstream
	}
	mode := positional[0]
	rest := positional[1:]
	var res *replay.BundleResult
	var err error
	switch mode {
	case "create":
		if len(rest) != 3 {
			fmt.Fprintln(stderr, "registry bundle rejected: create requires <provenance> <source> <archive>")
			return exitIntegrity
		}
		res, err = replay.CreateBundle(rest[0], rest[1], rest[2], scope, "")
	case "verify":
		if len(rest) != 2 {
			fmt.Fprintln(stderr, "registry bundle rejected: verify requires <provenance> <archive>")
			return exitIntegrity
		}
		res, err = replay.VerifyBundle(rest[0], rest[1], scope, "")
	case "restore":
		if len(rest) != 3 {
			fmt.Fprintln(stderr, "registry bundle rejected: restore requires <provenance> <archive> <output>")
			return exitIntegrity
		}
		res, err = replay.RestoreBundle(rest[0], rest[1], rest[2], scope, "")
	default:
		fmt.Fprintf(stderr, "registry bundle rejected: unknown mode %q\n", mode)
		return exitIntegrity
	}
	if err != nil {
		fmt.Fprintf(stderr, "registry bundle rejected: %v\n", err)
		return exitIntegrity
	}
	enc, merr := json.MarshalIndent(res, "", "  ")
	if merr != nil {
		fmt.Fprintf(stderr, "registry bundle rejected: %v\n", merr)
		return exitIOError
	}
	_, _ = stdout.Write(append(enc, '\n'))
	return exitOK
}

func runReleaseManifest(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		fmt.Fprintln(stderr, "usage: geoip-ctl release-manifest <create|verify|upstream-scope> <directory> [flags]")
		return exitIOError
	}
	mode := args[0]
	dir := args[1]
	switch mode {
	case "upstream-scope":
		fs := flag.NewFlagSet("release-manifest upstream-scope", flag.ContinueOnError)
		fs.SetOutput(stderr)
		manifest := fs.String("manifest", "", "path to verified release manifest JSON")
		policy := fs.String("policy", filepath.Join(dir, "geoip_RU_v41_manifest.json"), "path to release-bound policy")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 || *manifest == "" {
			return exitIOError
		}
		m, err := replay.ParseAndValidateReleaseManifest(*manifest, "", true)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIntegrity
		}
		scope, err := replay.UpstreamBundleScopeForPolicy(*policy, m.Assets["geoip_RU_v41_manifest.json"])
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIntegrity
		}
		if scope == replay.BundleScopeNativeUpstream && m.Schema != replay.SchemaRIS {
			fmt.Fprintln(stderr, "ERROR: Core upstream requires RIS-bound schema 3")
			return exitIntegrity
		}
		fmt.Fprintln(stdout, scope)
		return exitOK
	case "create":
		fs := flag.NewFlagSet("release-manifest create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		sourceSHA := fs.String("source-sha", "", "source commit SHA")
		repository := fs.String("repository", "", "GitHub repository owner/name")
		runID := fs.String("run-id", "", "GitHub Actions run ID")
		runAttempt := fs.String("run-attempt", "", "GitHub Actions run attempt")
		if err := fs.Parse(args[2:]); err != nil {
			return exitIOError
		}
		if _, err := replay.CreateReleaseManifest(dir, *sourceSHA, *repository, *runID, *runAttempt); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		_ = stdout
		return exitOK
	case "verify":
		fs := flag.NewFlagSet("release-manifest verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		manifest := fs.String("manifest", "", "path to release manifest JSON")
		coreOnly := fs.Bool("core-only", false, "verify core client assets only")
		if err := fs.Parse(args[2:]); err != nil {
			return exitIOError
		}
		if *manifest == "" {
			fmt.Fprintln(stderr, "ERROR: --manifest is required")
			return exitIOError
		}
		manPath := *manifest
		if !filepath.IsAbs(manPath) {
			if _, err := os.Stat(manPath); err != nil {
				manPath = filepath.Join(dir, manPath)
			}
		}
		if _, err := replay.VerifyReleaseManifest(dir, manPath, *coreOnly, false); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	default:
		fmt.Fprintf(stderr, "ERROR: unknown release-manifest action %q\n", mode)
		return exitIOError
	}
}
