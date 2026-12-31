package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
)

func runPubgen(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl pubgen <verify-repair|candidate-tag|discover-pending|reconcile-snapshot|reconcile-rolling|verify-rolling-inventory|rolling-paths|prune-snapshots|prune-rolling-assets> [args]")
		return exitIOError
	}
	action, rest := args[0], args[1:]
	switch action {
	case "reconcile-rolling":
		fs := flag.NewFlagSet("pubgen reconcile-rolling", flag.ContinueOnError)
		fs.SetOutput(stderr)
		body := fs.String("body-file", "docs/V41_ROLLING_RELEASE_NOTES.md", "release notes file")
		tag := fs.String("tag", "latest-geoip-client-v41", "rolling release tag")
		name := fs.String("name", "GeoIP DIRECT RU+BY+KZ CLIENT v41", "rolling release title")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() != 3 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen reconcile-rolling [--body-file path] [--tag tag] [--name name] <repo> <candidate-root> <mode>")
			return exitIOError
		}
		if err := pubgen.ReconcileRollingLive(fs.Arg(0), fs.Arg(1), fs.Arg(2), *body, *tag, *name); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "prune-rolling-assets":
		fs := flag.NewFlagSet("pubgen prune-rolling-assets", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dryRun := fs.Bool("dry-run", false, "list selected asset deletions without deleting")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() != 3 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen prune-rolling-assets [--dry-run] <repo> <candidate-root> <mode>")
			return exitIOError
		}
		result, err := pubgen.PruneRollingAssets(fs.Arg(0), fs.Arg(1), fs.Arg(2), *dryRun, pubgen.DefaultRollingAssetPruneAPI())
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		_ = json.NewEncoder(stdout).Encode(result)
		if len(result.Errors) > 0 {
			return exitIOError
		}
		return exitOK

	case "prune-snapshots":
		fs := flag.NewFlagSet("pubgen prune-snapshots", flag.ContinueOnError)
		fs.SetOutput(stderr)
		keep := fs.Int("keep", 30, "newest published snapshots to retain")
		maxDelete := fs.Int("max-delete", 20, "maximum releases to delete in this run")
		dryRun := fs.Bool("dry-run", false, "list selected deletions without deleting")
		var protectTags stringListFlag
		fs.Var(&protectTags, "protect-tag", "snapshot tag to protect (repeatable)")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if fs.NArg() != 1 || *keep < 0 || *maxDelete < 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen prune-snapshots [--keep N] [--max-delete M] [--dry-run] [--protect-tag <tag> ...] <repo>")
			return exitIOError
		}
		result, err := pubgen.PruneSnapshots(fs.Arg(0), *keep, *maxDelete, *dryRun, protectTags, pubgen.DefaultSnapshotPruneAPI())
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		_ = json.NewEncoder(stdout).Encode(result)
		if len(result.Errors) > 0 {
			return exitIOError
		}
		return exitOK

	case "candidate-tag":
		if len(rest) != 3 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen candidate-tag <repo> <manifest> <requested>")
			return exitIOError
		}
		raw, err := os.ReadFile(rest[1])
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		gen, err := pubgen.CandidateTag(rest[0], raw, rest[2])
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintf(stdout, "%s:%d:%d:%s:%s\n", gen.Tag, gen.RunID, gen.Attempt, gen.SourceSHA, gen.Digest)
		return exitOK

	case "discover-pending":
		if len(rest) != 2 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen discover-pending <repo> <sha>")
			return exitIOError
		}
		m, err := pubgen.DiscoverPending(rest[0], rest[1], nil, nil)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "%s=%s\n", k, m[k])
		}
		return exitOK

	case "verify-repair":
		if len(rest) != 4 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen verify-repair <repo> <identity> <nonce> <dir>")
			return exitIOError
		}
		if !pubgen.ValidRepairNonce(rest[2]) {
			fmt.Fprintln(stderr, "ERROR: invalid repair nonce")
			return exitIOError
		}
		gen, raw, err := pubgen.VerifyCurrentRepair(rest[0], rest[1], nil, nil)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if err := os.MkdirAll(rest[3], 0o755); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if err := os.WriteFile(filepath.Join(rest[3], pubgen.ManifestName), raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		fmt.Fprintln(stdout, gen.Token())
		return exitOK

	case "reconcile-snapshot":
		var sha, manifest string
		var pos []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--sha":
				if i+1 >= len(rest) {
					fmt.Fprintln(stderr, "ERROR: --sha requires a value")
					return exitIOError
				}
				i++
				sha = rest[i]
			case "--manifest":
				if i+1 >= len(rest) {
					fmt.Fprintln(stderr, "ERROR: --manifest requires a value")
					return exitIOError
				}
				i++
				manifest = rest[i]
			default:
				pos = append(pos, rest[i])
			}
		}
		if len(pos) < 3 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen reconcile-snapshot [--sha <40-hex> --manifest <path>] <repo> <tag> <paths...>")
			return exitIOError
		}
		if err := pubgen.ReconcileSnapshotLive(pos[0], pos[1], sha, manifest, pos[2:]); err != nil {
			fmt.Fprintf(stderr, "::error::Snapshot publication rejected: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "verify-rolling-inventory":
		if len(rest) != 3 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen verify-rolling-inventory <repo> <root> <mode>")
			return exitIOError
		}
		if err := pubgen.VerifyRollingInventory(rest[0], rest[1], rest[2]); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "rolling-paths":
		if len(rest) < 1 || len(rest) > 2 {
			fmt.Fprintln(stderr, "usage: geoip-ctl pubgen rolling-paths <mode> [candidate-root]")
			return exitIOError
		}
		var paths []string
		var err error
		if len(rest) == 2 {
			paths, err = pubgen.RollingPathsForCandidate(rest[1], rest[0])
		} else {
			paths, err = pubgen.RollingPaths(rest[0])
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		for _, p := range paths {
			fmt.Fprintf(stdout, "candidate/%s\n", p)
		}
		return exitOK

	default:
		fmt.Fprintf(stderr, "unknown pubgen subcommand %q\n", action)
		return exitIOError
	}
}

type stringListFlag []string

func (s *stringListFlag) String() string         { return fmt.Sprint([]string(*s)) }
func (s *stringListFlag) Set(value string) error { *s = append(*s, value); return nil }
