package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/sourcehealth"
)

func runSourceHealth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("source-health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts sourcehealth.Options
	for _, side := range []struct {
		name  string
		input *sourcehealth.Snapshot
	}{{"previous", &opts.Previous}, {"candidate", &opts.Candidate}} {
		fs.StringVar(&side.input.Provenance, side.name, "", "source provenance TSV")
		fs.StringVar(&side.input.Manifest, side.name+"-manifest", "", "build policy manifest")
		fs.StringVar(&side.input.Upstream, side.name+"-upstream-root", "", "materialized upstream root")
		fs.StringVar(&side.input.Registry, side.name+"-registry-root", "", "materialized registry root")
		fs.StringVar(&side.input.Block, side.name+"-block-root", "", "materialized block root")
		fs.StringVar(&side.input.IPverse, side.name+"-ipverse", "", "bound ipverse archive")
		fs.StringVar(&side.input.RIS, side.name+"-ris-bundle", "", "bound RIS archive")
		fs.StringVar(&side.input.Origins, side.name+"-origins", "", "selected-origin inventory")
		fs.StringVar(&side.input.RIR, side.name+"-rir", "", "regional RIR inventory")
		fs.StringVar(&side.input.Telegram, side.name+"-telegram", "", "official Telegram feed")
	}
	fs.StringVar(&opts.CandidateDAT, "dat", "", "candidate DAT")
	fs.StringVar(&opts.PreviousDAT, "previous-dat", "", "bound predecessor DAT")
	fs.StringVar(&opts.Candidate.Manifest, "manifest", "", "candidate policy manifest")
	fs.StringVar(&opts.PreviousReleaseManifest, "previous-release-manifest", "", "bound predecessor release manifest")
	fs.StringVar(&opts.CandidateReleaseManifest, "release-manifest", "", "candidate release manifest")
	fs.StringVar(&opts.Builder, "builder", "", "native F-043-v2 worker")
	fs.StringVar(&opts.DataDir, "data-dir", "", "reviewed source registries")
	fs.StringVar(&opts.NormalizedDir, "normalized", "", "candidate normalized output")
	fs.StringVar(&opts.BaseOrigins, "base-origins", "", "candidate selected origin base sidecar")
	fs.StringVar(&opts.BaseRIR, "base-rir", "", "candidate RIR base sidecar")
	fs.StringVar(&opts.BaseBlocked, "base-blocked", "", "candidate block base sidecar")
	fs.StringVar(&opts.PreviousTag, "previous-tag", "", "bound predecessor tag")
	fs.StringVar(&opts.CandidateTag, "candidate-tag", "", "candidate snapshot tag")
	fs.StringVar(&opts.Predecessor, "predecessor-release-sha", "", "bound predecessor release SHA")
	fs.StringVar(&opts.HealthyArchive, "healthy-archive", "", "bound last healthy archive, if degraded")
	fs.StringVar(&opts.HistoricalBlocks.Policy, "historical-policy", "", "pinned historical block policy for recovery")
	fs.StringVar(&opts.HistoricalBlocks.ReleaseManifest, "historical-release-manifest", "", "pinned historical release manifest for recovery")
	fs.StringVar(&opts.HistoricalBlocks.Provenance, "historical-provenance", "", "pinned historical provenance for recovery")
	fs.StringVar(&opts.HistoricalBlocks.Archive, "historical-block-archive", "", "pinned historical block archive for recovery")
	fs.StringVar(&opts.ReviewedSemanticDriftSHA, "reviewed-semantic-drift-sha256", "", "review digest for recoverable semantic drift")
	bind := fs.Bool("bind-health", false, "bind the allowed decision into an unbound policy")
	check := fs.Bool("check-health", false, "verify the previously bound decision")
	healthyTag := fs.Bool("print-healthy-tag", false, "print the degraded predecessor's last healthy tag")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitIOError
	}
	if *healthyTag && !*bind && !*check {
		if opts.ReviewedSemanticDriftSHA != "" {
			fmt.Fprintln(stderr, "review digest requires bind-health or check-health")
			return exitIOError
		}
		tag, err := sourcehealth.HealthyTag(opts.Previous.Manifest)
		if err != nil {
			return exitIntegrity
		}
		if tag != "" {
			fmt.Fprintln(stdout, tag)
		}
		return exitOK
	}
	if *bind == *check {
		fmt.Fprintln(stderr, "choose bind-health or check-health")
		return exitIOError
	}
	opts.Mode = "check"
	if *bind {
		opts.Mode = "bind"
	}
	if err := sourcehealth.Run(opts, stdout); err != nil {
		sourcehealth.WriteFailure(stdout, err)
		// The workflow summary may be public. Preserve detailed failures in
		// tests without dumping raw source contents from production inputs.
		fmt.Fprintln(stderr, "strict source health failed")
		return exitGuard
	}
	return exitOK
}
