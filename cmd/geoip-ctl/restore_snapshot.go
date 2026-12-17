package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func runRestoreSnapshot(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore-snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts replay.SnapshotRestoreOptions
	fs.StringVar(&opts.Inputs, "inputs-dir", "", "pinned release asset directory")
	fs.StringVar(&opts.Output, "out-dir", "", "new directory for verified offline inputs")
	fs.StringVar(&opts.Manifest, "release-manifest", "", "trusted v42 release manifest")
	fs.StringVar(&opts.ManifestSHA, "release-manifest-sha256", "", "independently pinned manifest digest")
	fs.StringVar(&opts.Source, "source-sha", "", "source commit bound by the manifest")
	fs.StringVar(&opts.UpstreamCatalog, "upstream-catalog", "", "upstream catalog from the exact source commit (required for Core snapshots)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitIOError
	}
	if err := replay.RestoreSnapshot(opts); err != nil {
		fmt.Fprintf(stderr, "restore-snapshot: %v\n", err)
		return mapErrCode(err)
	}
	return exitOK
}
