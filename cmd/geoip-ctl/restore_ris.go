package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func runRestoreRIS(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore-ris", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundle := fs.String("bundle", "", "local RIS archive")
	want := fs.String("sha256", "", "RIS archive digest from the verified release manifest")
	policy := fs.String("policy", "", "verified build policy with RIS archive digest and source metadata")
	output := fs.String("out-dir", "", "new output directory")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *bundle == "" || (*policy != "" && *want != "") {
		return exitIOError
	}
	var err error
	if *policy != "" {
		err = replay.RestorePolicyRIS(*bundle, *policy, *output)
	} else {
		err = replay.RestoreRIS(*bundle, *want, *output)
	}
	if err != nil {
		fmt.Fprintf(stderr, "restore-ris: %v\n", err)
		return mapErrCode(err)
	}
	return exitOK
}
