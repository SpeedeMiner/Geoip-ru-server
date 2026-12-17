package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit"
)

func runAuditWave(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-wave", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fixtures := fs.String("fixtures", "", "JSON map of core fixture paths")
	plan := fs.String("shard-plan", "configs/wave15a-shards.json", "JSON array of eight shards")
	timings := fs.String("timings-out", "", "write measured scenario timings to JSON")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "parallel scenario workers")
	shard := fs.String("shard", "", "optional k/8 shard selection")
	goldenRoot := fs.String("golden-root", "testdata/golden", "root of the unchanged golden fixtures")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *fixtures == "" {
		return exitIOError
	}
	opts := audit.Options{Workers: *workers, GoldenRoot: *goldenRoot}
	if *shard != "" {
		k, total, ok := strings.Cut(*shard, "/")
		index, err := strconv.Atoi(k)
		if !ok || total != "8" || err != nil || index < 1 || index > 8 {
			fmt.Fprintln(stderr, "audit-wave: shard must be k/8, 1 <= k <= 8")
			return exitIOError
		}
		opts.Shard = index
	}
	for _, item := range []struct {
		path  string
		value any
	}{{*fixtures, &opts.Fixtures}, {*plan, &opts.Plan}} {
		raw, err := os.ReadFile(item.path)
		if err == nil {
			err = json.Unmarshal(raw, item.value)
		}
		if err != nil {
			fmt.Fprintf(stderr, "audit-wave: %v\n", err)
			return exitIOError
		}
	}
	results, elapsed, err := audit.Run(context.Background(), opts)
	if *timings != "" && elapsed != nil {
		data, writeErr := json.MarshalIndent(elapsed, "", "  ")
		if writeErr == nil {
			writeErr = os.WriteFile(*timings, append(data, '\n'), 0o644)
		}
		if writeErr != nil {
			fmt.Fprintf(stderr, "audit-wave: write timings: %v\n", writeErr)
			if err == nil {
				return exitIOError
			}
		}
	}
	writeJSONSummary(stdout, results)
	if err != nil {
		fmt.Fprintf(stderr, "audit-wave: %v\n", err)
		return mapErrCode(err)
	}
	return exitOK
}
