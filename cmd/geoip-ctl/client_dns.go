package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/clientdns"
)

func runClientDNS(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("client-dns", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := clientdns.Options{}
	fs.StringVar(&opts.AssetsDir, "assets", "", "directory with xray, sing-box, DAT and both SRS")
	fs.StringVar(&opts.OutputPath, "output", "", "output JSON report path")
	fs.StringVar(&opts.FixturesPath, "fixtures", "", "optional path to v41-routing-fixtures.tsv")
	fs.StringVar(&opts.TelegramFeed, "telegram-feed", "", "optional path to official Telegram CIDRs")
	if err := fs.Parse(args); err != nil {
		return exitIOError
	}
	if opts.AssetsDir == "" || opts.OutputPath == "" {
		fmt.Fprintln(stderr, "ERROR: --assets and --output are required")
		return exitIOError
	}
	if err := clientdns.Run(opts, stdout); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return exitIOError
	}
	return exitOK
}
