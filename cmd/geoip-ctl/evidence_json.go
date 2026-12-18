package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// runValidateEvidenceJSON checks one complete JSON value. The evidence workflow
// retains the original fetch bytes and decides how to report unavailable data.
func runValidateEvidenceJSON(args []string, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: geoip-ctl validate-evidence-json <path>")
		return exitIOError
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitIOError
	}
	if !json.Valid(raw) {
		fmt.Fprintln(stderr, "invalid evidence JSON")
		return exitIOError
	}
	return exitOK
}
