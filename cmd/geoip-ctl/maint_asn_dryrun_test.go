package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

type asnDryRunTransport struct{}

func (asnDryRunTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func TestASNAuditDryRunPreservesStateFiles(t *testing.T) {
	oldTransport := http.DefaultTransport
	http.DefaultTransport = asnDryRunTransport{}
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	dir := t.TempDir()
	state := filepath.Join(dir, "research.json")
	findings := filepath.Join(dir, "findings.json")
	baseline := filepath.Join(dir, "baseline.json")
	report := filepath.Join(t.TempDir(), "report.json")
	args := []string{"asn-audit", "--data-dir", "../../.github/data", "--state", state,
		"--findings-state", findings, "--previous-report", baseline, "--update-baseline", baseline,
		"--output", report, "--max-monitor", "1",
		"--max-discovery-queries", "1", "--max-research", "1"}
	var out, stderr bytes.Buffer
	if code := runMaint(args, &out, &stderr); code != exitOK {
		t.Fatalf("initialize state: %d %s", code, stderr.String())
	}
	initialReport, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseline, initialReport, 0o644); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	for _, path := range []string{state, findings, baseline} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = b
	}
	stderr.Reset()
	if code := runMaint(append(args, "--dry-run"), &out, &stderr); code != exitOK {
		t.Fatalf("dry run: %d %s", code, stderr.String())
	}
	for path, want := range before {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("dry run changed %s", path)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(before) {
		t.Errorf("unexpected state directory entries: %v", entries)
	}
}
