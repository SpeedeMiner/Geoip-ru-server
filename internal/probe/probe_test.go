package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRKNTestFailClosedWhenSkipped(t *testing.T) {
	dir := t.TempDir()
	rep := filepath.Join(dir, "rkn.json")
	if err := RunRKNTest(context.Background(), nil, "", rep); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(rep)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["status"] != "SKIPPED" || doc["observation"] != nil || doc["routing_verdict"] != "UNKNOWN" {
		t.Fatalf("unexpected report: %v", doc)
	}
}

func TestCheburcheckOptInAndStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	rep := filepath.Join(dir, "cheb.json")
	t.Setenv("V42_CHEBURCHECK_LIST_OPT_IN", "false")
	if err := RunCheburcheck(context.Background(), srv.Client(), "target-1", false, rep); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(rep)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["status"] != "SKIPPED" {
		t.Fatalf("expected SKIPPED, got %v", doc["status"])
	}
}

func TestExternalAndGlobalpingSkipUnknownTargets(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		fn   func(string) error
	}{
		{"external", func(p string) error { return RunExternalSources(context.Background(), nil, "unknown", p) }},
		{"globalping", func(p string) error { return RunGlobalping(context.Background(), nil, "unknown", p) }},
	} {
		p := filepath.Join(dir, tc.name+".json")
		if err := tc.fn(p); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["status"] != "SKIPPED" || doc["routing_verdict"] != "UNKNOWN" {
			t.Fatalf("%s: unexpected report %v", tc.name, doc)
		}
	}
}

func TestVPNGatePrepareAndMarkFailure(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	rep := filepath.Join(dir, "res.json")

	t.Setenv("V41_RELEASE_COMMIT", strings.Repeat("a", 40))
	t.Setenv("V41_MANIFEST_SHA256", strings.Repeat("b", 64))
	t.Setenv("V41_TARGETS_JSON", `["1.1.1.1"]`)
	if err := RunVPNGatePrepare(work, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(work, "measure.json")); err != nil {
		t.Fatal("expected measure.json")
	}
	if err := MarkVPNFailure(rep); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rep)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if doc["status"] != "UNKNOWN" || doc["reason"] != "NAMESPACE_OR_WATCHDOG_FAILED" {
		t.Fatalf("unexpected failure doc: %v", doc)
	}
}

func TestVPNGateRejectsPrivateIP(t *testing.T) {
	dir := t.TempDir()
	rep := filepath.Join(dir, "res.json")
	t.Setenv("V41_RELEASE_COMMIT", strings.Repeat("a", 40))
	t.Setenv("V41_MANIFEST_SHA256", strings.Repeat("b", 64))
	t.Setenv("V41_TARGETS_JSON", `["10.0.0.1"]`)
	if err := RunVPNGatePrepare(filepath.Join(dir, "work"), rep); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rep)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if doc["status"] != "REJECTED" {
		t.Fatalf("expected REJECTED, got %v", doc["status"])
	}
}
