package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditFetcherBoundedTransientRetries(t *testing.T) {
	t.Run("retries 503 and recovers", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := atomic.AddInt32(&calls, 1)
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","data":{"ok":true}}`))
		}))
		defer srv.Close()

		fetch := AuditFetcherWithRetry(context.Background(), srv.Client(), 3, time.Millisecond)
		doc, err := fetch(srv.URL)
		if err != nil {
			t.Fatalf("expected recovery after transient 503, got err=%v", err)
		}
		if doc["status"] != "ok" || atomic.LoadInt32(&calls) != 3 {
			t.Fatalf("unexpected doc=%v calls=%d", doc, atomic.LoadInt32(&calls))
		}
	})

	t.Run("does not retry permanent 404", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		fetch := AuditFetcherWithRetry(context.Background(), srv.Client(), 3, time.Millisecond)
		if _, err := fetch(srv.URL); err == nil {
			t.Fatal("expected error on 404")
		}
		if got := atomic.LoadInt32(&calls); got != 1 {
			t.Fatalf("expected 1 attempt on 404, got %d", got)
		}
	})
}

func TestResearchTransientRetryBoundsAndReset(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "research.json")

	state := map[string]any{
		"schema":               researchStateSchema,
		"state_version":        0,
		"research_cursor":      0,
		"research_cursor_meta": map[string]any{},
		"admission_batches":    map[string]any{},
		"candidates": map[string]any{
			"64555": map[string]any{
				"asn":                   uint32(64555),
				"lifecycle_status":      "NEW",
				"first_seen_at":         now.Add(-time.Hour).Format(time.RFC3339Nano),
				"transient_retry_count": 0,
			},
		},
	}

	failFetch := func(string) (map[string]any, error) {
		return nil, fmt.Errorf("upstream timeout")
	}

	for attempt := 1; attempt <= MaxTransientResearchRetries; attempt++ {
		if _, err := runPersistentASNResearch(context.Background(), statePath, state, failFetch, 1, map[uint32]bool{}, map[uint32]bool{}, researchCoverageMasks{}, now); err != nil {
			t.Fatalf("attempt %d failed: %v", attempt, err)
		}
		entry := state["candidates"].(map[string]any)["64555"].(map[string]any)
		if got, _ := researchCounter(entry["transient_retry_count"]); got != attempt {
			t.Fatalf("attempt %d: transient_retry_count = %d, want %d", attempt, got, attempt)
		}
		wantExhausted := attempt >= MaxTransientResearchRetries
		if got, _ := entry["retry_exhausted"].(bool); got != wantExhausted {
			t.Fatalf("attempt %d: retry_exhausted = %v, want %v", attempt, got, wantExhausted)
		}
		// Make candidate due again for the next iteration in the test.
		entry["next_recheck_at"] = now.Add(-time.Minute).Format(time.RFC3339Nano)
	}

	// Recovery resets transient_retry_count and clears retry_exhausted.
	okFetch := func(endpoint string) (map[string]any, error) {
		switch {
		case len(endpoint) > 0 && (containsStr(endpoint, "as-overview")):
			return map[string]any{"status": "ok", "data": map[string]any{"resource": "AS64555", "holder": "Example RU", "announced": true, "country": "RU"}}, nil
		case containsStr(endpoint, "announced-prefixes"):
			return map[string]any{"status": "ok", "data": map[string]any{"resource": "AS64555", "prefixes": []any{map[string]any{"prefix": "198.51.100.0/24"}}}}, nil
		case containsStr(endpoint, "rir-stats-country"):
			return map[string]any{"status": "ok", "data": map[string]any{"resource": "AS64555", "located_resources": []any{map[string]any{"location": "RU"}}}}, nil
		case containsStr(endpoint, "rdap.db.ripe.net"):
			return map[string]any{"startAutnum": json.Number("64555"), "endAutnum": json.Number("64555"), "name": "EXAMPLE-RU", "country": "RU"}, nil
		default:
			return nil, fmt.Errorf("not needed")
		}
	}
	if _, err := runPersistentASNResearch(context.Background(), statePath, state, okFetch, 1, map[uint32]bool{}, map[uint32]bool{}, researchCoverageMasks{}, now); err != nil {
		t.Fatalf("recovery research failed: %v", err)
	}
	entry := state["candidates"].(map[string]any)["64555"].(map[string]any)
	if got, _ := researchCounter(entry["transient_retry_count"]); got != 0 {
		t.Fatalf("expected transient_retry_count reset to 0 after recovery, got %d", got)
	}
	if _, exists := entry["retry_exhausted"]; exists {
		t.Fatalf("expected retry_exhausted cleared after recovery, got %v", entry["retry_exhausted"])
	}
}

func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestDueRecheckAutoClosesRemovedGlobalGuardASN(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// AS64501 is in registry; AS64599 (the finding's ASN) has already been removed.
	if err := os.WriteFile(filepath.Join(dataDir, "geoip_RU_company_asns.tsv"), []byte("AS64501\tCorp\tCorp LLC\thttps://example.org/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"), []byte("ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64501\tCORE_CORPORATE\tCorp\tnote\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v42-verified-service-overlay.tsv"), []byte("asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS200449\tQrator Labs\tCZ\tfixture\t2026-12-06\thttps://rdap.db.ripe.net/autnum/200449\t-\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte("ASN\tPROVIDER\tCATEGORY\tNOTE\nAS64599\tGlobal\tCLOUD\tglobal\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findingsPath := filepath.Join(dir, "findings.json")
	key := "AS64599:GLOBAL_GUARD_OVERLAP"
	if err := writeJSON(findingsPath, map[string]any{
		"schema":        findingsSchema,
		"rules_version": findingsRules,
		"state_version": 1,
		"findings": map[string]any{
			key: map[string]any{
				"key":             key,
				"asn":             64599,
				"subject":         "AS64599",
				"type":            "GLOBAL_GUARD_OVERLAP",
				"status":          "POLICY_VIOLATION",
				"fingerprint":     "0123456789abcdef",
				"first_seen":      now.Add(-48 * time.Hour).Format(time.RFC3339),
				"last_seen":       now.Add(-24 * time.Hour).Format(time.RFC3339),
				"last_researched": now.Add(-24 * time.Hour).Format(time.RFC3339),
				"next_recheck":    now.Add(-time.Hour).Format(time.RFC3339),
				"attempts":        1,
			},
		},
		"corrective_actions": map[string]any{
			key: map[string]any{"key": key, "status": "OPEN"},
		},
		"incidents": []any{},
	}); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "due_recheck.json")
	if err := runASNDueRecheck(ASNAuditOptions{
		FindingsStatePath: findingsPath,
		DataDir:           dataDir,
		OutPath:           outPath,
		Now:               func() time.Time { return now },
	}); err != nil {
		t.Fatalf("runASNDueRecheck failed: %v", err)
	}

	updated, err := loadFindingsProgress(findingsPath)
	if err != nil {
		t.Fatal(err)
	}
	f := updated["findings"].(map[string]any)[key].(map[string]any)
	if f["status"] != "RESOLVED" || f["sub_status"] != "REMOVED_FROM_COMPANY_REGISTRY" || f["recommended_action"] != "NONE" {
		t.Fatalf("expected finding auto-closed as RESOLVED/REMOVED_FROM_COMPANY_REGISTRY, got %+v", f)
	}
}
