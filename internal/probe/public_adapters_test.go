package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublicAdaptersWithMockResponses(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, status, reason string
	}{
		{"cheb observed", "OBSERVED", "LIST_MATCH_ONLY"},
		{"cheb stale", "UNKNOWN", "SCHEMA_OR_FRESHNESS_ERROR"},
		{"rkn observed", "UNKNOWN", "UNVERIFIED_MEASUREMENT_TIME"},
		{"rkn error", "UNKNOWN", "RATE_LIMIT"},
		{"ooni observed", "OBSERVED", "REPORTED_METADATA_ONLY"},
		{"ooni wrong target", "UNKNOWN", "INCOMPLETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("V42_CHEBURCHECK_LIST_OPT_IN", "yes")
			t.Setenv("V42_APPROVED_CHEBURCHECK_TARGETS", `[{"id":"target","target":"example.com"}]`)
			t.Setenv("V42_RKN_TEST_OPT_IN", "yes")
			t.Setenv("V42_APPROVED_RKN_TEST_TARGETS", `[{"id":"target","domain":"example.com"}]`)
			t.Setenv("V42_OONI_NONCOMMERCIAL", ooniLicense)
			t.Setenv("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS", `[{"id":"target","url":"https://example.com/","networks":[{"country":"RU","asn":123}]}]`)
			client := &http.Client{Transport: probeTransport(func(req *http.Request) (*http.Response, error) {
				code := 200
				var body string
				switch req.URL.Host + req.URL.Path {
				case "cheburcheck.ru/api/v1/status":
					stamp := now.Add(-time.Hour)
					if tc.name == "cheb stale" {
						stamp = now.Add(-49 * time.Hour)
					}
					body = fmt.Sprintf(`{"domain_count":10,"v4_count":1,"version":"1.0","last_update":%q}`, stamp.Format(time.RFC3339Nano))
				case "cheburcheck.ru/api/v1/check":
					if req.URL.Query().Get("target") != "example.com" {
						t.Fatal("incorrect lookup target")
					}
					body = `{"target":"example.com","target_type":"Домен","blocked":true}`
				case "rkn-test.ru/api/check":
					if req.URL.Query().Get("domain") != "example.com" {
						t.Fatal("incorrect domain")
					}
					body = `{"success":true,"domain":"example.com","status":"available","cached":false,"checked_at":"2026-12-15 07:00:00","checks":{"dpi":{"blocked":false,"http_code":200,"response_time":1,"response_size":2},"registry":{"in_registry":false,"source":"rublacklist.net"},"ip":{"blocked":false,"address":"1.1.1.1"}}}`
					if tc.name == "rkn error" {
						code = 429
					}
				case "api.ooni.org/api/v1/measurements":
					if req.URL.Query().Get("input") != "https://example.com/" || req.URL.Query().Get("limit") != "10" {
						t.Fatal("incorrect OONI query")
					}
					input := "https://example.com/"
					if tc.name == "ooni wrong target" {
						input = "https://other.com/"
					}
					body = fmt.Sprintf(`{"metadata":{"limit":10,"offset":0,"next_url":null},"results":[{"measurement_uid":"fixture","probe_cc":"RU","probe_asn":"AS123","input":%q,"test_name":"web_connectivity","measurement_start_time":%q,"failure":false,"anomaly":false,"confirmed":false}]}`, input, now.Add(-time.Hour).Format(time.RFC3339Nano))
				default:
					t.Fatalf("unexpected request %s", req.URL)
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			path := filepath.Join(t.TempDir(), "result.json")
			var err error
			switch {
			case strings.HasPrefix(tc.name, "cheb"):
				err = RunCheburcheck(context.Background(), client, "target", false, path)
			case strings.HasPrefix(tc.name, "rkn"):
				err = RunRKNTest(context.Background(), client, "target", path)
			default:
				err = RunExternalSources(context.Background(), client, "target", path)
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil || doc["status"] != tc.status || doc["reason"] != tc.reason || doc["routing_verdict"] != "UNKNOWN" {
				t.Fatalf("unexpected report %s: %v", raw, err)
			}
		})
	}
}
