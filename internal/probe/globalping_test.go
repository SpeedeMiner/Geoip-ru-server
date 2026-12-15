package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type probeTransport func(*http.Request) (*http.Response, error)

func (f probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

const gpTargetFixture = `[{"id":"target","ip":"1.1.1.1","prefix":"1.1.1.0/24","domain":"example.com","port":443}]`

func TestGlobalpingTCPObservations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
	}{
		{"observed", "OBSERVED"},
		{"bad endpoint", "UNKNOWN"},
		{"incomplete vantage", "UNKNOWN"},
		{"rate limit", "UNKNOWN"},
		{"bad inventory", "UNKNOWN"},
		{"no approved target", "SKIPPED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := probeTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				code := 200
				var body string
				switch req.URL.Path {
				case "/v1/probes":
					body = `[{"location":{"country":"RU","asn":10,"network":"A"},"tags":["eyeball-network"]},{"location":{"country":"RU","asn":20,"network":"B"},"tags":["eyeball-network"]},{"location":{"country":"DE","asn":30,"network":"C"}}]`
					if tc.name == "rate limit" {
						code = 429
					}
				case "/v1/measurements":
					code = 202
					var payload map[string]any
					if req.Method != "POST" || json.NewDecoder(req.Body).Decode(&payload) != nil || payload["target"] != "1.1.1.1" || payload["type"] != "ping" {
						t.Fatal("invalid request")
					}
					if len(payload["locations"].([]any)) != 3 {
						t.Fatal("unexpected probe count")
					}
					body = `{"id":"fixture","probesCount":3}`
				case "/v1/measurements/fixture":
					stamp := time.Now().UTC().Format(time.RFC3339Nano)
					rows := []string{}
					for i, cc := range []string{"RU", "RU", "DE"} {
						ip := "1.1.1.1"
						if tc.name == "bad endpoint" && i == 0 {
							ip = "1.1.1.2"
						}
						if tc.name == "incomplete vantage" && i == 2 {
							break
						}
						rows = append(rows, fmt.Sprintf(`{"probe":{"country":%q,"asn":%d,"network":%q,"tags":["eyeball-network"]},"result":{"status":"finished","resolvedAddress":%q,"resolvedHostname":"","rawOutput":"","stats":{"total":1,"rcv":1,"drop":0,"loss":0,"min":1,"avg":1,"max":1},"timings":[{"rtt":1}]}}`, cc, (i+1)*10, string(rune('A'+i)), ip))
					}
					body = fmt.Sprintf(`{"id":"fixture","type":"ping","target":"1.1.1.1","status":"finished","createdAt":%q,"updatedAt":%q,"measurementOptions":{"protocol":"TCP","port":443,"packets":1},"probesCount":%d,"results":[%s]}`, stamp, stamp, len(rows), strings.Join(rows, ","))
				default:
					t.Fatalf("unexpected request: %s", req.URL)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})
			raw, id := gpTargetFixture, "target"
			if tc.name == "bad inventory" {
				raw = strings.Replace(raw, `"port":443`, `"port":443,"port":443`, 1)
			}
			if tc.name == "no approved target" {
				id = "missing"
			}
			rep := collectGlobalping(context.Background(), &http.Client{Transport: transport}, raw, "", id, func(context.Context) error { return nil })
			if rep["status"] != tc.status || rep["routing_verdict"] != "UNKNOWN" || rep["attested"] != false {
				t.Fatalf("unexpected report: %v", rep)
			}
			if (tc.name == "bad inventory" || tc.name == "no approved target") && calls != 0 {
				t.Fatal("request made without approved exact target")
			}
			if tc.status == "OBSERVED" && len(rep["observations"].([]map[string]any)) != 3 {
				t.Fatal("missing observations")
			}
		})
	}
}

func TestExactTargetInventoryRejectsSpecialSpace(t *testing.T) {
	for _, raw := range []string{
		`[{"id":"target","ip":"192.0.2.1","prefix":"192.0.2.0/24"}]`,
		`[{"id":"target","ip":"1.1.1.1","prefix":"0.0.0.0/0"}]`,
		`[{"id":"target","ip":"1.1.1.1","prefix":"1.1.1.0/24","port":80}]`,
		`[{"id":"target","ip":"1.1.1.1","prefix":"1.1.1.0/24","port":443.0}]`,
	} {
		if _, err := exactTargets(raw); err == nil {
			t.Fatalf("accepted invalid target: %s", raw)
		}
	}
}
