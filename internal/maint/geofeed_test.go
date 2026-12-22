package maint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type geofeedRoundTripper func(*http.Request) (*http.Response, error)

func (f geofeedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func geofeedTestResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestGeofeedParse(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}
	feed := "# operator feed\r\n\r\n8.8.8.0/25,ru,RU-MOW,\"Moscow, City\", # note\r\n" +
		"8.8.8.128/25,NL,,,\n8.8.8.128/25,nl,,,\n8.8.9.0/24,US,,,\n" +
		"2001:db8::/32,BY,,,\n2001:db9::/32,DE,,,\n8.8.8.1, KZ ,,,\n8.8.8.2,,,,\n"
	client := &http.Client{Transport: geofeedRoundTripper(func(*http.Request) (*http.Response, error) {
		return geofeedTestResponse(200, feed), nil
	})}
	got, err := fetchAndParseGeofeed(context.Background(), client, "https://8.8.8.8/feed", prefixes)
	if err != nil || !slices.Equal(got.countries, []string{"BY", "KZ", "NL", "RU"}) || got.regionalPrefixes != 3 || got.foreignPrefixes != 1 || !slices.Equal(got.foreignExamples, []geofeedForeignPrefix{{"8.8.8.128/25", "NL"}}) {
		t.Fatalf("summary %+v, error %v", got, err)
	}
}

func TestGeofeedLimitsAndSecurity(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	for _, raw := range []string{"http://8.8.8.8/feed", "https://127.0.0.1/feed", "https://10.0.0.1/feed", "https://[::1]/feed", "https://[::ffff:127.0.0.1]/feed", "https://169.254.169.254/", "https://100.64.0.1/", "https://localhost/", "https://user@8.8.8.8/"} {
		t.Run(raw, func(t *testing.T) {
			client := &http.Client{Transport: geofeedRoundTripper(func(*http.Request) (*http.Response, error) {
				t.Fatal("request to forbidden URL")
				return nil, nil
			})}
			if _, err := fetchAndParseGeofeed(context.Background(), client, raw, prefixes); err == nil {
				t.Fatal("expected URL rejection")
			}
		})
	}
	for _, size := range []int{geofeedMaxBytes, geofeedMaxBytes + 1} {
		client := &http.Client{Transport: geofeedRoundTripper(func(*http.Request) (*http.Response, error) {
			return geofeedTestResponse(200, "#"+strings.Repeat("x", size-1)), nil
		})}
		_, err := fetchAndParseGeofeed(context.Background(), client, "https://8.8.8.8/", prefixes)
		if (err != nil) != (size > geofeedMaxBytes) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
	for _, location := range []string{"http://8.8.8.8/next", "https://127.0.0.1/next"} {
		calls := 0
		client := &http.Client{Transport: geofeedRoundTripper(func(*http.Request) (*http.Response, error) {
			calls++
			resp := geofeedTestResponse(http.StatusFound, "")
			resp.Header.Set("Location", location)
			return resp, nil
		})}
		_, err := fetchAndParseGeofeed(context.Background(), client, "https://8.8.8.8/", prefixes)
		if err == nil || calls != 1 {
			t.Fatalf("redirect %s: calls %d, error %v", location, calls, err)
		}
	}
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "::1", "fc00::1", "2001:db8::1", "::ffff:192.168.1.1"} {
		if geofeedPublicAddr(netip.MustParseAddr(addr)) {
			t.Fatalf("accepted non-public address %s", addr)
		}
	}
	if !geofeedPublicAddr(netip.MustParseAddr("8.8.8.8")) || !geofeedPublicAddr(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("rejected public address")
	}
}

func TestResearchGeofeedAdvisory(t *testing.T) {
	for _, tc := range []struct {
		name, feed, rir       string
		urls                  int
		wantSignal, wantError bool
		foreign               []geofeedForeignPrefix
	}{
		{"agrees", "8.8.8.0/24,RU,,,\n", "RU", 1, true, false, nil},
		{"mixed", "8.8.8.0/25,RU,,,\n8.8.8.128/25,NL,,,\n", "RU", 1, false, false, []geofeedForeignPrefix{{"8.8.8.128/25", "NL"}}},
		{"rir conflict", "8.8.8.0/24,BY,,,\n", "RU", 1, false, false, nil},
		{"offline", "", "RU", 1, false, true, nil},
		{"too many", "8.8.8.0/24,RU,,,\n", "RU", 4, false, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: geofeedRoundTripper(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.feed == "" {
					return nil, errors.New("offline")
				}
				return geofeedTestResponse(200, tc.feed), nil
			})}
			fetch := func(endpoint string) (map[string]any, error) {
				u, err := url.Parse(endpoint)
				if err != nil {
					return nil, err
				}
				resource := u.Query().Get("resource")
				riPE := func(data map[string]any) (map[string]any, error) {
					data["resource"] = resource
					return map[string]any{"status": "ok", "data": data}, nil
				}
				attr := func(k, v string) any { return map[string]any{"key": k, "value": v} }
				switch {
				case strings.Contains(endpoint, "/as-overview/"):
					return riPE(map[string]any{"country": tc.rir, "announced": true})
				case strings.Contains(endpoint, "/announced-prefixes/"):
					return riPE(map[string]any{"prefixes": []any{map[string]any{"prefix": "8.8.8.0/24"}}})
				case strings.Contains(endpoint, "/rir-stats-country/"):
					return riPE(map[string]any{"located_resources": []any{map[string]any{"location": tc.rir}}})
				case u.Host == "rdap.db.ripe.net":
					return map[string]any{"startAutnum": json.Number("64512"), "endAutnum": json.Number("64512")}, nil
				case strings.Contains(endpoint, "/whois/") && resource == "8.8.8.0/24":
					attrs := []any{attr("inetnum", resource)}
					for i := range tc.urls {
						attrs = append(attrs, attr("geofeed", fmt.Sprintf("https://8.8.8.8/%d", i)))
					}
					return riPE(map[string]any{"records": []any{attrs}})
				}
				return nil, errors.New("offline")
			}
			e := researchASNWithGeofeedClient(context.Background(), 64512, fetch, client)
			if calls != min(tc.urls, geofeedMaxURLs) || (len(e["mandatory_source_errors"].([]string)) != 0) {
				t.Fatalf("calls %d, evidence %+v", calls, e)
			}
			signal := false
			for _, row := range e["country_signals"].([]map[string]string) {
				signal = signal || row["source"] == "operator:geofeed" && row["source_family"] == "OPERATOR_GEOFEED"
			}
			if signal != tc.wantSignal || !slices.Equal(e["geofeed_foreign_prefixes"].([]geofeedForeignPrefix), tc.foreign) {
				t.Fatalf("signal %v, evidence %+v", signal, e)
			}
			hasFeedError := slices.ContainsFunc(e["errors"].([]string), func(s string) bool { return strings.HasPrefix(s, "operator:geofeed") })
			if hasFeedError != tc.wantError {
				t.Fatalf("errors %+v", e["errors"])
			}
			if evaluateResearchCandidate(e, nil, nil)["automatic_admission"] != false {
				t.Fatal("automatic admission enabled")
			}
		})
	}
}

func TestGeofeedAdmissionRequiresRIR(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	entry := planningCandidate(64512, now, "Example Bank", []string{"192.0.2.0/24"}, []string{})
	entry["coverage"] = map[string]any{"coverage_status": "EXACT", "uncovered_v4_ips": "256", "uncovered_v6_ips": "0", "announced_v4_ips": "256"}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "" {
		t.Fatalf("baseline rejected: %s", reason)
	}
	decision := entry["decision_record"].(map[string]any)
	signals := decision["country_signals"].([]map[string]string)
	signals[1] = map[string]string{"source": "operator:geofeed", "issuer": "OPERATOR", "dataset": "GEOFEED", "upstream_lineage": "OPERATOR_GEOFEED", "source_family": "OPERATOR_GEOFEED", "target": "AS64512", "object_id": "AS64512", "observed_at": now.Format(time.RFC3339Nano), "claim_type": "REGIONAL_AFFILIATION", "value": "RU"}
	decision["sources"] = append(decision["sources"].([]string), "operator:geofeed")
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "" {
		t.Fatalf("RIR and geofeed rejected: %s", reason)
	}
	signals[0] = map[string]string{"source": "peeringdb:website", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": "AS64512", "object_id": "AS64512", "observed_at": now.Format(time.RFC3339Nano), "claim_type": "REGIONAL_AFFILIATION", "value": "RU"}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "geofeed_requires_rir_regional_evidence" {
		t.Fatalf("geofeed qualified without RIR: %s", reason)
	}
}

func TestGeofeedResearchPersistence(t *testing.T) {
	entry := map[string]any{"research_evidence": map[string]any{"registration_country": "RU", "geofeed_foreign_prefixes": []any{map[string]any{"prefix": "192.0.2.0/24", "country": "NL"}}, "other": "kept"}}
	previous := entry["research_evidence"].(map[string]any)
	evidence := map[string]any{"geofeed_complete": false, "geofeed_foreign_prefixes": []geofeedForeignPrefix{}, "registration_country": "UNKNOWN"}
	mergeResearchGeofeed(previous, evidence)
	persistResearchGeofeed(entry, evidence)
	if len(entry["research_evidence"].(map[string]any)["geofeed_foreign_prefixes"].([]geofeedForeignPrefix)) != 1 || previous["registration_country"] != "RU" {
		t.Fatal(entry)
	}
	evidence = map[string]any{"geofeed_complete": true, "geofeed_foreign_prefixes": []geofeedForeignPrefix{}}
	mergeResearchGeofeed(previous, evidence)
	persistResearchGeofeed(entry, evidence)
	if _, ok := previous["geofeed_foreign_prefixes"]; ok || previous["other"] != "kept" {
		t.Fatal(entry)
	}
}
