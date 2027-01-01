package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type auditRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f auditRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func ixpTestResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func ixpTestClient(t *testing.T, handle func(*http.Request) (int, any)) *http.Client {
	t.Helper()
	return &http.Client{Transport: auditRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		status, data := handle(req)
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return ixpTestResponse(status, string(raw)), nil
	})}
}

func TestPeeringDBIXPDiscoveryFiltersAndCooldown(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	state := map[string]any{"candidates": map[string]any{}}
	requests, waits, rirCalls := 0, 0, 0
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		requests++
		if req.URL.Host != "www.peeringdb.com" || req.URL.Path != "/api/netixlan" {
			t.Fatalf("unexpected request %s", req.URL)
		}
		rows := []map[string]any{}
		if req.URL.Query().Get("ix_id") == "100" {
			for asn := 1001; asn <= 1040; asn++ {
				rows = append(rows, map[string]any{"asn": asn, "ix_id": 100, "name": "MSK-IX Moscow: Network", "status": "ok", "operational": true})
			}
			rows = append(rows, map[string]any{"asn": 999, "ix_id": 100, "name": "Unrelated IX: Network", "status": "ok"})
		}
		return 200, map[string]any{"data": rows}
	})
	fetch := func(endpoint string) (map[string]any, error) {
		rirCalls++
		u, _ := url.Parse(endpoint)
		resource := u.Query().Get("resource")
		n, _ := strconv.Atoi(strings.TrimPrefix(resource, "AS"))
		country := "NL"
		switch n {
		case 1004:
			country = "RU"
		case 1005:
			country = "BY"
		case 1006:
			country = "KZ"
		case 1007:
			country = ""
		}
		rows := []any{}
		if country != "" {
			rows = append(rows, map[string]any{"resource": strconv.Itoa(n), "location": country})
		}
		return map[string]any{"status": "ok", "data": map[string]any{"located_resources": rows, "parameters": map[string]any{"query_resource": strconv.Itoa(n)}}}, nil
	}
	wait := func(_ context.Context, d time.Duration) error {
		waits++
		if d < time.Second || d > 2*time.Second {
			t.Fatalf("invalid interval %v", d)
		}
		return nil
	}
	// Known includes the corporate and overlay registries.
	report := discoverPeeringDBIXP(context.Background(), state, map[uint32]bool{1001: true, 1003: true}, map[uint32]bool{1002: true}, client, fetch, now, wait)
	entries := state["candidates"].(map[string]any)
	if report["status"] != "COLLECTED" || len(entries) != 25 || requests != len(peeringDBIXPs) || waits != requests-1 || rirCalls != 29 {
		t.Fatalf("report=%+v entries=%d requests=%d waits=%d rir=%d", report, len(entries), requests, waits, rirCalls)
	}
	for _, key := range []string{"999", "1001", "1002", "1003", "1004", "1005", "1006", "1007"} {
		if entries[key] != nil {
			t.Fatalf("excluded ASN %s was enqueued", key)
		}
	}
	entry := entries["1008"].(map[string]any)
	if entry["discovery_source"] != "peeringdb:ixp:MSK-IX" || entry["discovery_reason"] != "PeeringDB member at MSK-IX (non-RIR-RU/BY/KZ ASN)" || entry["automatic_admission"] != false {
		t.Fatalf("bad discovery record: %+v", entry)
	}
	before := requests
	report = discoverPeeringDBIXP(context.Background(), state, nil, nil, client, fetch, now.Add(7*24*time.Hour-time.Second), wait)
	if report["status"] != "COOLDOWN" || requests != before {
		t.Fatalf("cooldown: %+v", report)
	}
	report = discoverPeeringDBIXP(context.Background(), state, map[uint32]bool{1001: true, 1003: true}, map[uint32]bool{1002: true}, client, fetch, now.Add(7*24*time.Hour), wait)
	if report["status"] != "COLLECTED" || requests == before || len(entries) != 33 {
		t.Fatalf("next week: %+v entries=%d", report, len(entries))
	}
}

func TestPeeringDBIXPFiltersTierOneAndAnycastASNs(t *testing.T) {
	state := map[string]any{"candidates": map[string]any{}}
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		rows := []map[string]any{}
		if req.URL.Query().Get("ix_id") == "100" {
			rows = append(rows,
				map[string]any{"asn": 112, "ix_id": 100, "name": "MSK-IX Moscow: Network"},
				map[string]any{"asn": 6939, "ix_id": 100, "name": "MSK-IX Moscow: Network"},
			)
		}
		return 200, map[string]any{"data": rows}
	})
	checks := 0
	report := discoverPeeringDBIXP(context.Background(), state, nil, nil, client, func(string) (map[string]any, error) {
		checks++
		return nil, fmt.Errorf("denylisted ASN must not reach RIR lookup")
	}, time.Now().UTC(), func(context.Context, time.Duration) error { return nil })
	if report["status"] != "COLLECTED" || checks != 0 || len(state["candidates"].(map[string]any)) != 0 {
		t.Fatalf("denylisted members were not filtered: report=%+v checks=%d candidates=%v", report, checks, state["candidates"])
	}
}

func TestPeeringDBIXPUnavailableDoesNotStartCooldown(t *testing.T) {
	for _, status := range []int{429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			state := map[string]any{"candidates": map[string]any{}}
			client := ixpTestClient(t, func(*http.Request) (int, any) {
				return status, map[string]any{"error": "unavailable"}
			})
			report := discoverPeeringDBIXP(context.Background(), state, nil, nil, client, func(string) (map[string]any, error) {
				t.Fatal("unexpected RIR lookup")
				return nil, nil
			}, time.Now().UTC(), func(context.Context, time.Duration) error { return nil })
			if report["status"] != "SOURCE_UNAVAILABLE" || state["peeringdb_ixp_last_run_at"] != nil || !strings.Contains(fmt.Sprint(report["warnings"]), fmt.Sprint(status)) {
				t.Fatalf("report=%+v state=%+v", report, state)
			}
		})
	}
}

func TestPeeringDBIXPRIRValidation(t *testing.T) {
	for _, tc := range []struct {
		resource  string
		wantError bool
	}{{"64512", false}, {"AS64512", false}, {"64513", true}, {"", true}} {
		_, err := peeringDBIXPRIRCountry(64512, func(string) (map[string]any, error) {
			return map[string]any{"status": "ok", "data": map[string]any{"located_resources": []any{
				map[string]any{"resource": tc.resource, "location": "NL"},
			}}}, nil
		})
		if (err != nil) != tc.wantError {
			t.Errorf("resource=%q err=%v", tc.resource, err)
		}
	}
}

func TestPeeringDBIXPPageAndNameValidation(t *testing.T) {
	pageCalls := 0
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		ix, _ := strconv.Atoi(req.URL.Query().Get("ix_id"))
		rows := []map[string]any{}
		if ix == 100 {
			pageCalls++
			if req.URL.Query().Get("skip") == "0" {
				for i := 0; i < peeringDBIXPPageSize; i++ {
					rows = append(rows, map[string]any{"asn": 1000 + i, "ix_id": 100, "name": "MSK-IX Moscow: Network"})
				}
			} else {
				rows = append(rows, map[string]any{"asn": 3000, "ix_id": 100, "name": "MSK-IX Moscow: Network"})
				rows = append(rows, map[string]any{"asn": 3001, "ix_id": 100, "name": "Other IX: Network"})
				rows = append(rows, map[string]any{"asn": 3002, "ix_id": 100, "name": "MSK-IX Moscow: Network", "operational": false})
			}
		}
		return 200, map[string]any{"data": rows}
	})
	members, warnings, err := fetchPeeringDBIXP(context.Background(), client, func(context.Context, time.Duration) error { return nil })
	if err != nil || pageCalls != 2 || len(members) != 251 || members[3000]["MSK-IX"] != true || members[3001] != nil || members[3002] != nil || len(warnings) == 0 {
		t.Fatalf("members=%d pages=%d warnings=%v err=%v", len(members), pageCalls, warnings, err)
	}
}

func TestPeeringDBIXPPartialRIRAndStateMerge(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	state := map[string]any{"candidates": map[string]any{}}
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		rows := []map[string]any{}
		if req.URL.Query().Get("ix_id") == "100" {
			for _, asn := range []int{64512, 64513, 64514} {
				rows = append(rows, map[string]any{"asn": asn, "ix_id": 100, "name": "MSK-IX Moscow: Network"})
			}
		}
		return 200, map[string]any{"data": rows}
	})
	wait := func(context.Context, time.Duration) error { return nil }
	broken := true
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		resource := u.Query().Get("resource")
		if broken && resource == "AS64513" {
			return nil, fmt.Errorf("temporarily unavailable")
		}
		return map[string]any{"status": "ok", "data": map[string]any{"located_resources": []any{map[string]any{"resource": resource, "location": "NL"}}}}, nil
	}
	report := discoverPeeringDBIXP(context.Background(), state, nil, nil, client, fetch, now, wait)
	if report["status"] != "PARTIAL" || state["peeringdb_ixp_last_run_at"] != nil || len(state["candidates"].(map[string]any)) != 1 {
		t.Fatalf("partial: %+v state=%+v", report, state)
	}
	broken = false
	report = discoverPeeringDBIXP(context.Background(), state, nil, nil, client, fetch, now.Add(time.Hour), wait)
	if report["status"] != "COLLECTED" || len(state["candidates"].(map[string]any)) != 3 {
		t.Fatalf("retry: %+v state=%+v", report, state)
	}
	remote := map[string]any{"schema": researchStateSchema, "state_version": 2, "updated_at": now.Add(2 * time.Hour).Format(time.RFC3339), "candidates": map[string]any{}}
	merged := MergeResearchStates(remote, state, nil)
	if merged["peeringdb_ixp_last_run_at"] != state["peeringdb_ixp_last_run_at"] || merged["peeringdb_ixp_cursor_asn"] != state["peeringdb_ixp_cursor_asn"] || len(merged["candidates"].(map[string]any)) != 3 {
		t.Fatalf("lost IXP checkpoint: %+v", merged)
	}
}

func TestDiscoverPeeringDBRussianIXPIncludesRegionalAndDeduplicates(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	state := map[string]any{"candidates": map[string]any{}}
	client := ixpTestClient(t, func(req *http.Request) (int, any) {
		rows := []map[string]any{}
		if req.URL.Query().Get("ix_id") == "100" {
			rows = append(rows,
				map[string]any{"asn": 64530, "ix_id": 100, "name": "MSK-IX Moscow: ForeignRU", "status": "ok", "operational": true},
				map[string]any{"asn": 64531, "ix_id": 100, "name": "MSK-IX Moscow: RegionalRU", "status": "ok", "operational": true},
				map[string]any{"asn": 64532, "ix_id": 100, "name": "MSK-IX Moscow: RegionalKZ", "status": "ok", "operational": true},
			)
		}
		return 200, map[string]any{"data": rows}
	})
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		res := u.Query().Get("resource")
		country := "RU"
		switch res {
		case "AS64530":
			country = "NL"
		case "AS64532":
			country = "KZ"
		}
		return map[string]any{"status": "ok", "data": map[string]any{
			"located_resources": []any{map[string]any{"resource": res, "location": country}},
			"parameters":        map[string]any{"query_resource": res},
		}}, nil
	}
	wait := func(context.Context, time.Duration) error { return nil }

	report := discoverPeeringDBRussianIXP(context.Background(), state, nil, nil, client, fetch, now, wait)
	if report["status"] != "COLLECTED" || report["automatic_admission"] != false {
		t.Fatalf("unexpected report: %+v", report)
	}
	entries := state["candidates"].(map[string]any)
	if len(entries) != 3 {
		t.Fatalf("expected 3 IXP candidates (foreign + RU + KZ), got %+v", entries)
	}
	foreign := entries["64530"].(map[string]any)
	if foreign["discovery_source"] != "peeringdb:ixp:MSK-IX" || !containsString(researchStrings(foreign["priority_categories"]), PriorityForeignRegisteredRU) || fmt.Sprint(foreign["priority_rank"]) != "1" || foreign["automatic_admission"] != false {
		t.Fatalf("unexpected foreign member: %+v", foreign)
	}
	regionalRU := entries["64531"].(map[string]any)
	if regionalRU["discovery_source"] != "peeringdb:ru-ixp-member:MSK-IX" || !containsString(researchStrings(regionalRU["priority_categories"]), PriorityRegionalOperator) || fmt.Sprint(regionalRU["priority_rank"]) != "5" || regionalRU["automatic_admission"] != false {
		t.Fatalf("unexpected regional RU member: %+v", regionalRU)
	}

	// Second run after cooldown must deduplicate regional members already discovered.
	report2 := discoverPeeringDBRussianIXP(context.Background(), state, nil, nil, client, fetch, now.Add(7*24*time.Hour), wait)
	if report2["status"] != "COLLECTED" || len(report2["candidates"].([]map[string]any)) != 0 {
		t.Fatalf("expected deduplicated empty rerun, got %+v", report2)
	}
}
