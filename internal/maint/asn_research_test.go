package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestASNResearchCollection(t *testing.T) {
	for _, tc := range []struct {
		name, pdbName, pdbSite, missing, expectedOwner, expectedGeo string
		pdbASN                                                      int
		mandatory                                                   bool
	}{
		{"corroborated", "Example Bank", "https://example.ru", "", "CORROBORATED", "CORROBORATED", 64512, false},
		{"same-lineage", "", "", "peeringdb", "UNKNOWN", "UNKNOWN", 64512, false},
		{"wrong-asn", "Example Bank", "https://example.ru", "", "UNKNOWN", "UNKNOWN", 64513, false},
		{"conflict", "Other Bank", "https://example.kz", "", "CONFLICT", "CONFLICT", 64512, false},
		{"mandatory-missing", "Example Bank", "https://example.ru", "announced-prefixes", "CORROBORATED", "CORROBORATED", 64512, true},
		{"wrong-ripe-resource", "Example Bank", "https://example.ru", "wrong-resource", "CORROBORATED", "CORROBORATED", 64512, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			fetch := func(endpoint string) (map[string]any, error) {
				calls++
				u, err := url.Parse(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				attr := func(key, value string) map[string]any { return map[string]any{"key": key, "value": value} }
				resource := u.Query().Get("resource")
				ripe := func(data map[string]any) map[string]any {
					data["resource"] = resource
					return map[string]any{"status": "ok", "data": data}
				}
				switch {
				case strings.Contains(endpoint, "/as-overview/"):
					if tc.missing == "wrong-resource" {
						resource = "AS64513"
					}
					return ripe(map[string]any{"holder": "Example Bank", "country": "RU", "announced": true}), nil
				case strings.Contains(endpoint, "/announced-prefixes/"):
					if tc.missing == "announced-prefixes" {
						return nil, fmt.Errorf("offline")
					}
					return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "192.0.2.0/24"}, map[string]any{"prefix": "2001:db8::/48"}}}), nil
				case strings.Contains(endpoint, "/rir-stats-country/"):
					return ripe(map[string]any{"located_resources": []any{map[string]any{"location": "RU"}}}), nil
				case u.Host == "rdap.db.ripe.net":
					return map[string]any{"startAutnum": json.Number("64512"), "endAutnum": json.Number("64512"), "country": "RU", "entities": []any{map[string]any{"handle": "ORG-EXAMPLE-RIPE", "vcardArray": []any{"vcard", []any{[]any{"fn", map[string]any{}, "text", "Example Bank"}, []any{"adr", map[string]any{"label": "Moscow, Russian Federation"}, "text", ""}}}}}}, nil
				case strings.Contains(endpoint, "/whois/"):
					switch resource {
					case "AS64512":
						return ripe(map[string]any{"records": []any{[]any{attr("aut-num", resource), attr("org", "ORG-EXAMPLE-RIPE"), attr("country", "RU")}}}), nil
					case "ORG-EXAMPLE-RIPE":
						return ripe(map[string]any{"records": []any{[]any{attr("organisation", resource), attr("org-name", "Example Bank"), attr("country", "RU")}}}), nil
					case "192.0.2.0/24":
						return ripe(map[string]any{"records": []any{[]any{attr("inetnum", "192.0.2.0 - 192.0.2.255"), attr("country", "RU")}, []any{attr("person", "Unrelated"), attr("country", "US")}}}), nil
					}
				case u.Host == "www.peeringdb.com":
					if tc.missing == "peeringdb" {
						return nil, fmt.Errorf("404")
					}
					return map[string]any{"data": []any{map[string]any{"asn": json.Number(fmt.Sprint(tc.pdbASN)), "name": tc.pdbName, "website": tc.pdbSite, "info_type": "Enterprise"}}}, nil
				case strings.Contains(endpoint, "/rpki-validation/"):
					return ripe(map[string]any{"prefix": u.Query().Get("prefix"), "status": "valid"}), nil
				}
				t.Fatalf("unexpected request %s", endpoint)
				return nil, nil
			}
			e := researchASN(context.Background(), 64512, fetch)
			summary := e["source_independence"].(map[string]any)
			if summary["ownership"].(map[string]any)["status"] != tc.expectedOwner || summary["regional"].(map[string]any)["status"] != tc.expectedGeo || (len(e["mandatory_source_errors"].([]string)) > 0) != tc.mandatory {
				t.Fatalf("unexpected evidence: %+v", e)
			}
			if calls > 9 {
				t.Fatalf("unbounded collection: %d", calls)
			}
			if tc.name == "same-lineage" && summary["ownership"].(map[string]any)["effective_independent_count"] != 1 {
				t.Fatalf("RIPE data counted twice: %+v", summary)
			}
		})
	}
}

func TestASNResearchBoundaries(t *testing.T) {
	for _, tc := range []struct {
		key, value, prefix string
		want               bool
	}{{"inetnum", "192.0.2.0 - 192.0.2.255", "192.0.2.0/24", true}, {"inetnum", "192.0.2.0 - 192.0.2.127", "192.0.2.0/24", false}, {"inet6num", "2001:db8::/32", "2001:db8:1::/48", true}, {"inet6num", "2001:db8::/48", "2001:db8:1::/48", false}, {"person", "192.0.2.0/24", "192.0.2.0/24", false}} {
		if researchPrefixWHOIS(tc.key, tc.value, tc.prefix) != tc.want {
			t.Fatalf("wrong binding: %+v", tc)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := researchASN(ctx, 64512, func(string) (map[string]any, error) { t.Fatal("request after deadline"); return nil, nil })
	if len(e["sources"].([]string)) != 0 || len(e["mandatory_source_errors"].([]string)) == 0 {
		t.Fatalf("invalid canceled result: %+v", e)
	}
}

func TestASNResearchBoundedPage(t *testing.T) {
	candidates := []map[string]any{{"asn": uint32(64512), "automatic_admission": false, "evidence_status": "INSUFFICIENT"}, {"asn": uint32(64513), "automatic_admission": false, "evidence_status": "INSUFFICIENT"}}
	calls := 0
	r := buildASNResearch(context.Background(), map[string]any{"candidates": candidates}, func(string) (map[string]any, error) { calls++; return nil, fmt.Errorf("offline") }, 1)
	if r["status"] != "PARTIAL_LIMIT" || r["collected"] != 1 || r["mandatory_source_unavailable"] != 1 || calls != 6 || candidates[0]["research_evidence"] == nil || candidates[1]["research_evidence"] != nil || candidates[0]["automatic_admission"] != false || candidates[0]["evidence_status"] != "INSUFFICIENT" {
		t.Fatalf("unexpected bounded page: %+v, calls=%d", r, calls)
	}
}
