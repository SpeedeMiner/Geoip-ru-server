package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestResearchOrganizationLegalNames(t *testing.T) {
	const stamp = "2026-12-19T00:00:00Z"
	for _, tc := range []struct {
		asn                               uint32
		rdap, peering, maintainer, status string
	}{
		{6697, "republican unitary telecommunication enterprise beltelecom", "beltelecom", "", "CORROBORATED"},
		{58172, "freedom telecom operations llp", "freedom telecom as58172", "", "CORROBORATED"},
		{210079, "eurobyte llc", "eurobyte", "mnt-ru-mchost1-1", "CORROBORATED"},
		{60000, "king servers", "hosting solution", "", "CONFLICT"},
		{60001, "example telecom llc", "example hosting ltd", "", "CONFLICT"},
	} {
		t.Run(fmt.Sprint(tc.asn), func(t *testing.T) {
			subject := fmt.Sprintf("AS%d", tc.asn)
			claim := func(source, issuer, dataset, family, object, value string) map[string]string {
				return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": subject, "object_id": object, "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": value}
			}
			claims := []map[string]string{
				claim("rdap:ripe-autnum-org", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORG-EXAMPLE-RIPE", tc.rdap),
				claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", subject, tc.peering),
			}
			if tc.maintainer != "" {
				claims = append(claims, claim("rdap:ripe-autnum-org", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORG-EXAMPLE-RIPE", tc.maintainer))
			}
			e := map[string]any{"asn": tc.asn, "fetched_at": stamp, "sources": []string{"rdap:ripe-autnum", "peeringdb:net"}, "org_name": tc.rdap, "holder": tc.rdap, "ownership_signals": claims}
			owner := revalidateResearchClaims(e, "ownership_signals", "ORGANIZATION_IDENTITY")
			if owner["status"] != tc.status || owner["effective_independent_count"] != 2 {
				t.Fatalf("unexpected ownership: %+v", owner)
			}
			candidate := evaluateResearchCandidate(e, nil, nil)
			if candidate["automatic_admission"] != false {
				t.Fatal("research must remain advisory")
			}
			if tc.status == "CORROBORATED" && candidate["ownership_confidence"] != "HIGH" {
				t.Fatalf("candidate did not match: %+v", candidate)
			}
			if tc.status == "CONFLICT" && candidate["evidence_status"] != "CONFLICTING" {
				t.Fatalf("conflict lost: %+v", candidate)
			}
		})
	}
}

func TestResearchOrganizationIdentityNormalization(t *testing.T) {
	const stamp = "2026-12-19T00:00:00Z"
	for _, tc := range []struct{ name, pdb, status string }{
		{"same", "foo", "CORROBORATED"},
		{"different", "bar", "CONFLICT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := func(source, issuer, dataset, family, value string) map[string]string {
				return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": "AS64512", "object_id": "AS64512", "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": value}
			}
			e := map[string]any{"asn": uint32(64512), "fetched_at": stamp, "sources": []string{"rdap:ripe-autnum", "peeringdb:net"}, "org_name": "JSC Foo LLC", "holder": "Foo", "ownership_signals": []map[string]string{
				claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "jsc foo llc"),
				claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", tc.pdb),
			}}
			owner := revalidateResearchClaims(e, "ownership_signals", "ORGANIZATION_IDENTITY")
			if owner["status"] != tc.status || owner["effective_independent_count"] != 2 {
				t.Fatalf("unexpected claims: %+v", owner)
			}
			if tc.status == "CORROBORATED" && evaluateResearchCandidate(e, nil, nil)["ownership_confidence"] != "HIGH" {
				t.Fatal("normalized organization did not match candidate")
			}
			e["sources"] = []string{"rdap:ripe-autnum"}
			if got := revalidateResearchClaims(e, "ownership_signals", "ORGANIZATION_IDENTITY"); got["status"] != "UNKNOWN" {
				t.Fatalf("single family corroborated: %+v", got)
			}
		})
	}
}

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
					case "2001:db8::/48":
						return ripe(map[string]any{"records": []any{[]any{attr("inet6num", resource), attr("country", "RU")}}}), nil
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
			if calls > 11 {
				t.Fatalf("unbounded collection: %d", calls)
			}
			if tc.name == "same-lineage" && summary["ownership"].(map[string]any)["effective_independent_count"] != 1 {
				t.Fatalf("RIPE data counted twice: %+v", summary)
			}
			if tc.name == "corroborated" {
				path := filepath.Join(t.TempDir(), "progress.json")
				now := time.Now().UTC()
				state, err := loadResearchProgress(path)
				if err != nil {
					t.Fatal(err)
				}
				enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64512)}}, now)
				report, err := runPersistentASNResearch(context.Background(), path, state, fetch, 1, nil, nil, researchCoverageMasks{}, now)
				if err != nil || report["collected"] != 1 {
					t.Fatalf("persistent manual review: %v %v", report, err)
				}
				state, err = loadResearchProgress(path)
				if err != nil {
					t.Fatal(err)
				}
				entry := state["candidates"].(map[string]any)["64512"].(map[string]any)
				if entry["lifecycle_status"] != "MANUAL_REVIEW" || entry["automatic_admission"] != false || entry["next_recheck_at"] != "" {
					t.Fatalf("unexpected saved manual review: %v", entry)
				}
				if q, _ := researchQueue(state, time.Now().UTC()); len(q) != 0 {
					t.Fatalf("fresh manual review prematurely queued: %v", q)
				}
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
	r := buildASNResearch(context.Background(), map[string]any{"candidates": candidates}, func(string) (map[string]any, error) { calls++; return nil, fmt.Errorf("offline") }, 1, nil, nil, researchCoverageMasks{})
	if r["status"] != "PARTIAL_LIMIT" || r["collected"] != 1 || r["mandatory_source_unavailable"] != 1 || calls != 6 || candidates[0]["research_evidence"] == nil || candidates[1]["research_evidence"] != nil || candidates[0]["automatic_admission"] != false || candidates[0]["evidence_status"] != "SOURCE_UNAVAILABLE" {
		t.Fatalf("unexpected bounded page: %+v, calls=%d", r, calls)
	}
}

func TestResearchClassification(t *testing.T) {
	const stamp = "2026-12-15T08:00:00Z"
	for _, tc := range []struct {
		name, org, pdb, country, mode, wantClass, wantStatus string
	}{
		{"corporate", "Example Bank", "Enterprise", "RU", "", "CORE_CORPORATE", "SUFFICIENT"},
		{"generic legal form", "Example LLC", "", "RU", "", "UNKNOWN", "SUFFICIENT"},
		{"global guard", "Example Bank", "Enterprise", "RU", "guard", "GLOBAL_GUARD_REJECT", "SUFFICIENT"},
		{"already admitted", "Example Bank", "Enterprise", "RU", "known", "ALREADY_ADMITTED", "SUFFICIENT"},
		{"foreign", "Example Bank", "Enterprise", "US", "", "FOREIGN_REJECT", "SUFFICIENT"},
		{"conflict", "Example Bank", "Enterprise", "RU", "conflict", "UNKNOWN", "CONFLICTING"},
		{"registration mirrors", "Example Bank", "Enterprise", "RU", "mirror", "UNKNOWN", "INSUFFICIENT"},
		{"forged lineage", "Example Bank", "Enterprise", "RU", "forged", "UNKNOWN", "INSUFFICIENT"},
		{"wrong object", "Example Bank", "Enterprise", "RU", "object", "UNKNOWN", "INSUFFICIENT"},
		{"wrong time", "Example Bank", "Enterprise", "RU", "time", "UNKNOWN", "INSUFFICIENT"},
		{"routing not identity", "Example Bank", "Enterprise", "RU", "routing", "UNKNOWN", "INSUFFICIENT"},
		{"mandatory failure", "Example Bank", "Enterprise", "RU", "mandatory", "CORE_CORPORATE", "INSUFFICIENT"},
		{"hosting", "Example Hosting", "", "RU", "", "SHARED_INFRA", "SUFFICIENT"},
		{"CDN", "Example CDN", "Content", "RU", "", "SHARED_INFRA", "SUFFICIENT"},
		{"ISP", "Example Telecom", "NSP", "KZ", "", "SHARED_INFRA", "SUFFICIENT"},
		{"bare cloud", "Example Cloud", "", "RU", "", "SHARED_INFRA", "SUFFICIENT"},
		{"verified cloud", "Selectel Cloud", "Content", "RU", "", "LOCAL_CLOUD", "SUFFICIENT"},
		{"unavailable", "", "", "", "unavailable", "UNKNOWN", "SOURCE_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := func(source, issuer, dataset, family, kind, value string) map[string]string {
				return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": "AS64512", "object_id": "AS64512", "observed_at": stamp, "claim_type": kind, "value": value}
			}
			owner := []map[string]string{claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", strings.ToLower(tc.org)), claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "ORGANIZATION_IDENTITY", strings.ToLower(tc.org))}
			geo := []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", tc.country), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", "REGIONAL_AFFILIATION", tc.country)}
			sources := []string{"rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:as-overview", "ripestat:announced-prefixes", "ripestat:whois", "peeringdb:net", "ripestat:rpki-validation"}
			mandatory := []string{}
			switch tc.mode {
			case "conflict":
				owner[1]["value"] = "other bank"
			case "mirror":
				owner[1] = claim("ripestat:whois-as", "RIR", "WHOIS", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", strings.ToLower(tc.org))
				geo[1] = claim("ripestat:whois-as", "RIR", "WHOIS", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", tc.country)
			case "forged":
				owner[1]["upstream_lineage"] = "FORGED"
			case "object":
				owner[1]["object_id"] = "AS64513"
			case "time":
				owner[1]["observed_at"] = "2026-12-14T08:00:00Z"
			case "routing":
				owner[1] = claim("ripestat:rpki-validation", "RPKI", "ROV", "RPKI", "ORGANIZATION_IDENTITY", strings.ToLower(tc.org))
			case "mandatory":
				mandatory = []string{"ripestat:announced-prefixes"}
			case "unavailable":
				sources = nil
				owner = nil
				geo = nil
			}
			e := map[string]any{"asn": uint32(64512), "org_name": tc.org, "holder": tc.org, "peeringdb_type": tc.pdb, "org_handle": "ORG-EXAMPLE-RIPE", "sources": sources, "fetched_at": stamp, "ownership_signals": owner, "country_signals": geo, "ipv4_prefixes": []string{"192.0.2.0/24"}, "mandatory_source_errors": mandatory, "source_independence": map[string]any{"effective_independent_count": 999}}
			got := evaluateResearchCandidate(e, map[uint32]bool{64512: tc.mode == "known" || tc.mode == "guard"}, map[uint32]bool{64512: tc.mode == "guard"})
			if got["recommended_class"] != tc.wantClass || got["evidence_status"] != tc.wantStatus || got["automatic_admission"] != false {
				t.Fatalf("unexpected classification: %+v", got)
			}
		})
	}
}

func TestResearchEvaluatorContract(t *testing.T) {
	e := map[string]any{
		"asn": uint32(64512), "org_name": "Limited Liability Company Example Bank, LLC",
		"presumed_group":    "Existing Group, Other Group",
		"discovery_reasons": []string{"Shared RIPE org handle ORG-EXAMPLE-RIPE"},
		"rpki_statuses":     []string{"valid", "valid", "unknown"},
		"ipv4_prefixes":     []string{"192.0.2.0/24"},
	}
	got := evaluateResearchCandidate(e, nil, nil)
	decision := got["decision_record"].(map[string]any)
	checks := decision["evidence_checks"].(map[string]bool)
	facts := decision["verified_facts"].(map[string]any)
	if got["proposed_group"] != "Existing Group" || got["organization_relationship"] != "SAME_ORG" ||
		got["registration_country"] != "UNKNOWN" || got["automatic_admission"] != false ||
		got["evidence_status"] != "SOURCE_UNAVAILABLE" || checks["ownership_verified"] ||
		checks["regional_verified"] || checks["infrastructure_purpose_verified"] ||
		!checks["prefix_usage_verified"] || !checks["no_third_party_hosting_signals"] ||
		decision["rules_version"] == "" || strings.Join(facts["rpki_statuses"].([]string), ",") != "unknown,valid" {
		t.Fatalf("unexpected advisory record: %+v", got)
	}
	e["discovery_reasons"] = []string{"Shared RIPE mnt-by handle EXAMPLE-MNT"}
	other := evaluateResearchCandidate(e, nil, nil)
	if other["proposed_group"] != "Example Bank" || other["organization_relationship"] != "INDEPENDENT" ||
		other["fingerprint"] != got["fingerprint"] {
		t.Fatalf("discovery changed identity evidence/fingerprint: %+v", other)
	}
	e["ipv4_prefixes"] = []string{}
	e["org_name"] = ""
	unknown := evaluateResearchCandidate(e, nil, nil)
	if unknown["proposed_group"] != "AS64512" || unknown["organization_relationship"] != "UNKNOWN" ||
		unknown["decision_record"].(map[string]any)["evidence_checks"].(map[string]bool)["prefix_usage_verified"] ||
		unknown["fingerprint"] == got["fingerprint"] {
		t.Fatalf("unexpected empty record: %+v", unknown)
	}
	if got := normalizeResearchGroup(strings.Repeat("Б", 70), 64512); len([]rune(got)) != 64 {
		t.Fatalf("group length = %d", len([]rune(got)))
	}
}

func TestResearchFingerprintPythonParity(t *testing.T) {
	// Fixed expected values from the pinned evaluator's json.dumps/sha256 algorithm.
	if got := researchFingerprint(64512, "ООО «Банк» & Co", "RU", "UNKNOWN", "UNKNOWN", "EVIDENCE_INSUFFICIENT", nil, nil); got != "03b5e6e2289bf185" {
		t.Fatal(got)
	}
	if got := researchFingerprint(64512, "Example Bank", "RU", "UNKNOWN", "UNKNOWN", "MANUAL_REVIEW", []string{}, nil); got != "44f7c1055a52540f" {
		t.Fatal(got)
	}
}

func TestASNResearchSamplesBothFamilies(t *testing.T) {
	for _, tc := range []struct {
		name             string
		prefixes         []string
		v6status         string
		v4count, v6count int
	}{
		{"dual-invalid", []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/48", "2001:db8:1::/48", "2001:db8:2::/48"}, "invalid", 2, 2},
		{"dual-not-found", []string{"192.0.2.0/24", "2001:db8::/48"}, "not-found", 1, 1},
		{"ipv4-only", []string{"192.0.2.0/24"}, "", 1, 0},
		{"ipv6-only", []string{"2001:db8::/48"}, "invalid", 0, 1},
		{"ipv6-unavailable", []string{"192.0.2.0/24", "2001:db8::/48"}, "unavailable", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			whois, rpki := map[string]int{}, map[string]int{}
			fetch := func(endpoint string) (map[string]any, error) {
				u, _ := url.Parse(endpoint)
				resource := u.Query().Get("resource")
				ripe := func(data map[string]any) map[string]any {
					data["resource"] = resource
					return map[string]any{"status": "ok", "data": data}
				}
				switch {
				case strings.Contains(endpoint, "/announced-prefixes/"):
					rows := []any{}
					for _, p := range tc.prefixes {
						rows = append(rows, map[string]any{"prefix": p})
					}
					return ripe(map[string]any{"prefixes": rows}), nil
				case strings.Contains(endpoint, "/whois/") && strings.Contains(resource, "/"):
					whois[resource]++
					key := "inetnum"
					if strings.Contains(resource, ":") {
						key = "inet6num"
					}
					return ripe(map[string]any{"records": []any{[]any{map[string]any{"key": key, "value": resource}}}}), nil
				case strings.Contains(endpoint, "/rpki-validation/"):
					p := u.Query().Get("prefix")
					rpki[p]++
					status := "valid"
					if strings.Contains(p, ":") {
						status = tc.v6status
					}
					if status == "unavailable" {
						return nil, fmt.Errorf("offline")
					}
					return ripe(map[string]any{"prefix": p, "status": status}), nil
				default:
					return nil, fmt.Errorf("offline")
				}
			}
			e := researchASN(context.Background(), 64512, fetch)
			byAF := e["rpki_by_af"].(map[string]any)
			for _, f := range []struct {
				name  string
				count int
			}{{"ipv4", tc.v4count}, {"ipv6", tc.v6count}} {
				got := byAF[f.name].(map[string]any)
				checked := f.count
				if f.name == "ipv6" && tc.v6status == "unavailable" {
					checked = 0
				}
				if got["sampled"] != f.count || got["checked"] != checked {
					t.Fatalf("%s: %v", f.name, got)
				}
				statuses := got["statuses"].([]string)
				if checked == 0 && len(statuses) != 0 {
					t.Fatalf("unchecked %s: %v", f.name, statuses)
				}
				if checked > 0 {
					want := "valid"
					if f.name == "ipv6" {
						want = tc.v6status
					}
					if len(statuses) != 1 || statuses[0] != want {
						t.Fatalf("%s: %v", f.name, statuses)
					}
				}
			}
			if len(whois) != tc.v4count+tc.v6count || len(rpki) != tc.v4count+tc.v6count {
				t.Fatalf("whois %v rpki %v", whois, rpki)
			}
			for p, n := range whois {
				if n != 1 || rpki[p] != 1 {
					t.Fatalf("whois %v rpki %v", whois, rpki)
				}
			}
		})
	}
}

func TestShodanResearchAdvisory(t *testing.T) {
	for _, status := range []int{200, 404, 429, 503, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if status == 0 {
					_, _ = fmt.Fprint(w, "{")
					return
				}
				w.WriteHeader(status)
				if status == 200 {
					_, _ = fmt.Fprint(w, `{"tags":["vpn"]}`)
				}
			}))
			defer server.Close()
			breaker := &shodanRunBreaker{}
			fetch := func(endpoint string) (map[string]any, error) {
				u, err := url.Parse(endpoint)
				if err != nil {
					return nil, err
				}
				if u.Host == "internetdb.shodan.io" {
					ip := netip.MustParseAddr(strings.TrimPrefix(u.Path, "/"))
					rec, found, err := fetchShodanInternetDB(context.Background(), server.Client(), server.URL, breaker, ip)
					if err != nil {
						return nil, err
					}
					return map[string]any{"found": found, "tags": rec.Tags}, nil
				}
				resource := u.Query().Get("resource")
				ripe := func(data map[string]any) map[string]any {
					data["resource"] = resource
					return map[string]any{"status": "ok", "data": data}
				}
				switch {
				case strings.Contains(endpoint, "/as-overview/"):
					return ripe(map[string]any{"holder": "Example Bank", "country": "RU", "announced": true}), nil
				case strings.Contains(endpoint, "/announced-prefixes/"):
					return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "8.8.8.0/24"}, map[string]any{"prefix": "9.9.9.0/24"}}}), nil
				case strings.Contains(endpoint, "/rir-stats-country/"):
					return ripe(map[string]any{"located_resources": []any{map[string]any{"location": "RU"}}}), nil
				case u.Host == "rdap.db.ripe.net":
					return map[string]any{"startAutnum": json.Number("64512"), "endAutnum": json.Number("64512")}, nil
				}
				return nil, fmt.Errorf("optional source unavailable")
			}
			e := researchASN(context.Background(), 64512, fetch)
			if status == 200 {
				if calls != 2 || len(e["shodan_tags"].([]string)) != 1 || e["shodan_sampled_ips"] != 2 {
					t.Fatalf("tags: %+v calls %d", e, calls)
				}
			} else if status == 404 {
				if calls != 2 || !breaker.Allow() {
					t.Fatalf("404 calls %d", calls)
				}
			} else if calls != 1 || breaker.Allow() {
				t.Fatalf("open calls %d", calls)
			}
			candidate := evaluateResearchCandidate(e, nil, nil)
			if candidate["evidence_status"] == "SOURCE_UNAVAILABLE" || candidate["automatic_admission"] != false || len(e["mandatory_source_errors"].([]string)) != 0 {
				t.Fatalf("optional signal affected availability: %+v", candidate)
			}
		})
	}
}

func TestShodanCorporateClassification(t *testing.T) {
	const stamp = "2026-12-20T00:00:00Z"
	claim := func(source, issuer, dataset, family, value string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": "AS64512", "object_id": "AS64512", "observed_at": stamp, "claim_type": "ORGANIZATION_IDENTITY", "value": value}
	}
	e := map[string]any{"asn": uint32(64512), "fetched_at": stamp, "sources": []string{"rdap:ripe-autnum", "peeringdb:net"}, "org_name": "Example Bank", "holder": "Example Bank", "peeringdb_type": "Enterprise", "ownership_signals": []map[string]string{
		claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "example bank"),
		claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "example bank"),
	}}
	if got := evaluateResearchCandidate(e, nil, nil)["recommended_class"]; got != "CORE_CORPORATE" {
		t.Fatalf("baseline %v", got)
	}
	e["shodan_tags"] = []string{"vpn"}
	candidate := evaluateResearchCandidate(e, nil, nil)
	reasons := candidate["decision_record"].(map[string]any)["reasons"].([]string)
	if candidate["recommended_class"] != "SHARED_INFRA" || !slices.Contains(reasons, "Shodan InternetDB shared/proxy/cdn signal") {
		t.Fatalf("classification: %+v", candidate)
	}
}

func TestResearchInactiveUnknownAndGuard(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sources []string
		guard   bool
		want    string
	}{
		{"inactive", []string{"ripestat:announced-prefixes"}, false, "INACTIVE_MONITORING"},
		{"source unavailable", []string{"rdap:ripe-autnum"}, false, "EVIDENCE_INSUFFICIENT"},
		{"guard", []string{"ripestat:announced-prefixes"}, true, "REJECTED_POLICY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := map[string]any{"asn": uint32(64512), "sources": tc.sources}
			got := evaluateResearchCandidate(e, nil, map[uint32]bool{64512: tc.guard})
			if got["lifecycle_status"] != tc.want || (tc.name != "guard" && got["infrastructure_type"] != "UNKNOWN") {
				t.Fatalf("unexpected classification: %+v", got)
			}
		})
	}
}
