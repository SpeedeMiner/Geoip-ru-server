package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// Offline fixtures exercise detection, research confirmation, planner review,
// a later DAT and persistence through the existing managed-state branch.
func TestDNSRoutingObservationResearchAndManagedReleaseVerification(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	policyPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	policy, err := readJSONMap(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	policy["shared_infra_admission"] = map[string]any{"input_sha256": map[string]any{"company_registry": sha256HexFile(t, filepath.Join(dataDir, "geoip_RU_company_asns.tsv"))}}
	if err := writeJSON(policyPath, policy); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	manifest, err := replay.ParseAndValidateReleaseManifest(manifestPath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Assets["geoip_RU_v41_manifest.json"], err = replay.DescribeAsset(policyPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	bare := initBareStateRepo(t)
	researchPath := filepath.Join(stateDir, "v42-asn-research-state.json")
	baseline := filepath.Join(stateDir, "dns_bgp_audit_prev.json")
	now := time.Now().UTC().Add(-3 * time.Hour)
	state, err := loadResearchProgress(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64512), "organization": "Alpha", "presumed_group": "Alpha"}}, now)
	state["candidates"].(map[string]any)["64512"].(map[string]any)["lifecycle_status"] = "PUBLISHED"
	if err := saveResearchProgress(researchPath, state, now); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		q := req.URL.Query()
		if req.URL.Host == "dns.google" {
			ip := "198.51.100.1"
			kind := 1
			if q.Get("name") == "proxy.example" {
				ip = "192.0.2.10"
			}
			if q.Get("type") == "AAAA" {
				kind = 28
				ip = "2001:db8:2::1"
				if q.Get("name") == "proxy.example" {
					ip = "2001:db8:1::10"
				}
			}
			return jsonResponse(200, map[string]any{"Status": 0, "Answer": []any{map[string]any{"type": kind, "data": ip}}}), nil
		}
		if strings.Contains(req.URL.Path, "/network-info/") {
			ip := q.Get("resource")
			p := "198.51.100.0/24"
			if strings.HasPrefix(ip, "192.") {
				p = "192.0.2.0/24"
			}
			if strings.HasPrefix(ip, "2001:db8:1:") {
				p = "2001:db8:1::/48"
			}
			if strings.HasPrefix(ip, "2001:db8:2:") {
				p = "2001:db8:2::/48"
			}
			return jsonResponse(200, map[string]any{"data": map[string]any{"prefix": p, "asns": []any{"64512"}}}), nil
		}
		return nil, fmt.Errorf("unexpected source: %s", req.URL)
	})}
	audit := func(at time.Time) {
		t.Helper()
		err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{DataDir: dataDir, ReleaseDir: releaseDir, DomainsPath: filepath.Join(dataDir, "v42-dns-audit-domains.tsv"), EnqueueResearchStatePath: researchPath, PreviousPath: baseline, UpdateBaselinePath: baseline, OutPath: filepath.Join(t.TempDir(), "audit.json"), HTTPClient: client, Now: func() time.Time { return at }})
		if err != nil {
			t.Fatal(err)
		}
	}
	audit(now)
	state, err = loadResearchProgress(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	entry := state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["dns_research_requested_at"] == nil || entry["lifecycle_status"] != "PUBLISHED" {
		t.Fatalf("known ASN was not queued: %#v", entry)
	}
	_, err = runPersistentASNResearch(context.Background(), researchPath, state, func(string) (map[string]any, error) { return nil, fmt.Errorf("fixture outage") }, 1, map[uint32]bool{64512: true}, nil, researchCoverageMasks{}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	state, err = loadResearchProgress(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	entry = state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["lifecycle_status"] != "PUBLISHED" || entry["dns_research_completed_at"] != nil {
		t.Fatalf("outage advanced research: %#v", entry)
	}
	// Retry through the actual research collector with independent fixture sources.
	cats, _, err := loadAuditDATSpaces(releaseDir)
	if err != nil {
		t.Fatal(err)
	}
	ruBefore := cats["RU"]
	privateBefore := cats["PRIVATE"]
	empty := ipset.Space{}
	datSHA := manifest.Assets["geoip_RU.dat"].SHA256
	researchFetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		resource := u.Query().Get("resource")
		ripe := func(data map[string]any) map[string]any {
			data["resource"] = resource
			return map[string]any{"status": "ok", "data": data}
		}
		attr := func(k, v string) map[string]any { return map[string]any{"key": k, "value": v} }
		switch {
		case strings.Contains(u.Path, "/as-overview/"):
			return ripe(map[string]any{"holder": "Example Bank", "country": "RU", "announced": true}), nil
		case strings.Contains(u.Path, "/announced-prefixes/"):
			return ripe(map[string]any{"prefixes": []any{map[string]any{"prefix": "192.0.2.0/24"}, map[string]any{"prefix": "198.51.100.0/24"}, map[string]any{"prefix": "2001:db8:1::/48"}, map[string]any{"prefix": "2001:db8:2::/48"}}}), nil
		case strings.Contains(u.Path, "/rir-stats-country/"):
			return ripe(map[string]any{"located_resources": []any{map[string]any{"location": "RU"}}}), nil
		case u.Host == "rdap.db.ripe.net":
			return map[string]any{"startAutnum": json.Number("64512"), "endAutnum": json.Number("64512"), "country": "RU", "entities": []any{map[string]any{"handle": "ORG-EXAMPLE-RIPE", "vcardArray": []any{"vcard", []any{[]any{"fn", map[string]any{}, "text", "Example Bank"}, []any{"adr", map[string]any{"label": "Moscow, Russian Federation"}, "text", ""}}}}}}, nil
		case strings.Contains(u.Path, "/whois/"):
			if resource == "AS64512" {
				return ripe(map[string]any{"records": []any{[]any{attr("aut-num", resource), attr("org", "ORG-EXAMPLE-RIPE"), attr("country", "RU")}}}), nil
			}
			if resource == "ORG-EXAMPLE-RIPE" {
				return ripe(map[string]any{"records": []any{[]any{attr("organisation", resource), attr("org-name", "Example Bank"), attr("country", "RU")}}}), nil
			}
			kind := "inetnum"
			if strings.Contains(resource, ":") {
				kind = "inet6num"
			}
			return ripe(map[string]any{"records": []any{[]any{attr(kind, resource), attr("country", "RU")}}}), nil
		case u.Host == "www.peeringdb.com":
			return map[string]any{"data": []any{map[string]any{"asn": json.Number("64512"), "name": "Example Bank", "website": "https://example.ru", "info_type": "Enterprise"}}}, nil
		case strings.Contains(u.Path, "/rpki-validation/"):
			return ripe(map[string]any{"prefix": u.Query().Get("prefix"), "status": "valid"}), nil
		default:
			return nil, fmt.Errorf("unavailable advisory source")
		}
	}
	_, err = runPersistentASNResearch(context.Background(), researchPath, state, researchFetch, 1, map[uint32]bool{64512: true}, nil, researchCoverageMasks{ru: &ruBefore, private: &privateBefore, effective: &empty, mandatory: &empty, admission: &empty, datSHA: datSHA, maskSHA: strings.Repeat("b", 64)}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	state, err = loadResearchProgress(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	entry = state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["dns_research_completed_at"] == nil || entry["lifecycle_status"] != "PUBLISHED" {
		t.Fatalf("research did not complete safely: %#v", entry)
	}
	fetched := time.Now().UTC()
	planPath := filepath.Join(t.TempDir(), "maintenance-plan.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{ResearchStatePath: researchPath, ReleaseDir: releaseDir, DataDir: dataDir, DryRun: true, OutPath: planPath, Now: func() time.Time { return fetched.Add(time.Minute) }}); err != nil {
		t.Fatal(err)
	}
	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	blocked, ok := plan["blocked_actions"].([]any)
	if !ok || len(blocked) != 4 || plan["has_changes"] != false {
		t.Fatalf("unexpected planner output: %#v", plan)
	}
	for _, raw := range blocked {
		action := raw.(map[string]any)
		if action["source"] != "dns_bgp_research" || action["rejection_reason"] != "interval_correction_requires_review" {
			t.Fatalf("unsafe planner action: %#v", action)
		}
	}
	syncState := func(mode, dir string) {
		t.Helper()
		if err := RunStateSync(StateSyncOptions{Mode: mode, Repo: "SpeedeMiner/Geoip-ru-server", StateDir: dir, Workflow: "v42-quality-audit", RemoteURL: bare, NoRetryDelay: true}); err != nil {
			t.Fatal(err)
		}
	}
	syncState("push", stateDir)
	nextDir := t.TempDir()
	syncState("pull", nextDir)
	baseline = filepath.Join(nextDir, "dns_bgp_audit_prev.json")
	researchPath = filepath.Join(nextDir, "v42-asn-research-state.json")
	private, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fc00::/7")})
	ru, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/48")})
	if _, _, err := emit.WriteDAT(releaseDir, private, ru); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Assets["geoip_RU.dat"], err = replay.DescribeAsset(filepath.Join(releaseDir, "geoip_RU.dat"), replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifest.WorkflowRun = "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/2"
	if err := writeJSON(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	audit(time.Now().UTC().Add(time.Minute))
	updatedResearch, err := loadResearchProgress(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	updatedEntry := updatedResearch["candidates"].(map[string]any)["64512"].(map[string]any)
	if updatedEntry["dns_research_requested_dat_sha256"] != manifest.Assets["geoip_RU.dat"].SHA256 {
		t.Fatalf("remaining findings not requeued for new release: %#v", updatedEntry)
	}
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{ResearchStatePath: researchPath, ReleaseDir: releaseDir, DataDir: dataDir, DryRun: true, OutPath: planPath, Now: func() time.Time { return time.Now().UTC().Add(2 * time.Minute) }}); err != nil {
		t.Fatal(err)
	}
	plan, err = readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if actions, ok := plan["blocked_actions"].([]any); !ok || len(actions) != 0 {
		t.Fatalf("stale research survived a release change: %#v", plan)
	}
	syncState("push", nextDir)
	saved := bareShowFile(t, bare, "v42-maintenance-state", "dns_bgp_audit_prev.json")
	records, ok := saved["routing_verification"].([]any)
	if !ok || len(records) != 4 {
		t.Fatalf("unexpected managed verification: %#v", saved)
	}
	counts := map[string]int{}
	for _, raw := range records {
		v := raw.(map[string]any)
		counts[fmt.Sprint(v["status"])]++
		if v["verified_run"] != manifest.WorkflowRun {
			t.Fatalf("unresolved verification: %#v", v)
		}
	}
	if counts["RESOLVED"] != 2 || counts["WAITING_FIX"] != 2 {
		t.Fatalf("unexpected verification statuses: %#v", counts)
	}
}
