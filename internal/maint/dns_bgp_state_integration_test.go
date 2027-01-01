package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// This integration exercises observation, advisory re-research, a later DAT,
// and managed-branch persistence. It does not assert planner integration.
func TestDNSRoutingObservationResearchAndManagedReleaseVerification(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	stateDir := t.TempDir()
	bare := initBareStateRepo(t)
	researchPath := filepath.Join(stateDir, "v42-asn-research-state.json")
	baseline := filepath.Join(stateDir, "dns_bgp_audit_prev.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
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
	ru, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:2::/48")})
	if _, _, err := emit.WriteDAT(releaseDir, private, ru); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest replay.ReleaseManifest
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
	audit(now.Add(time.Hour))
	syncState("push", nextDir)
	saved := bareShowFile(t, bare, "v42-maintenance-state", "dns_bgp_audit_prev.json")
	records, ok := saved["routing_verification"].([]any)
	if !ok || len(records) != 4 {
		t.Fatalf("unexpected managed verification: %#v", saved)
	}
	for _, raw := range records {
		v := raw.(map[string]any)
		if v["status"] != "RESOLVED" || v["verified_run"] != manifest.WorkflowRun {
			t.Fatalf("unresolved verification: %#v", v)
		}
	}
}
