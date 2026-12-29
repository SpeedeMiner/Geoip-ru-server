package asn

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnqueuePositiveDiscoveryIsIdempotentAndPreservesConfirmed(t *testing.T) {
	dataDir := filepath.Join("..", "..", "..", ".github", "data")
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var target asnMonitorTarget
	for _, candidate := range targets {
		if !guards[candidate.asn] {
			target = candidate
			break
		}
	}
	if target.asn == 0 {
		t.Fatal("no eligible known ASN in fixture data")
	}
	shadowPath := filepath.Join(t.TempDir(), "v42-known-shadow.json")
	findingsPath := filepath.Join(t.TempDir(), "v42-findings-state.json")
	shadow := map[string]any{"schema": "v42-known-incremental-shadow-v1", "mode": "advisory/shadow", "automatic_admission": false, "production_registry_mutation": false,
		"review_queue": []any{map[string]any{"asn": target.asn, "known_asn": true, "global_guard": false, "status": "REVIEW_NET_NEW", "sources": []any{"ris"},
			"net_new_cidrs": []any{"198.18.0.0/24"}, "net_new_v4_ips": "256", "net_new_v6_ips": "0"}}}
	raw, _ := json.Marshal(shadow)
	if err := os.WriteFile(shadowPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	state := map[string]any{"schema": findingsSchema, "rules_version": findingsRules, "state_version": 0, "findings": map[string]any{}, "corrective_actions": map[string]any{}, "incidents": []any{}}
	raw, _ = json.Marshal(state)
	if err := os.WriteFile(findingsPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)
	if n, err := EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir, now); err != nil || n != 1 {
		t.Fatalf("first enqueue = %d, %v", n, err)
	}
	queued, err := loadFindingsProgress(findingsPath)
	if err != nil {
		t.Fatal(err)
	}
	key := findingKey("AS"+fmt.Sprint(target.asn), "NEW_PREFIXES_DETECTED")
	entry := queued["findings"].(map[string]any)[key].(map[string]any)
	if entry["status"] != "RECHECK_PENDING" || researchTime(entry["next_recheck"]).After(now) || entry["automatic_admission"] != false {
		t.Fatalf("bad queued entry: %v", entry)
	}
	version := queued["state_version"]
	if n, err := EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir, now.Add(time.Minute)); err != nil || n != 0 {
		t.Fatalf("repeat enqueue = %d, %v", n, err)
	}
	queued, err = loadFindingsProgress(findingsPath)
	if err != nil || queued["state_version"] != version {
		t.Fatalf("repeat enqueue changed state: %v %v", queued, err)
	}
	entry = queued["findings"].(map[string]any)[key].(map[string]any)
	entry["status"] = "CONFIRMED"
	raw, _ = json.Marshal(queued)
	if err := os.WriteFile(findingsPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir, now.Add(2*time.Minute)); err != nil || n != 0 {
		t.Fatalf("confirmed enqueue = %d, %v", n, err)
	}
	queued, err = loadFindingsProgress(findingsPath)
	if err != nil || queued["findings"].(map[string]any)[key].(map[string]any)["status"] != "CONFIRMED" {
		t.Fatalf("confirmed finding overwritten: %v %v", queued, err)
	}
}
