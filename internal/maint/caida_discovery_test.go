package maint

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestCAIDAMergeQueue(t *testing.T) {
	state, err := loadResearchProgress(filepath.Join(t.TempDir(), "progress.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	discovery := map[string]any{"candidates": []map[string]any{{"asn": uint32(100), "discovery_sources": []string{"ripe-db:test"}}}, "automatic_admission": false, "production_registry_mutation": false}
	mergeCAIDADiscovery(discovery, []caidaCandidate{{ASN: 100, Providers: []uint32{10, 20}}, {ASN: 101, Providers: []uint32{10, 20}}}, state, now)
	rows := discovery["candidates"].([]map[string]any)
	if len(rows) != 2 || !reflect.DeepEqual(rows[0]["discovery_sources"], []string{"caida:as-rel", "ripe-db:test"}) {
		t.Fatalf("discovery: %v", rows)
	}
	entries := state["candidates"].(map[string]any)
	for _, key := range []string{"100", "101"} {
		entry := entries[key].(map[string]any)
		if entry["lifecycle_status"] != "NEW" || entry["evidence_status"] != "INSUFFICIENT" || entry["automatic_admission"] != false {
			t.Fatalf("unsafe queue: %v", entry)
		}
	}
}
