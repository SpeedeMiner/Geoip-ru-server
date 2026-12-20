package maint

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const caidaTestGraph = "# graph\n10|100|-1\n20|100|-1|7\n30|100|-1\n10|101|-1\n20|101|-1\n10|102|-1\n20|102|-1\n10|103|0\n20|103|0\n10|104|-1\n10|104|-1\n20|105|-1\n10|106|-1\n20|106|-1\n"

// bzip2 encoding of caidaTestGraph.
const caidaTestBZ2 = "QlpoOTFBWSZTWaSIsUwAAAhZgAAQSAJ/gCDAUAQgAFRGkeoAG1Bsqh5Q0AV2lpFnN19A0gUYyxFVGOAlQLC5OTCTO4E1pQlbOoRJND1nYCnxdyRThQkKSIsUwA=="

func TestCAIDADiscovery(t *testing.T) {
	compressed, err := base64.StdEncoding.DecodeString(caidaTestBZ2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"graph.txt", []byte(caidaTestGraph)}, {"graph.bz2", compressed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.name)
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			seeds := map[uint32]bool{10: true, 20: true, 30: true}
			// Company, verified overlay and global guard exclusions share the same set.
			exclude := map[uint32]bool{102: true, 200: true, 300: true}
			got, err := parseCAIDACustomers(path, seeds, exclude, 2)
			want := []caidaCandidate{{100, []uint32{10, 20, 30}}, {101, []uint32{10, 20}}, {106, []uint32{10, 20}}}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, %v; want %v", got, err, want)
			}
			got, err = parseCAIDACustomers(path, seeds, exclude, 3)
			if err != nil || !reflect.DeepEqual(got, want[:1]) {
				t.Fatalf("threshold: %v, %v", got, err)
			}
			got, err = parseCAIDACustomers(path, seeds, map[uint32]bool{100: true, 101: true, 102: true, 106: true}, 2)
			if err != nil || len(got) != 0 {
				t.Fatalf("exclusions: %v, %v", got, err)
			}
			if _, err := parseCAIDACustomers(path, seeds, exclude, 0); err == nil {
				t.Fatal("accepted zero threshold")
			}
		})
	}
}

func TestCAIDAInputLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
	}{
		{"graph.bz2", caidaCompressedLimit + 1}, {"graph.txt", caidaExpandedLimit + 1},
	} {
		path := filepath.Join(t.TempDir(), tc.name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Truncate(tc.size)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseCAIDACustomers(path, nil, nil, 2); err == nil {
			t.Fatalf("accepted oversized %s", tc.name)
		}
	}
	path := filepath.Join(t.TempDir(), "bad.bz2")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCAIDACustomers(path, nil, nil, 2); err == nil {
		t.Fatal("accepted invalid bzip2")
	}
}

func TestCAIDAMergeQueue(t *testing.T) {
	state, err := loadResearchProgress(filepath.Join(t.TempDir(), "progress.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	discovery := map[string]any{"candidates": []map[string]any{{"asn": uint32(100), "discovery_sources": []string{"ripe-db:test"}}}, "automatic_admission": false, "production_registry_mutation": false}
	mergeCAIDADiscovery(discovery, []caidaCandidate{{100, []uint32{10, 20}}, {101, []uint32{10, 20}}}, state, now)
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
