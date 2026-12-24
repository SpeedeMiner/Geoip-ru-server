package planning

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAdmissionPlanSharedInfraBatch(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		companyPlanFile:                      "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64496\tExisting\tExisting Corp\thttps://stat.ripe.net/AS64496\n",
		policyPlanFile:                       "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64496\tCORE_CORPORATE\tExisting\tDedicated corporate/first-party origin\n",
		overlayPlanFile:                      "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64497\tOverlaySvc\tRU\tOverlay test\t2026-12-01\thttps://stat.ripe.net/AS64497\t-\n",
		"v41-global-infrastructure-asns.tsv": "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.com\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	companyTXT := filepath.Join(root, companyTXTPlanFile)
	if err := os.WriteFile(companyTXT, []byte(files[companyPlanFile]), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		shared     int
		core       bool
		uncovered  uint64
		age        time.Duration
		wantChange bool
	}{
		{"single deferred", 1, false, 0, 0, false},
		{"four deferred", 4, false, 0, 0, false},
		{"five allowed", 5, false, 0, 0, true},
		{"core allowed", 1, true, 0, 0, true},
		{"uncovered shared allowed", 1, false, 1, 0, true},
		{"seven days deferred", 1, false, 0, 7 * 24 * time.Hour, false},
		{"older than seven days allowed", 1, false, 0, 7*24*time.Hour + time.Nanosecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
			candidates := map[string]any{}
			for i := 0; i < tc.shared; i++ {
				asn := uint32(64512 + i)
				candidates[fmt.Sprint(asn)] = makeAdmissionStateCandidate(asn, now, "Example", "Example", "SHARED_INFRA", []string{"198.51.100.0/24"}, nil, tc.uncovered)
			}
			if tc.core {
				candidates["64530"] = makeAdmissionStateCandidate(64530, now, "Core", "Core", "CORE_CORPORATE", []string{"203.0.113.0/24"}, nil, 0)
			}
			if err := writeJSON(statePath, map[string]any{"candidates": candidates}); err != nil {
				t.Fatal(err)
			}
			clock := now
			opts := ASNAdmissionPlanOptions{StatePath: statePath, DataDir: dataDir, CompanyTXTPath: companyTXT, OutPath: planPath, Now: func() time.Time { return clock }}
			if tc.age > 0 {
				if err := RunASNAdmissionPlanWithOptions(opts); err != nil {
					t.Fatal(err)
				}
				clock = now.Add(tc.age)
			}
			if err := RunASNAdmissionPlanWithOptions(opts); err != nil {
				t.Fatal(err)
			}
			plan, err := readJSONMap(planPath)
			if err != nil || plan["has_changes"] != tc.wantChange {
				t.Fatalf("plan = %+v, err = %v", plan, err)
			}
			if !tc.wantChange && (plan["reason"] != "deferred_shared_infra_batch" || len(plan["updated_contents"].(map[string]any)) != 0) {
				t.Fatalf("expected deferred plan without changes, got %+v", plan)
			}
		})
	}
}

func TestSharedInfraWaitRestartsWhenInputsChange(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	entry := map[string]any{}
	candidates := map[string]any{"64512": entry}
	row := map[string]any{"asn": uint32(64512), "recommended_class": "SHARED_INFRA", "organization": "Example", "active_ipv4_prefixes": []string{"198.51.100.0/24"}}
	selected := []map[string]any{row}
	if !sharedInfraBatchDeferred(selected, candidates, 0, now, false) {
		t.Fatal("expected initial deferral")
	}
	row["active_ipv4_prefixes"] = []string{"203.0.113.0/24"}
	later := now.Add(8 * 24 * time.Hour)
	if !sharedInfraBatchDeferred(selected, candidates, 0, later, false) {
		t.Fatal("changed inputs must restart the waiting period")
	}
	if got := researchTime(entry["shared_infra_ready_since"]); !got.Equal(later) {
		t.Fatalf("ready since = %v", got)
	}
	if sharedInfraBatchDeferred(selected, candidates, 0, later.Add(8*24*time.Hour), true) {
		t.Fatal("old candidate should be released")
	}
	if got := researchTime(entry["shared_infra_ready_since"]); !got.Equal(later) {
		t.Fatalf("dry run changed timestamp: %v", got)
	}
}
