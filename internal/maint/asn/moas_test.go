package asn

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestMOASMonitoringCorporateGroup(t *testing.T) {
	target := asnMonitorTarget{asn: 28709, layer: "CORPORATE", group: "VK/Mail.ru"}
	targets := []asnMonitorTarget{target, {asn: 47541, layer: "CORPORATE", group: target.group}, {asn: 47764, layer: "CORPORATE", group: target.group}}
	fetch := func(endpoint string) (map[string]any, error) {
		if strings.Contains(endpoint, "as-overview") {
			return map[string]any{"status": "ok", "data": map[string]any{"announced": true}}, nil
		}
		if strings.Contains(endpoint, "announced-prefixes") {
			return map[string]any{"status": "ok", "data": map[string]any{"prefixes": []any{map[string]any{"prefix": "192.0.2.0/24"}}}}, nil
		}
		return map[string]any{"status": "ok", "data": map[string]any{"asns": []any{map[string]any{"asn": json.Number("47541")}, map[string]any{"asn": json.Number("47764")}}}}, nil
	}
	row := monitorASN(target, false, ipset.Space{}, &asnSnapshot{IPv4: []string{}, IPv6: []string{}}, fetch, corporateGroups(targets), nil)
	for _, f := range row.Findings {
		if f["type"] != "MOAS_OR_ORIGIN_CHANGE" {
			continue
		}
		if f["risk"] != "INFO" || f["prefix"] != "192.0.2.0/24" || f["observed_origins"] != "[47541,47764]" {
			t.Fatalf("finding: %+v", f)
		}
		result := investigateObservedFinding("MOAS_OR_ORIGIN_CHANGE", findingObservation{row: row, moasPrefix: f["prefix"], moasOrigins: []uint32{47541, 47764}, groups: corporateGroups(targets)}, nil, researchCoverageMasks{}, findingLayers{})
		if result.status != "EXPECTED" || result.sub != "SAME_CORPORATE_GROUP_MOAS" || result.days != 30 {
			t.Fatalf("result: %+v", result)
		}
		return
	}
	t.Fatal("missing MOAS finding")
}

func TestMOASAbsenceRequiresSpecificCheck(t *testing.T) {
	row := asnMonitorRow{ASN: 28709, Status: "REVIEW_REQUIRED", Snapshot: &asnSnapshot{}, Findings: []map[string]string{{"type": "NEW_PREFIXES_DETECTED"}}}
	entry := map[string]any{"evidence": "conflict for 192.0.2.0/24"}
	check := func() bool {
		return verifiedFindingAbsence("MOAS_OR_ORIGIN_CHANGE", row, nil, researchCoverageMasks{}, findingLayers{}, false, entry)
	}
	if check() {
		t.Fatal("unqueried conflict marked absent")
	}
	row.MOASChecked = map[string]bool{"192.0.2.0/24": true}
	if !check() {
		t.Fatal("unrelated finding blocked verified absence")
	}
	row.Findings = append(row.Findings, map[string]string{"signal_kind": "SOURCE_UNAVAILABLE"})
	if check() {
		t.Fatal("source outage marked absent")
	}
}

func TestMOASRecheck(t *testing.T) {
	target := asnMonitorTarget{asn: 28709, layer: "CORPORATE", group: "VK/Mail.ru"}
	groups := corporateGroups([]asnMonitorTarget{target, {asn: 47541, layer: "CORPORATE", group: "VK/Mail.ru"}, {asn: 47764, layer: "CORPORATE", group: "VK/Mail.ru"}})
	entry := map[string]any{"evidence": "RIPEstat reports a conflicting origin for 192.0.2.0/24"}
	for _, tc := range []struct {
		name                  string
		announced             bool
		origins               []any
		guards                map[uint32]bool
		unavailable           bool
		status, sub, severity string
		days                  int
	}{
		{"group", true, []any{map[string]any{"asn": json.Number("47541")}, map[string]any{"asn": json.Number("47764")}}, nil, false, "EXPECTED", "SAME_CORPORATE_GROUP_MOAS", "INFO", 30},
		{"foreign", true, []any{map[string]any{"asn": json.Number("28709")}, map[string]any{"asn": json.Number("64512")}}, nil, false, "CONFIRMED", "ROUTING_ANOMALY_CONFIRMED", "HIGH", 7},
		{"guard", true, []any{map[string]any{"asn": json.Number("47541")}}, map[uint32]bool{47541: true}, false, "CONFIRMED", "ROUTING_ANOMALY_CONFIRMED", "HIGH", 7},
		{"clean", true, []any{map[string]any{"asn": json.Number("28709")}}, nil, false, "RESOLVED", "ORIGIN_CONFIRMED", "INFO", 0},
		{"withdrawn", false, nil, nil, false, "RESOLVED", "PREFIX_NOT_ANNOUNCED", "INFO", 0},
		{"unavailable", true, nil, nil, true, "SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "UNKNOWN", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch := func(endpoint string) (map[string]any, error) {
				if strings.Contains(endpoint, "as-overview") {
					return map[string]any{"status": "ok", "data": map[string]any{"announced": true}}, nil
				}
				if strings.Contains(endpoint, "announced-prefixes") {
					prefixes := []any{}
					if tc.announced {
						prefixes = append(prefixes, map[string]any{"prefix": "192.0.2.0/24"})
					}
					return map[string]any{"status": "ok", "data": map[string]any{"prefixes": prefixes}}, nil
				}
				if tc.unavailable {
					return nil, errors.New("unavailable")
				}
				return map[string]any{"status": "ok", "data": map[string]any{"asns": tc.origins}}, nil
			}
			got := recheckMOAS(target, entry, groups, tc.guards, fetch)
			if got.status != tc.status || got.sub != tc.sub || got.severity != tc.severity || got.days != tc.days {
				t.Fatalf("got %+v", got)
			}
			if tc.announced && !tc.unavailable && got.evidence["observed_origins"] == nil {
				t.Fatalf("origins missing: %+v", got)
			}
		})
	}
	if sameCorporateOrigins(28709, []uint32{47541}, nil, nil) {
		t.Fatal("empty group accepted")
	}
}
