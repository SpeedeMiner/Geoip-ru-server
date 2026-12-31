package asn

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestApplyResearchEvidenceZeroDeltaNonCorporateMovesToAlreadyCovered(t *testing.T) {
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	masks := researchCoverageMasks{RU: &ru, Private: &ru, Effective: &ru, Mandatory: &ru, Admission: &ru, DatSHA: "fixture-dat"}
	evidence := map[string]any{
		"asn": uint32(25355), "org_name": "Example ISP", "holder": "Example ISP", "registration_country": "RU",
		"peeringdb_type": "Cable/DSL/ISP", "ipv4_prefixes": []string{"192.0.2.0/24"}, "ipv6_prefixes": []string{},
		"sources": []string{"ripestat:announced-prefixes"}, "mandatory_source_errors": []string{},
	}
	for _, tc := range []struct {
		name          string
		presumedGroup string
		automatic     bool
		wantCovered   bool
	}{
		{"non-corporate ISP", "", false, true},
		{"automatic SHARED_INFRA ISP", "", true, true},
		{"SHARED_INFRA remains covered when grouped", "Corporate Group", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, asn := range []uint32{25355, 28890, 8749} {
				candidateEvidence := map[string]any{}
				for k, v := range evidence {
					candidateEvidence[k] = v
				}
				candidateEvidence["asn"] = asn
				candidate := map[string]any{"asn": asn, "presumed_group": tc.presumedGroup, "automatic_admission": tc.automatic, "peeringdb_type": "Cable/DSL/ISP", "lifecycle_status": "AUTO_APPROVED"}
				if applyResearchEvidence(candidate, candidateEvidence, nil, nil, masks) {
					t.Fatal("unexpected mandatory source failure")
				}
				if (candidate["lifecycle_status"] == "ALREADY_COVERED") != tc.wantCovered {
					t.Fatalf("AS%d wrong lifecycle disposition: %#v", asn, candidate)
				}
				if tc.wantCovered && candidate["fingerprint"] != researchFingerprint(asn, researchText(candidate["organization"]), researchText(candidate["registration_country"]), researchText(candidate["regional_affiliation"]), researchText(candidate["recommended_class"]), "ALREADY_COVERED", []string{"192.0.2.0/24"}, []string{}) {
					t.Fatalf("AS%d fingerprint did not follow lifecycle transition: %#v", asn, candidate["fingerprint"])
				}
				if candidate["coverage"].(map[string]any)["zero_gain_protected_shift"] != true {
					t.Fatalf("fixture did not exercise zero delta: %#v", candidate["coverage"])
				}
			}
		})
	}
}

func TestCompactResearchStateBytesCompactsTerminalRecordsOnly(t *testing.T) {
	prefixes := make([]string, 1200)
	for i := range prefixes {
		prefixes[i] = "192.0.2.0/24"
	}
	signals := make([]string, 1200)
	for i := range signals {
		signals[i] = strings.Repeat("evidence-signal-", 8)
	}
	makeCandidate := func(status string) map[string]any {
		return map[string]any{
			"asn": uint32(64512), "lifecycle_status": status, "automatic_admission": false,
			"recheck_attempts": 4, "next_recheck_at": "2027-01-01T00:00:00Z", "evidence_fingerprint": "full-evidence-hash",
			"active_ipv4_prefixes": append([]string(nil), prefixes...), "active_ipv6_prefixes": []string{},
			"coverage":          map[string]any{"announced_v4_cidrs": append([]string(nil), prefixes...), "announced_v6_cidrs": 0, "zero_gain_protected_shift": false},
			"research_evidence": map[string]any{"ipv4_prefixes": append([]string(nil), prefixes...), "source_independence": append([]string(nil), signals...), "fetched_at": "2026-12-27T00:00:00Z"},
			"decision_record":   map[string]any{"verdict": "REVIEW", "reasons": []string{"review retained"}, "source_independence": append([]string(nil), signals...), "fetched_at": "2026-12-27T00:00:00Z"},
		}
	}
	for _, status := range []string{"ADMITTED", "PUBLISHED", "REJECTED_POLICY", "ALREADY_COVERED"} {
		t.Run(status, func(t *testing.T) {
			candidate := makeCandidate(status)
			state := map[string]any{"schema": researchStateSchema, "state_version": 8, "candidates": map[string]any{"64512": candidate}}
			before, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			got, err := compactResearchStateBytes(state)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) >= len(before)/4 {
				t.Fatalf("terminal record not compacted enough: before=%d after=%d", len(before), len(got))
			}
			var compactedState map[string]any
			if err := json.Unmarshal(got, &compactedState); err != nil {
				t.Fatal(err)
			}
			compacted := compactedState["candidates"].(map[string]any)["64512"].(map[string]any)
			if attempts, _ := researchCounter(compacted["recheck_attempts"]); attempts != 4 || compacted["next_recheck_at"] != "2027-01-01T00:00:00Z" || compacted["evidence_fingerprint"] != "full-evidence-hash" {
				t.Fatalf("recheck or evidence identity lost: %#v", compacted)
			}
			if count, _ := researchCounter(compacted["coverage"].(map[string]any)["prefix_count"]); compacted["active_ipv4_prefixes"] != nil || count != 1200 {
				t.Fatalf("prefix list/count not compacted")
			}
			again, err := compactResearchStateBytes(map[string]any{"schema": researchStateSchema, "candidates": map[string]any{"64512": compacted}})
			if err != nil || !bytes.Contains(again, []byte(`"evidence_fingerprint":"full-evidence-hash"`)) {
				t.Fatalf("second compaction failed: %v", err)
			}
		})
	}
	for _, status := range []string{"NEW", "MANUAL_REVIEW", "AUTO_APPROVED"} {
		t.Run(status+" remains complete", func(t *testing.T) {
			candidate := makeCandidate(status)
			compacted := compactResearchCandidate(candidate)
			if compacted["active_ipv4_prefixes"] == nil || compacted["decision_record"].(map[string]any)["source_independence"] == nil {
				t.Fatalf("active evidence was pruned for %s", status)
			}
			if attempts, _ := researchCounter(compacted["recheck_attempts"]); attempts != 4 || compacted["next_recheck_at"] != "2027-01-01T00:00:00Z" || compacted["evidence_fingerprint"] != "full-evidence-hash" {
				t.Fatalf("required fields lost for %s: %#v", status, compacted)
			}
		})
	}
}

func TestCompactResearchCandidateReconcilesZeroDeltaManualStates(t *testing.T) {
	for _, status := range []string{"AUTO_APPROVED", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "MANUAL_REVIEW"} {
		t.Run(status, func(t *testing.T) {
			entry := map[string]any{
				"asn": uint32(25355), "lifecycle_status": status, "automatic_admission": true,
				"presumed_group": "", "organization": "Example ISP", "registration_country": "RU",
				"recommended_class": "SHARED_INFRA", "active_ipv4_prefixes": []string{"192.0.2.0/24"},
				"coverage": map[string]any{"zero_gain_protected_shift": true},
			}
			compacted := compactResearchCandidate(entry)
			if compacted["lifecycle_status"] != "ALREADY_COVERED" {
				t.Fatalf("status did not reconcile: %#v", compacted)
			}
			wantFingerprint := researchFingerprint(25355, "Example ISP", "RU", "", "SHARED_INFRA", "ALREADY_COVERED", []string{"192.0.2.0/24"}, nil)
			if compacted["fingerprint"] != wantFingerprint {
				t.Fatalf("fingerprint not updated: got %v want %v", compacted["fingerprint"], wantFingerprint)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		group    string
		auto     bool
		class    string
		zeroGain bool
	}{
		{name: "CORE_CORPORATE with presumed group", group: "Example Group", auto: true, class: "CORE_CORPORATE", zeroGain: true},
		{name: "non-zero gain candidate", class: "SHARED_INFRA", zeroGain: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := map[string]any{
				"asn": uint32(35810), "lifecycle_status": "EVIDENCE_INSUFFICIENT", "automatic_admission": tc.auto,
				"presumed_group": tc.group, "recommended_class": tc.class, "coverage": map[string]any{"zero_gain_protected_shift": tc.zeroGain},
			}
			compacted := compactResearchCandidate(entry)
			if compacted["lifecycle_status"] != "EVIDENCE_INSUFFICIENT" {
				t.Fatalf("protected/non-zero candidate changed status: %#v", compacted)
			}
		})
	}
}

func TestCoveredUnknownTriagePreservesEvidence(t *testing.T) {
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")})
	if err != nil {
		t.Fatal(err)
	}
	masks := researchCoverageMasks{RU: &ru, Private: &ru, Effective: &ru, Mandatory: &ru, Admission: &ru}
	const stamp = "2026-12-15T08:00:00Z"
	claim := func(source, issuer, dataset, family, country string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": "AS64512", "object_id": "AS64512", "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": country}
	}
	for _, tc := range []struct {
		name, country, second, v4, v6, want string
		guard                               bool
		partial                             bool
	}{
		{"RU", "RU", "RU", "192.0.2.0/24", "2001:db8::/48", "ALREADY_COVERED", false, false},
		{"BY", "BY", "BY", "192.0.2.0/24", "2001:db8::/48", "ALREADY_COVERED", false, false},
		{"KZ", "KZ", "KZ", "192.0.2.0/24", "2001:db8::/48", "ALREADY_COVERED", false, false},
		{"uncovered v4", "RU", "RU", "192.0.3.0/24", "2001:db8::/48", "EVIDENCE_INSUFFICIENT", false, false},
		{"uncovered v6", "RU", "RU", "192.0.2.0/24", "2001:db9::/48", "EVIDENCE_INSUFFICIENT", false, false},
		{"mixed", "RU", "US", "192.0.2.0/24", "2001:db8::/48", "EVIDENCE_CONFLICTING", false, false},
		{"guard", "RU", "RU", "192.0.2.0/24", "2001:db8::/48", "REJECTED_POLICY", true, false},
		{"partial coverage", "RU", "RU", "192.0.2.0/24", "2001:db8::/48", "EVIDENCE_INSUFFICIENT", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := map[string]any{"asn": uint32(64512), "org_name": "Example LLC", "holder": "Example LLC", "fetched_at": stamp, "sources": []string{"ripestat:announced-prefixes", "ripestat:rir-stats-country", "peeringdb:net"}, "mandatory_source_errors": []string{}, "ipv4_prefixes": []string{tc.v4}, "ipv6_prefixes": []string{tc.v6}, "country_signals": []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", tc.country), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", tc.second)}}
			candidate := map[string]any{"asn": uint32(64512), "presumed_group": "Example Group"}
			m := masks
			if tc.partial {
				m.Private = nil
			}
			applyResearchEvidence(candidate, e, nil, map[uint32]bool{64512: tc.guard}, m)
			if candidate["lifecycle_status"] != tc.want || candidate["infrastructure_type"] != "UNKNOWN" || candidate["automatic_admission"] != false {
				t.Fatalf("unexpected classification: %+v", candidate)
			}
			if tc.want == "ALREADY_COVERED" {
				compacted := compactResearchCandidate(candidate)
				if compacted["evidence_status"] != "INSUFFICIENT" || compacted["decision_record"].(map[string]any)["country_signals"] == nil || compacted["research_evidence"].(map[string]any)["country_signals"] == nil {
					t.Fatalf("evidence lost: %+v", compacted)
				}
			}
		})
	}
}
