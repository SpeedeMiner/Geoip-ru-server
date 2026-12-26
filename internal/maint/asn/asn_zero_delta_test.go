package asn

import (
	"net/netip"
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
		"asn": uint32(25355), "ipv4_prefixes": []string{"192.0.2.0/24"}, "ipv6_prefixes": []string{},
		"sources": []string{"ripestat:announced-prefixes"}, "mandatory_source_errors": []string{},
	}
	for _, tc := range []struct {
		name          string
		presumedGroup string
		automatic     bool
		wantCovered   bool
	}{
		{"non-corporate ISP", "", false, true},
		{"corporate candidate remains protected", "Corporate Group", false, false},
		{"automatic corporate admission remains protected", "", true, false},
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
