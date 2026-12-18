package policy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifiedUnreachablePrecedence(t *testing.T) {
	inputs := policyInputs{
		"regional-resources":   policyTestSpace("8.8.8.0/24"),
		"core-company":         policyTestSpace("8.8.9.0/24"),
		"service-overlay":      policyTestSpace("2001:4860::/126"),
		"reviewed-unreachable": policyTestSpace("8.8.8.0/26"),
		"verified-ip-layer":    policyTestSpace("8.8.8.64/26", "8.8.9.0/24", "2001:4860::/127"),
		"private":              policyTestSpace("8.8.9.0/26"),
		"reviewed-rkn":         policyTestSpace("8.8.9.64/26"),
	}
	result, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, result.stages["P12"], "8.8.8.0/26", "8.8.8.128/25", "2001:4860::2/127")
	disabled, err := computeAuthoritativePolicy(inputs, map[string]bool{"reviewed-unreachable": true})
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, disabled.stages["P12"], "8.8.8.0/24", "8.8.9.128/25", "2001:4860::/126")
}

func TestEmptyUnreachableRegistryPreservesCoverage(t *testing.T) {
	path := filepath.Join("..", "..", ".github", "data", "v41-reviewed-unreachable.tsv")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := readPolicyReviewedUnreachable(policySnapshot{AsOf: "2026-12-18", Files: map[string]policyInputFile{
		"reviewed-unreachable": {Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !sets["reviewed-unreachable"].empty() || !sets["verified-ip-layer"].empty() {
		t.Skip("registry contains reviewed entries")
	}
	inputs := policyInputs{
		"private":            policyTestSpace("10.0.0.0/8", "fc00::/7"),
		"regional-resources": policyTestSpace("8.8.8.0/24", "2001:4860::/32"),
		"reviewed-rkn":       policyTestSpace("8.8.8.0/26"),
	}
	before, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range sets {
		inputs[key] = value
	}
	after, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"P01", "P12"} {
		if !before.stages[stage].subtract(after.stages[stage]).empty() ||
			!after.stages[stage].subtract(before.stages[stage]).empty() {
			t.Fatalf("empty registry changed %s coverage", stage)
		}
	}
}

func TestReviewedUnreachableEvidence(t *testing.T) {
	provenance := func(issuer string, digit string) policyProvenance {
		return policyProvenance{Issuer: issuer, URL: "https://example.com/" + issuer,
			SHA: strings.Repeat(digit, 64), Checked: "2026-12-17T12:00:00Z"}
	}
	negative := false
	observation := func(issuer, digit, egress string, asn uint32) policyRFObservation {
		return policyRFObservation{policyProvenance: provenance(issuer, digit), IP: "8.8.8.8", AF: 4,
			ASN: asn, Collector: issuer, Egress: egress, Country: "RU", EgressVerified: true,
			ControlOK: true, Port: 443, Reachable: &negative, Outcome: "IP_LAYER_DENIED",
			TCP: "IP_LAYER_DENIED", HTTP: json.RawMessage("null")}
	}
	a, b := observation("one", "1", "77.88.8.8", 123), observation("two", "2", "94.140.14.14", 456)
	proof := func(cidr, scope string, observations []policyRFObservation) string {
		t.Helper()
		doc := map[string]any{"schema": "v42-ip-layer-review-v1", "cidr": cidr, "kind": "IP_LAYER_BLOCK",
			"scope": scope, "reviewed_at": "2026-12-18T12:00:00Z", "observations": observations}
		if scope == "PREFIX" {
			doc["policy"] = policyNetworkEvidence{policyProvenance: provenance("network", "3"), CIDR: cidr,
				Kind: "IP_LAYER_BLOCK", Dedicated: true, NetworkWide: true}
			doc["reviews"] = []policyNetworkReview{
				{policyProvenance: provenance("reviewone", "4"), CIDR: cidr, PolicySHA: strings.Repeat("3", 64), Approved: true, ImpactReviewed: true},
				{policyProvenance: provenance("reviewtwo", "5"), CIDR: cidr, PolicySHA: strings.Repeat("3", 64), Approved: true, ImpactReviewed: true},
			}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	read := func(t *testing.T, cidr, scope, level, evidence, expiry string) (policyInputs, error) {
		t.Helper()
		content := "cidr\tkind\tevidence\tverified_on\treview_after\tlevel\tscope\n" +
			strings.Join([]string{cidr, "IP_LAYER_BLOCK", evidence, "2026-12-18", expiry, level, scope}, "\t") + "\n"
		path := filepath.Join(t.TempDir(), "registry.tsv")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return readPolicyReviewedUnreachable(policySnapshot{AsOf: "2026-12-18", Files: map[string]policyInputFile{
			"reviewed-unreachable": {Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))},
		}})
	}
	for _, tc := range []struct {
		name, cidr, scope, level, expiry string
		observations                     []policyRFObservation
		ok                               bool
	}{
		{"host", "8.8.8.8/32", "HOST", "VERIFIED_IP_LAYER", "2026-12-18", []policyRFObservation{a, b}, true},
		{"network", "8.8.8.0/24", "PREFIX", "VERIFIED_IP_LAYER", "2026-12-19", []policyRFObservation{a, b}, true},
		{"ordinary", "8.8.8.8/32", "HOST", "ORDINARY", "2026-12-19", []policyRFObservation{a, b}, true},
		{"single", "8.8.8.8/32", "HOST", "VERIFIED_IP_LAYER", "2026-12-19", []policyRFObservation{a}, false},
		{"network single", "8.8.8.0/24", "PREFIX", "VERIFIED_IP_LAYER", "2026-12-19", []policyRFObservation{a}, false},
		{"same vantage", "8.8.8.8/32", "HOST", "VERIFIED_IP_LAYER", "2026-12-19", []policyRFObservation{a, a}, false},
		{"expired", "8.8.8.8/32", "HOST", "VERIFIED_IP_LAYER", "2026-12-17", []policyRFObservation{a, b}, false},
		{"wrong scope", "8.8.8.8/32", "PREFIX", "VERIFIED_IP_LAYER", "2026-12-19", []policyRFObservation{a, b}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets, err := read(t, tc.cidr, tc.scope, tc.level, proof(tc.cidr, tc.scope, tc.observations), tc.expiry)
			if (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, error=%v", tc.ok, err)
			}
			if tc.ok {
				key := "verified-ip-layer"
				if tc.level == "ORDINARY" {
					key = "reviewed-unreachable"
				}
				requirePolicySpace(t, sets[key], tc.cidr)
			}
		})
	}
	// Old snapshots cannot grant verified precedence even when their proof is valid.
	legacy := "cidr\tkind\tevidence\tverified_on\treview_after\n" +
		strings.Join([]string{"8.8.8.8/32", "IP_LAYER_BLOCK", proof("8.8.8.8/32", "HOST", []policyRFObservation{a, b}), "2026-12-18", "2026-12-19"}, "\t") + "\n"
	path := filepath.Join(t.TempDir(), "legacy.tsv")
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	legacySets, err := readPolicyReviewedUnreachable(policySnapshot{AsOf: "2026-12-18", Files: map[string]policyInputFile{
		"reviewed-unreachable": {Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(legacy)))},
	}})
	if err != nil || !legacySets["verified-ip-layer"].empty() {
		t.Fatalf("legacy authority changed: %v", err)
	}
	requirePolicySpace(t, legacySets["reviewed-unreachable"], "8.8.8.8/32")
	// A stale observation cannot establish a verified host block.
	b.Checked = "2026-11-01T12:00:00Z"
	if _, err := read(t, "8.8.8.8/32", "HOST", "VERIFIED_IP_LAYER",
		proof("8.8.8.8/32", "HOST", []policyRFObservation{a, b}), "2026-12-19"); err == nil {
		t.Fatal("stale observation accepted")
	}
	if reviewPolicyRF([]policyRFObservation{a, b}, netip.MustParsePrefix("8.8.9.0/24"), time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("out-of-scope observations accepted")
	}
}
