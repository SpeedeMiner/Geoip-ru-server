package maint

import (
	"net/netip"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestRoutingVerificationTracksLaterRelease(t *testing.T) {
	old, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	newer, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("2001:db8::/32")})
	first := &replay.ReleaseManifest{WorkflowRun: "https://github.com/owner/repo/actions/runs/10", RunAttempt: 1}
	second := &replay.ReleaseManifest{WorkflowRun: "https://github.com/owner/repo/actions/runs/11", RunAttempt: 1}
	policies := map[string]string{"direct.example": "DIRECT_REQUIRED", "proxy.example": "PROXY_REQUIRED"}
	findings := []map[string]any{{"domain": "direct.example", "family": "ipv6", "ip": "2001:db8::1", "outcome": "FN"}, {"domain": "proxy.example", "family": "ipv4", "ip": "192.0.2.1", "outcome": "FP"}}
	pending := verifyRoutingFindings(nil, findings, old, first, policies)
	same := verifyRoutingFindings(pending, nil, old, first, policies)
	for _, v := range same {
		if v.Status != "WAITING_NEWER_RELEASE" {
			t.Fatalf("premature verification: %+v", v)
		}
	}
	resolved := verifyRoutingFindings(same, nil, newer, second, policies)
	if len(resolved) != 2 {
		t.Fatalf("lost findings: %+v", resolved)
	}
	for _, v := range resolved {
		if v.Status != "RESOLVED" || v.VerifiedRun != second.WorkflowRun {
			t.Fatalf("not verified: %+v", v)
		}
	}
	stillWrong := verifyRoutingFindings(same, nil, old, second, policies)
	for _, v := range stillWrong {
		if v.Status != "WAITING_FIX" {
			t.Fatalf("incorrect resolution: %+v", v)
		}
	}
	policies["direct.example"] = "DOMAIN_POLICY"
	changed := verifyRoutingFindings(same, nil, newer, second, policies)
	for _, v := range changed {
		if v.Domain == "direct.example" && v.Status != "WAITING_POLICY_REVIEW" {
			t.Fatalf("changed policy was treated as a correction: %+v", v)
		}
	}
}
