package gate

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

func TestCoreGlobalGuardExactOutput(t *testing.T) {
	space := func(values ...string) ipset.Space {
		t.Helper()
		var prefixes []netip.Prefix
		for _, value := range values {
			prefixes = append(prefixes, netip.MustParsePrefix(value))
		}
		out, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	p10 := space("192.0.2.0/25", "2001:db8::/126")
	p11 := space("2001:db8::8/126")
	pre := space("192.0.2.0/24", "2001:db8::/124")
	final := pre.Subtract(p10).Subtract(p11)
	masks := policy.CoreGuardMasks{P10: p10, P11: p11, P11Status: "APPLIED"}
	record := func(status string) map[string]json.RawMessage {
		t.Helper()
		m := map[string]json.RawMessage{}
		marshal := func(key string, v any) {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			m[key] = raw
		}
		marshal("global_infrastructure_guard", map[string]any{
			"mask_sha256":       policy.CoreGuardMaskSHA256(p10),
			"removed_addresses": map[string]string{"ipv4": p10.V4.Count(), "ipv6": p10.V6.Count()},
			"removed_cidrs":     map[string]int{"ipv4": 1, "ipv6": 1},
		})
		marshal("unobserved_non_regional_ipv6_guard", map[string]any{
			"status_code":       status,
			"mask_sha256":       policy.CoreGuardMaskSHA256(p11),
			"removed_addresses": p11.V6.Count(),
			"removed_cidrs":     1,
		})
		return m
	}
	if err := checkCoreGuardOutput(record("APPLIED"), pre, final, p10, masks); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		final, mask  ipset.Space
	}{
		{"equal-size shifted P10", "APPLIED", final, space("192.0.2.128/25", "2001:db8::/126")},
		{"equal-size shifted IPv6 P10", "APPLIED", final, space("192.0.2.0/25", "2001:db8::4/126")},
		{"P10 leak", "APPLIED", final.Union(p10), p10},
		{"P11 leak", "APPLIED", final.Union(p11), p10},
		{"SKIPPED", "SKIPPED", final, p10},
		{"UNKNOWN", "UNKNOWN", final, p10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkCoreGuardOutput(record(tc.status), pre, tc.final, tc.mask, masks); err == nil {
				t.Fatal("invalid guard output accepted")
			}
		})
	}
}
