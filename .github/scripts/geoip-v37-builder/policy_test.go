package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func policyTestSpace(prefixes ...string) policySpace {
	var space policySpace
	for _, prefix := range prefixes {
		space = addPolicyPrefix(space, netip.MustParsePrefix(prefix))
	}
	return normalizePolicySpace(space)
}

func requirePolicySpace(t *testing.T, got policySpace, expected ...string) {
	t.Helper()
	want := policyTestSpace(expected...)
	if diff := comparePolicySpace("test", "stage", got, want); len(diff) != 0 {
		t.Fatalf("unexpected policy set: %+v", diff)
	}
}

func TestPolicySpaceBoundaries(t *testing.T) {
	full := policyTestSpace("0.0.0.0/1", "8000::/1").
		union(policyTestSpace("128.0.0.0/1", "::/1", "255.255.255.255/32", "ffff::/16"))
	requirePolicySpace(t, full, "0.0.0.0/0", "::/0")
	summary := summarizePolicySpace(full)
	if summary.IPv4 != "4294967296" || summary.IPv6 != "340282366920938463463374607431768211456" {
		t.Fatalf("unexpected size: %+v", summary)
	}
	requirePolicySpace(t, full.intersect(policyTestSpace("0.0.0.0/32", "::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")),
		"0.0.0.0/32", "::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
	gap := full.subtract(policyTestSpace("0.0.0.0/1", "255.255.255.255/32", "::/0"))
	summary = summarizePolicySpace(gap)
	if summary.IPv4 != "2147483647" || summary.IPv6 != "0" {
		t.Fatalf("unexpected boundary subtraction: %+v", summary)
	}
	requirePolicySpace(t, gap.intersect(policyTestSpace("255.255.255.254/31")), "255.255.255.254/32")
}

func TestAuthoritativePolicyPrecedence(t *testing.T) {
	inputs := policyInputs{
		"private":                  policyTestSpace("192.0.2.64/26", "2001:db8::/126"),
		"selected-regional":        policyTestSpace("192.0.2.0/24", "2001:db8::/124"),
		"core-company":             policyTestSpace("192.0.2.0/25"),
		"telegram":                 policyTestSpace("192.0.2.0/27"),
		"reviewed-rkn":             policyTestSpace("192.0.2.32/27"),
		"antifilter-subnet":        policyTestSpace("192.0.2.0/25"),
		"static-override":          policyTestSpace("2001:db8::/125"),
		"global-providers":         policyTestSpace("192.0.2.0/24", "2001:db8::/124"),
		"global-origin-exceptions": policyTestSpace("192.0.2.128/26", "2001:db8::8/125"),
		"ipv6-ris":                 policyTestSpace("2001:db8::9/128"),
		"verified-hold":            policyTestSpace("192.0.2.192/26"),
	}
	base, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, base.stages["P08"], "192.0.2.0/26")
	requirePolicySpace(t, base.stages["P10"], "192.0.2.192/26")
	requirePolicySpace(t, base.stages["P12"], "192.0.2.128/26", "2001:db8::4/126", "2001:db8::8/125")
	changed, err := computeAuthoritativePolicy(inputs, map[string]bool{"telegram": true, "global-guard": true})
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, changed.stages["P12"], "192.0.2.0/27", "192.0.2.128/25", "2001:db8::4/126", "2001:db8::8/125")
	requirePolicySpace(t, base.stages["P12"], "192.0.2.128/26", "2001:db8::4/126", "2001:db8::8/125")
}

func TestPolicyIPv6GuardWholeCIDRs(t *testing.T) {
	routes := policyTestSpace("::/0")
	got := unobservedPolicyIPv6(routes[1], policyTestSpace("::1/128")[1])
	if len(got) != 0 {
		t.Fatal("positive evidence must preserve the entire /0")
	}
	if got := unobservedPolicyIPv6(routes[1], nil).size(); got != "340282366920938463463374607431768211456" {
		t.Fatalf("unexpected full-family removal: %s", got)
	}
	routes = policyTestSpace("2001:db8::/125", "2001:db8::8/126", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
	got = unobservedPolicyIPv6(routes[1], policyTestSpace("2001:db8::b/128")[1])
	requirePolicySpace(t, policySpace{nil, got}, "2001:db8::/125", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
}

func writePolicyTestFile(t *testing.T, name, payload string) []string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name+".tsv")
	if err := os.WriteFile(file, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	return []string{"--" + name, file, "--" + name + "-sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
}

func TestPolicyShadowCLI(t *testing.T) {
	var fixture strings.Builder
	evidence := map[string]string{"selected-core": "192.0.2.0/25", "core-company": "192.0.2.0/25",
		"reviewed-rkn": "192.0.2.0/26", "ipv6-ris": "2001:db8::/64", "ipv6-rir": "2001:db8::/64",
		"ipv6-ipverse": "2001:db8::/64"}
	for _, operand := range policyOperands {
		prefix := evidence[operand.name]
		if prefix == "" {
			prefix = "-"
		}
		fmt.Fprintf(&fixture, "%s\t%s\n", operand.name, prefix)
	}
	args := writePolicyTestFile(t, "inputs", fixture.String())
	run := func(command string, args ...string) (policyReport, error) {
		t.Helper()
		var buffer bytes.Buffer
		err := runPolicyShadowCLI(command, args, &buffer)
		var report policyReport
		if buffer.Len() != 0 {
			if decode := json.Unmarshal(buffer.Bytes(), &report); decode != nil {
				t.Fatal(decode)
			}
		}
		return report, err
	}
	shadow, err := run("policy-shadow", args...)
	if err != nil {
		t.Fatal(err)
	}
	a, err := run("source-loo", append(slices.Clone(args), "--workers=1", "--case=core-origin,reviewed-rkn", "--case=ris-raw", "--case=reviewed-rkn")...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := run("source-loo", append(slices.Clone(args), "--workers=4", "--case=reviewed-rkn", "--case=ris-raw", "--case=reviewed-rkn,core-origin")...)
	if err != nil {
		t.Fatal(err)
	}
	if a.Baseline.Stages["P12"] != shadow.Baseline.Stages["P12"] {
		t.Fatal("subcommands disagree on baseline")
	}
	encodedA, _ := json.Marshal(a)
	encodedB, _ := json.Marshal(b)
	if !bytes.Equal(encodedA, encodedB) {
		t.Fatal("scenario order or worker count changed report")
	}
	if a.Scenarios[2].Status != "not_implemented" || a.Scenarios[2].Deltas != nil {
		t.Fatal("unimplemented raw case received a numeric delta")
	}
	bad := append([]string(nil), args...)
	bad[3] = strings.Repeat("0", 64)
	if _, err := run("policy-shadow", bad...); err == nil {
		t.Fatal("invalid SHA-256 accepted")
	}
	if _, err := run("policy-shadow", writePolicyTestFile(t, "inputs", "private\t192.0.2.0/24\n")...); err == nil {
		t.Fatal("missing required operand accepted")
	}
}

func TestPolicyOracleRejectsEqualCountAtWrongAddresses(t *testing.T) {
	goResult := policyTestSpace("192.0.2.0/26", "2001:db8::/64")
	oracle := policyTestSpace("192.0.2.64/26", "2001:db8:0:1::/64")
	diffs := comparePolicySpace("P12", "stage", goResult, oracle)
	if len(diffs) != 1 || diffs[0].GoOnly != [2]string{"64", "18446744073709551616"} ||
		diffs[0].PythonOnly != diffs[0].GoOnly {
		t.Fatalf("expected equal-sized, nonzero bidirectional differences: %+v", diffs)
	}
}
