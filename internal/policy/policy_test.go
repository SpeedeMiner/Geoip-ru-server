package policy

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
	"time"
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

func TestPolicyRISOmissionRecomputesGuardSpecificity(t *testing.T) {
	provider := netip.MustParsePrefix("2001:db8::/32")
	nested := netip.MustParsePrefix("2001:db8:12::/48")
	local := netip.MustParsePrefix("2001:db8::/40")
	key := risKey{prefix: local, asn: 64500}
	index := policyBGP{
		providers:    []netip.Prefix{provider},
		risProviders: []netip.Prefix{nested},
		conflicts:    []risKey{key},
		ris:          map[risKey]risPeerCount{key: {small: 4}},
	}
	_, with := index.guardInputs(true)
	requirePolicySpace(t, with)
	_, without := index.guardInputs(false)
	requirePolicySpace(t, without, local.String())
	index.ris[key] = risPeerCount{small: 5}
	_, observed := index.guardInputs(true)
	want := policyTestSpace(local.String()).subtract(policyTestSpace(nested.String()))
	if difference := comparePolicySpace("P10", "RIS", observed, want); len(difference) != 0 {
		t.Fatalf("more-specific provider route did not retain precedence: %+v", difference)
	}
}

func TestPolicyBYOIPCannotOverrideMandatoryOrPrivate(t *testing.T) {
	inputs := policyInputs{
		"corporate-byoip":     policyTestSpace("8.8.8.0/24"),
		"private":             policyTestSpace("8.8.8.0/26"),
		"reviewed-rkn":        policyTestSpace("8.8.8.64/26"),
		"antifilter-subnet":   policyTestSpace("8.8.8.0/24"),
		"regional-exclusions": policyTestSpace("8.8.8.0/24"),
	}
	base, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, base.stages["P12"], "8.8.8.128/25")
	requirePolicySpace(t, base.stages["P08"], "8.8.8.64/26")
}

func TestPolicyHOLDExpiresAndRejectsRecoveredEpoch(t *testing.T) {
	times := func(value string) time.Time {
		t.Helper()
		stamp, err := policyUTC(value)
		if err != nil {
			t.Fatal(err)
		}
		return stamp
	}
	first := times("2026-12-12T12:00:00Z")
	scope := "8.8.8.0/24"
	entry := policyHoldEntry{
		Prefix: scope, First: first.Format(time.RFC3339), Checked: "2026-12-14T11:59:00Z",
		Decision: "SOURCE_UNAVAILABLE", Status: "SOURCE_UNAVAILABLE",
	}
	limit := first.Add(48 * time.Hour)
	if !policyHoldEpoch(entry, scope, first, limit) {
		t.Fatal("verified transient failure should reach its exact 48-hour boundary")
	}
	if policyHoldEpoch(entry, scope, first, limit.Add(time.Second)) {
		t.Fatal("later check extended an expired HOLD")
	}
	entry.Recovery = json.RawMessage(`{"scope_kind":"PREFIX","scope":"8.8.8.0/24","verified_at":"2026-12-12T12:00:00Z","confirmed_at":"2026-12-12T12:01:00Z","basis":"FIXED_INPUT_WITHOUT_RETENTION"}`)
	if policyHoldEpoch(entry, scope, first, limit) {
		t.Fatal("recovery failed to terminate the old failure epoch")
	}
	entry.First = "2026-12-13T12:00:00Z"
	if !policyHoldEpoch(entry, scope, times(entry.First), limit) {
		t.Fatal("a verified failure after recovery did not open a new epoch")
	}
	entry.Recovery = json.RawMessage("null")
	if policyHoldEpoch(entry, scope, times(entry.First), limit) {
		t.Fatal("malformed recovery marker authorized HOLD")
	}
}

func TestPolicyEvidenceRejectsDuplicateFieldsAndPins(t *testing.T) {
	var approval policyHoldApproval
	if policyUniqueJSON([]byte(`{"mandatory_evidence":{"direct-purpose":1,"direct-purpose":2}}`), &approval) == nil {
		t.Fatal("duplicate HOLD evidence accepted")
	}
	path := filepath.Join(t.TempDir(), "snapshot")
	if err := os.WriteFile(path, []byte(`{"files":{},"as_of":"2026-12-14"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicySnapshot(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("snapshot digest mismatch accepted")
	}
}

func TestPolicySnapshotAcceptsQuotesInUnquotedRegistryFields(t *testing.T) {
	data := []byte("Address Block,Name,Globally Reachable\n192.0.2.0/24,Example \"documentation\" network,False\n")
	file := filepath.Join(t.TempDir(), "iana.csv")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot := policySnapshot{Files: map[string]policyInputFile{"iana-v4": {file, fmt.Sprintf("%x", sha256.Sum256(data))}}}
	var read int
	err := snapshot.table("iana-v4", ',', []string{"Address Block", "Globally Reachable"}, func(row []string) error {
		read++
		if row[0] != "192.0.2.0/24" || row[1] != "False" {
			t.Fatalf("wrong selected IANA fields: %v", row)
		}
		return nil
	})
	if err != nil || read != 1 {
		t.Fatalf("failed to read fixture shaped like retained IANA CSV: %d, %v", read, err)
	}
	data = []byte("ASN\tPOLICY_NOTE\nAS64500\tLiteral \"quote\" in the policy note\n")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot.Files["company-policy"] = policyInputFile{file, fmt.Sprintf("%x", sha256.Sum256(data))}
	err = snapshot.table("company-policy", '\t', []string{"POLICY_NOTE"}, func(row []string) error {
		if row[0] != "Literal \"quote\" in the policy note" {
			t.Fatalf("wrong TSV value: %v", row)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPolicyRISIndexASSetRemainsGuardEvidence(t *testing.T) {
	asn, err := parsePolicyRISOrigin("0")
	if err != nil || asn != 0 {
		t.Fatal("the RIS index AS_SET marker must be retained")
	}
	for _, invalid := range []string{"AS0", "00", "-1", "4294967296"} {
		if _, err := parsePolicyRISOrigin(invalid); err == nil {
			t.Fatalf("invalid index origin was accepted: %s", invalid)
		}
	}
	provider := netip.MustParsePrefix("2001:db8::/32")
	local := netip.MustParsePrefix("2001:db8::/48")
	idx := policyBGP{
		providers: []netip.Prefix{provider},
		ris:       map[risKey]risPeerCount{{prefix: local, asn: asn}: {small: 5}},
	}
	_, protected := idx.guardInputs(true)
	requirePolicySpace(t, protected, local.String())
	_, absent := idx.guardInputs(false)
	requirePolicySpace(t, absent)
}

func TestPolicyGoldenReadsExactHostLiterals(t *testing.T) {
	data := []byte("address\tevidence_type\n8.8.8.8\tVERIFIED\n2001:4860::88\tVERIFIED\n2001:4860::/48\tSNAPSHOT_POLICY\n")
	file := filepath.Join(t.TempDir(), "golden.tsv")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot := policySnapshot{Files: map[string]policyInputFile{"golden": {file, fmt.Sprintf("%x", sha256.Sum256(data))}}}
	protected, err := readPolicyGolden(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, protected, "2001:4860::88/128")
}

func TestReviewedCDNRejectsScopedIPv6(t *testing.T) {
	for _, address := range []string{"2001:4860::88", "2001:4860::88%eth0", "2001:4860::88%eth0/64"} {
		t.Run(address, func(t *testing.T) {
			dir := t.TempDir()
			snapshot := policySnapshot{AsOf: "2026-12-16", Files: make(map[string]policyInputFile)}
			for name, content := range map[string]string{
				"operators":           "prefix\tcountry\torigin_asn\n8.8.8.0/24\tRU\tAS123\n",
				"byoip":               "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n",
				"cdn":                 "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n" + address + "\tprovider\thttps://example.com/evidence\tAS123\thttps://example.com/measurement\t2026-12-15\t2026-12-17\n",
				"regional-exclusions": "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n",
				"ipv6-exclusions":     "prefix\tassignment_country\torigin_asn\tbasis\tchecked_on\trdap_url\tgeofeed_url\n",
			} {
				path := filepath.Join(dir, name)
				data := []byte(content)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				snapshot.Files[name] = policyInputFile{path, fmt.Sprintf("%x", sha256.Sum256(data))}
			}
			inputs := make(policyInputs)
			err := readPolicyRegistries(snapshot, inputs)
			if strings.Contains(address, "%") {
				if err == nil || !strings.Contains(err.Error(), "invalid reviewed address") {
					t.Fatalf("expected scoped address rejection, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requirePolicySpace(t, inputs["reviewed-cdn"], "2001:4860::88/128")
		})
	}
}

func TestCoreP08SubnetDisappearanceWithUnchangedRU(t *testing.T) {
	inputs := policyInputs{
		"selected-regional": policyTestSpace("198.51.100.0/24", "2001:db8:1::/48"),
		"ipv6-rir":          policyTestSpace("2001:db8:1::/48"),
		"antifilter-subnet": policyTestSpace("203.0.113.0/24", "2001:db8:2::/112"),
		"core-company":      policyTestSpace("203.0.113.0/26", "2001:db8:2::/114"),
		"corporate-byoip":   policyTestSpace("203.0.113.64/26", "2001:db8:2::4000/114"),
		"local-cloud":       policyTestSpace("203.0.113.128/26", "2001:db8:2::8000/114"),
		"reviewed-rkn":      policyTestSpace("203.0.113.0/27", "2001:db8:2::/115"),
		"telegram":          policyTestSpace("203.0.113.64/27", "2001:db8:2::4000/115"),
	}
	before, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := computeAuthoritativePolicy(inputs, map[string]bool{"antifilter-subnet": true})
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, before.stages["P08"], "203.0.113.0/27", "203.0.113.64/27", "203.0.113.192/26",
		"2001:db8:2::/115", "2001:db8:2::4000/115", "2001:db8:2::c000/114")
	requirePolicySpace(t, after.stages["P08"], "203.0.113.0/27", "203.0.113.64/27",
		"2001:db8:2::/115", "2001:db8:2::4000/115")
	for _, stage := range []string{"P01", "P09", "P10", "P11", "P12", "mandatory"} {
		if diff := comparePolicySpace("test", stage, before.stages[stage], after.stages[stage]); len(diff) != 0 {
			t.Fatalf("subnet omission unexpectedly changed %s: %+v", stage, diff)
		}
	}
}

func TestReviewedOperatorTier1(t *testing.T) {
	const header = "country\tprefix\torigin_asn\n"
	const tier1 = "RU\t81.162.64.0/20\tAS198293\nRU\t91.205.216.0/22\tAS48004\nRU\t193.107.112.0/22\tAS48004\nRU\t195.18.16.0/22\tAS48004\nRU\t91.205.157.0/24\tAS48004\nRU\t192.162.160.0/22\tAS56587\nRU\t194.15.147.0/24\tAS12408\nRU\t193.111.126.0/23\tAS25118\nRU\t193.104.203.0/24\tAS50288\nRU\t91.222.48.0/22\tAS51917\n"
	want := []string{
		"81.162.64.0/20", "91.205.216.0/22", "193.107.112.0/22",
		"195.18.16.0/22", "91.205.157.0/24", "192.162.160.0/22",
		"194.15.147.0/24", "193.111.126.0/23", "193.104.203.0/24", "91.222.48.0/22",
	}
	read := func(t *testing.T, rows string) (policyInputs, error) {
		t.Helper()
		dir := t.TempDir()
		snapshot := policySnapshot{AsOf: "2026-12-17", Files: make(map[string]policyInputFile)}
		for name, content := range map[string]string{
			"operators":           header + rows,
			"byoip":               "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n",
			"cdn":                 "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n",
			"regional-exclusions": "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n",
			"ipv6-exclusions":     "prefix\tassignment_country\torigin_asn\tbasis\tchecked_on\trdap_url\tgeofeed_url\n",
		} {
			path := filepath.Join(dir, name)
			data := []byte(content)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			snapshot.Files[name] = policyInputFile{path, fmt.Sprintf("%x", sha256.Sum256(data))}
		}
		inputs := make(policyInputs)
		return inputs, readPolicyRegistries(snapshot, inputs)
	}
	t.Run("exact delta and mask precedence", func(t *testing.T) {
		inputs, err := read(t, tier1)
		if err != nil {
			t.Fatal(err)
		}
		requirePolicySpace(t, inputs["reviewed-operator"], want...)
		inputs["selected-regional"] = policyTestSpace("46.151.150.0/23", "91.210.120.0/22", "2001:db8:1::/48")
		inputs["ipv6-rir"] = policyTestSpace("2001:db8:1::/48")
		before, err := computeAuthoritativePolicy(inputs, map[string]bool{"reviewed-operator": true})
		if err != nil {
			t.Fatal(err)
		}
		after, err := computeAuthoritativePolicy(inputs, nil)
		if err != nil {
			t.Fatal(err)
		}
		requirePolicySpace(t, after.stages["P12"].subtract(before.stages["P12"]), want...)
		requirePolicySpace(t, before.stages["P12"].subtract(after.stages["P12"]))
		inputs["private"] = policyTestSpace("81.162.64.0/24")
		inputs["reviewed-rkn"] = policyTestSpace("91.205.216.0/25")
		inputs["telegram"] = policyTestSpace("193.107.112.0/24")
		inputs["antifilter-subnet"] = policyTestSpace("91.222.48.0/24")
		inputs["regional-exclusions"] = policyTestSpace("193.104.203.0/25")
		masked, err := computeAuthoritativePolicy(inputs, nil)
		if err != nil {
			t.Fatal(err)
		}
		expected := after.stages["P12"].subtract(inputs["private"], inputs["reviewed-rkn"], inputs["telegram"],
			inputs["antifilter-subnet"], inputs["regional-exclusions"])
		if diff := comparePolicySpace("test", "masked-tier1", masked.stages["P12"], expected); len(diff) != 0 {
			t.Fatalf("unexpected masked operator coverage: %+v", diff)
		}
	})
	for _, tc := range []struct {
		name string
		rows string
	}{
		{"wrong-origin", "RU\t81.162.64.0/20\tAS48004\n"},
		{"wrong-country", "KZ\t81.162.64.0/20\tAS198293\n"},
		{"neighbor", "RU\t81.162.80.0/20\tAS198293\n"},
		{"broader", "RU\t81.162.64.0/19\tAS198293\n"},
		{"unreviewed-22", "RU\t91.205.220.0/22\tAS48004\n"},
		{"overlap", tier1 + "RU\t81.162.64.0/24\tAS198293\n"},
		{"duplicate", tier1 + "RU\t91.205.157.0/24\tAS48004\n"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := read(t, tc.rows); err == nil {
				t.Fatal("unexpected operator registry acceptance")
			}
		})
	}
	t.Run("regional Tier 1 exact delta", func(t *testing.T) {
		const regional = `RU	185.114.136.0/22	AS204108
RU	193.108.38.0/23	AS20590
RU	193.30.246.0/23	AS31069
RU	194.187.28.0/24	AS31069
RU	62.122.56.0/24	AS34786
RU	62.122.57.0/24	AS34786
RU	62.122.58.0/23	AS34786
RU	62.122.60.0/24	AS34786
RU	62.122.61.0/24	AS34786
RU	62.122.62.0/24	AS34786
RU	62.122.63.0/24	AS34786
RU	194.145.216.0/23	AS34786
RU	91.224.16.0/23	AS52213
RU	31.131.139.0/24	AS52213
RU	193.23.58.0/24	AS31113
RU	31.131.128.0/21	AS48595
RU	31.131.136.0/23	AS48595
RU	31.131.138.0/24	AS48595
RU	213.108.176.0/24	AS49757
RU	213.108.177.0/24	AS49757
RU	213.108.178.0/24	AS49757
RU	213.108.179.0/24	AS49757
RU	195.178.30.0/23	AS50052
RU	178.158.128.0/18	AS50780
RU	91.219.196.0/22	AS51725
RU	91.225.220.0/22	AS51725
RU	176.111.80.0/20	AS51725
RU	91.229.216.0/24	AS57005
RU	91.229.217.0/24	AS57005
RU	91.229.218.0/24	AS57005
RU	176.100.56.0/21	AS57460
RU	91.237.108.0/24	AS57982
RU	91.237.109.0/24	AS57982
RU	91.237.110.0/24	AS57982
RU	91.237.111.0/24	AS57982
RU	91.223.112.0/24	AS197578
RU	91.224.112.0/24	AS56416
RU	185.248.128.0/23	AS31531
RU	193.16.101.0/24	AS31531
RU	194.31.168.0/24	AS31531
RU	194.31.169.0/24	AS31531
RU	194.31.170.0/24	AS31531
RU	185.248.130.0/24	AS204634
RU	185.248.131.0/24	AS204634
RU	194.31.171.0/24	AS204634
RU	95.215.164.0/22	AS197002
RU	178.212.232.0/21	AS197002
RU	5.59.222.0/24	AS200467
RU	31.135.179.0/24	AS200467
`
		want := []string{
			"185.114.136.0/22", "193.108.38.0/23", "193.30.246.0/23",
			"194.187.28.0/24", "62.122.56.0/24", "62.122.57.0/24",
			"62.122.58.0/23", "62.122.60.0/24", "62.122.61.0/24",
			"62.122.62.0/24", "62.122.63.0/24", "194.145.216.0/23",
			"91.224.16.0/23", "31.131.139.0/24", "193.23.58.0/24",
			"31.131.128.0/21", "31.131.136.0/23", "31.131.138.0/24",
			"213.108.176.0/24", "213.108.177.0/24", "213.108.178.0/24",
			"213.108.179.0/24", "195.178.30.0/23", "178.158.128.0/18",
			"91.219.196.0/22", "91.225.220.0/22", "176.111.80.0/20",
			"91.229.216.0/24", "91.229.217.0/24", "91.229.218.0/24",
			"176.100.56.0/21", "91.237.108.0/24", "91.237.109.0/24",
			"91.237.110.0/24", "91.237.111.0/24", "91.223.112.0/24",
			"91.224.112.0/24", "185.248.128.0/23", "193.16.101.0/24",
			"194.31.168.0/24", "194.31.169.0/24", "194.31.170.0/24",
			"185.248.130.0/24", "185.248.131.0/24", "194.31.171.0/24",
			"95.215.164.0/22", "178.212.232.0/21", "5.59.222.0/24",
			"31.135.179.0/24",
		}
		base, err := read(t, tier1)
		if err != nil {
			t.Fatal(err)
		}
		head, err := read(t, tier1+regional)
		if err != nil {
			t.Fatal(err)
		}
		requirePolicySpace(t, head["reviewed-operator"].subtract(base["reviewed-operator"]), want...)
		requirePolicySpace(t, base["reviewed-operator"].subtract(head["reviewed-operator"]))
		for _, inputs := range []policyInputs{base, head} {
			inputs["selected-regional"] = policyTestSpace("91.224.113.0/24", "176.124.30.0/24", "2001:db8:1::/48")
			inputs["ipv6-rir"] = policyTestSpace("2001:db8:1::/48")
		}
		before, err := computeAuthoritativePolicy(base, nil)
		if err != nil {
			t.Fatal(err)
		}
		after, err := computeAuthoritativePolicy(head, nil)
		if err != nil {
			t.Fatal(err)
		}
		added := after.stages["P12"].subtract(before.stages["P12"])
		requirePolicySpace(t, added, want...)
		requirePolicySpace(t, before.stages["P12"].subtract(after.stages["P12"]))
		if summary := summarizePolicySpace(added); summary.IPv4 != "43008" || summary.IPv6 != "0" {
			t.Fatalf("unexpected regional Tier 1 delta: %+v", summary)
		}
		// Exact equality above also rules out adjacent, Tier 2 and UNKNOWN intervals.
		head["private"] = policyTestSpace("178.158.128.0/24")
		head["reviewed-rkn"] = policyTestSpace("176.100.56.0/25")
		head["telegram"] = policyTestSpace("31.131.138.0/25")
		masked, err := computeAuthoritativePolicy(head, nil)
		if err != nil {
			t.Fatal(err)
		}
		expected := after.stages["P12"].subtract(head["private"], head["reviewed-rkn"], head["telegram"])
		if diff := comparePolicySpace("test", "masked-regional-tier1", masked.stages["P12"], expected); len(diff) != 0 {
			t.Fatalf("unexpected masked regional coverage: %+v", diff)
		}
		for _, row := range strings.Split(strings.TrimSpace(regional), "\n") {
			fields := strings.Split(row, "\t")
			if netip.MustParsePrefix(fields[1]).Bits() >= 23 {
				continue
			}
			if _, err := read(t, "RU\t"+fields[1]+"\tAS123\n"); err == nil {
				t.Fatalf("wide prefix accepted with wrong origin: %s", fields[1])
			}
			if _, err := read(t, "BY\t"+fields[1]+"\t"+fields[2]+"\n"); err == nil {
				t.Fatalf("wide prefix accepted with wrong country: %s", fields[1])
			}
		}
		for _, row := range []string{
			"RU\t178.158.192.0/18\tAS50780\n",
			"RU\t91.241.192.0/18\tAS50780\n",
			"RU\t31.131.136.0/22\tAS48595\n",
			"RU\t91.224.112.0/24\tAS56416\n",
		} {
			if _, err := read(t, regional+row); err == nil {
				t.Fatalf("unexpected registry acceptance: %q", row)
			}
		}
	})
	t.Run("upstream Tier 1 exact delta", func(t *testing.T) {
		const recovered = `RU	46.19.184.0/21	AS42065
RU	77.239.224.0/19	AS42065
RU	83.243.64.0/22	AS42065
RU	83.243.68.0/24	AS42065
RU	83.243.70.0/23	AS42065
RU	91.108.0.0/22	AS42065
RU	91.108.24.0/21	AS42065
RU	91.108.32.0/23	AS42065
RU	91.108.52.0/24	AS42065
RU	92.62.48.0/20	AS42065
RU	94.124.176.0/22	AS42065
RU	94.229.96.0/20	AS42065
RU	95.140.92.0/24	AS42065
RU	95.140.94.0/24	AS42065
RU	95.161.0.0/18	AS42065
RU	95.161.88.0/22	AS42065
RU	95.161.95.0/24	AS42065
RU	95.161.96.0/23	AS42065
RU	95.161.100.0/23	AS42065
RU	95.161.102.0/23	AS42065
RU	95.161.104.0/23	AS42065
RU	95.161.125.0/24	AS42065
RU	95.161.127.0/24	AS42065
RU	185.26.74.0/24	AS42065
RU	185.51.60.0/22	AS42065
RU	188.65.64.0/21	AS42065
RU	193.218.140.0/22	AS42065
RU	212.232.64.0/20	AS42065
RU	213.21.0.0/19	AS42065
RU	213.21.48.0/20	AS42065
RU	31.185.0.0/21	AS48573
RU	185.43.8.0/22	AS48573
RU	193.29.230.0/23	AS48573
`
		want := []string{
			"46.19.184.0/21",
			"77.239.224.0/19",
			"83.243.64.0/22",
			"83.243.68.0/24",
			"83.243.70.0/23",
			"91.108.0.0/22",
			"91.108.24.0/21",
			"91.108.32.0/23",
			"91.108.52.0/24",
			"92.62.48.0/20",
			"94.124.176.0/22",
			"94.229.96.0/20",
			"95.140.92.0/24",
			"95.140.94.0/24",
			"95.161.0.0/18",
			"95.161.88.0/22",
			"95.161.95.0/24",
			"95.161.96.0/23",
			"95.161.100.0/23",
			"95.161.102.0/23",
			"95.161.104.0/23",
			"95.161.125.0/24",
			"95.161.127.0/24",
			"185.26.74.0/24",
			"185.51.60.0/22",
			"188.65.64.0/21",
			"193.218.140.0/22",
			"212.232.64.0/20",
			"213.21.0.0/19",
			"213.21.48.0/20",
			"31.185.0.0/21",
			"185.43.8.0/22",
			"193.29.230.0/23",
		}
		base, err := read(t, tier1)
		if err != nil {
			t.Fatal(err)
		}
		head, err := read(t, tier1+recovered)
		if err != nil {
			t.Fatal(err)
		}
		for _, inputs := range []policyInputs{base, head} {
			inputs["selected-regional"] = policyTestSpace("2001:db8:1::/48")
			inputs["ipv6-rir"] = policyTestSpace("2001:db8:1::/48")
		}
		before, err := computeAuthoritativePolicy(base, nil)
		if err != nil {
			t.Fatal(err)
		}
		after, err := computeAuthoritativePolicy(head, nil)
		if err != nil {
			t.Fatal(err)
		}
		added := after.stages["P12"].subtract(before.stages["P12"])
		requirePolicySpace(t, added, want...)
		requirePolicySpace(t, before.stages["P12"].subtract(after.stages["P12"]))
		if summary := summarizePolicySpace(added); summary.IPv4 != "70144" || summary.IPv6 != "0" {
			t.Fatalf("unexpected upstream Tier 1 delta: %+v", summary)
		}
		head["private"] = policyTestSpace("95.161.0.0/24")
		head["reviewed-rkn"] = policyTestSpace("77.239.224.0/25")
		head["telegram"] = policyTestSpace("91.108.24.0/25")
		head["antifilter-subnet"] = policyTestSpace("31.185.0.0/24")
		head["regional-exclusions"] = policyTestSpace("185.43.8.0/25")
		masked, err := computeAuthoritativePolicy(head, nil)
		if err != nil {
			t.Fatal(err)
		}
		expected := after.stages["P12"].subtract(head["private"], head["reviewed-rkn"], head["telegram"],
			head["antifilter-subnet"], head["regional-exclusions"])
		if diff := comparePolicySpace("test", "masked-upstream-tier1", masked.stages["P12"], expected); len(diff) != 0 {
			t.Fatalf("unexpected masked upstream coverage: %+v", diff)
		}
		for _, row := range strings.Split(strings.TrimSpace(recovered), "\n") {
			fields := strings.Split(row, "\t")
			if netip.MustParsePrefix(fields[1]).Bits() >= 23 {
				continue
			}
			if _, err := read(t, "RU\t"+fields[1]+"\tAS123\n"); err == nil {
				t.Fatalf("wide prefix accepted with wrong origin: %s", fields[1])
			}
			if _, err := read(t, "BY\t"+fields[1]+"\t"+fields[2]+"\n"); err == nil {
				t.Fatalf("wide prefix accepted with wrong country: %s", fields[1])
			}
		}
		for _, row := range []string{
			"RU\t95.161.64.0/18\tAS42065\n",
			"RU\t95.161.0.0/17\tAS42065\n",
			"RU\t31.185.8.0/21\tAS48573\n",
			"RU\t95.161.0.0/24\tAS42065\n",
		} {
			if _, err := read(t, recovered+row); err == nil {
				t.Fatalf("unexpected registry acceptance: %q", row)
			}
		}
	})
}

func TestReviewedOperatorRegistryGrowth(t *testing.T) {
	const header = "country\tprefix\torigin_asn\n"
	read := func(t *testing.T, table string) (policyInputs, error) {
		t.Helper()
		dir := t.TempDir()
		snapshot := policySnapshot{AsOf: "2026-12-17", Files: make(map[string]policyInputFile)}
		for name, content := range map[string]string{
			"operators":           table,
			"byoip":               "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n",
			"cdn":                 "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n",
			"regional-exclusions": "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n",
			"ipv6-exclusions":     "prefix\tassignment_country\torigin_asn\tbasis\tchecked_on\trdap_url\tgeofeed_url\n",
		} {
			path := filepath.Join(dir, name)
			data := []byte(content)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			snapshot.Files[name] = policyInputFile{path, fmt.Sprintf("%x", sha256.Sum256(data))}
		}
		inputs := make(policyInputs)
		return inputs, readPolicyRegistries(snapshot, inputs)
	}
	t.Run("current registry exact coverage", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "data", "v41-reviewed-operator-prefixes.tsv"))
		if err != nil {
			t.Fatal(err)
		}
		inputs, err := read(t, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, row := range strings.Split(strings.TrimSpace(string(raw)), "\n")[1:] {
			want = append(want, strings.Split(row, "\t")[1])
		}
		requirePolicySpace(t, inputs["reviewed-operator"], want...)
	})
	for _, count := range []int{214, 500} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var rows strings.Builder
			rows.WriteString(header)
			var want []string
			for i := 0; i < count; i++ {
				prefix := fmt.Sprintf("11.0.%d.0/24", i/2)
				if i%2 != 0 {
					prefix = fmt.Sprintf("2001:4860:%x::/64", i)
				}
				fmt.Fprintf(&rows, "RU\t%s\tAS123\n", prefix)
				want = append(want, prefix)
			}
			inputs, err := read(t, rows.String())
			if err != nil {
				t.Fatal(err)
			}
			requirePolicySpace(t, inputs["reviewed-operator"], want...)
		})
	}
	const wide = "RU\t81.162.64.0/20\tAS198293\n"
	inputs, err := read(t, header+wide)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, inputs["reviewed-operator"], "81.162.64.0/20")
	for _, tc := range []struct {
		name string
		rows string
	}{
		{"empty", ""},
		{"malformed", "RU\t11.0.0.0/24\n"},
		{"noncanonical", "RU\t11.0.0.1/24\tAS123\n"},
		{"country", "US\t11.0.0.0/24\tAS123\n"},
		{"asn", "RU\t11.0.0.0/24\tAS0\n"},
		{"duplicate", wide + wide},
		{"overlap", wide + "RU\t81.162.64.0/24\tAS198293\n"},
		{"wide IPv4", "RU\t11.0.0.0/22\tAS123\n"},
		{"wide IPv6", "RU\t2001:4860::/63\tAS123\n"},
		{"wrong wide origin", "RU\t81.162.64.0/20\tAS123\n"},
		{"wrong wide country", "BY\t81.162.64.0/20\tAS198293\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := read(t, header+tc.rows); err == nil {
				t.Fatal("unexpected operator registry acceptance")
			}
		})
	}
}
