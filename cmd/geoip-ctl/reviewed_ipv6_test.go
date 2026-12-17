package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestReviewedIPv6CoreContractCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hash := func(p string) string {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	space := func(values ...string) ipset.Space {
		t.Helper()
		var prefixes []netip.Prefix
		for _, v := range values {
			prefixes = append(prefixes, netip.MustParsePrefix(v))
		}
		s, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	region := write("regional.tsv", []byte("prefix\treason\n198.51.100.0/24\treviewed\n"))
	const foreign = "2a02:6b8:abcd::/48"
	v6 := write("reviewed.tsv", []byte("prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n"+
		foreign+"\tAS64500\tUS\tselected_origin_ASN\t2026-12-10\thttps://rdap.db.ripe.net/ip/"+foreign+"\thttps://example.com/geofeed\n"))
	core := write("core.txt", []byte("77.88.8.0/24\n"))
	byoip := write("v41-reviewed-corporate-byoip.tsv", []byte("prefix\tcompany\n"))
	cdn := write("v41-reviewed-reachable-cdn.tsv", []byte("address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n"+
		"198.51.100.1\tFixture\thttps://example.com/provider\tAS64500\thttps://example.com/measure\t2026-12-10\t2026-12-16\n"))
	norm := write("manifest.json", []byte(`{"schema_version":"v42-core-v1","source_profile":"core-v42"}`))
	dat := func(ru ...string) string {
		t.Helper()
		raw, err := emit.EncodeDAT(space("10.0.0.0/8", "fc00::/7"), space(ru...))
		if err != nil {
			t.Fatal(err)
		}
		return write("geoip_RU.dat", raw)
	}
	good := dat("77.88.8.0/24")
	hydraRaw, err := emit.EncodeDAT(space("198.51.100.0/24"), space(foreign))
	if err != nil {
		t.Fatal(err)
	}
	var hydra router.GeoIPList
	if err := proto.Unmarshal(hydraRaw, &hydra); err != nil {
		t.Fatal(err)
	}
	hydra.Entry[0].CountryCode, hydra.Entry[1].CountryCode = "DIRECT", "WHITELIST"
	hydraRaw, err = proto.Marshal(&hydra)
	if err != nil {
		t.Fatal(err)
	}
	hydraPath := write("hydra.dat", hydraRaw)
	manifest := func(profile, contract string, isCore bool) string {
		t.Helper()
		inputs := map[string]string{
			"reviewed_ipv6_admission_exclusions": hash(v6), "regional_admission_exclusions": hash(region),
			"corporate_core_prefixes": hash(core), "reviewed_corporate_byoip": hash(byoip),
			"reviewed_reachable_cdn": hash(cdn),
		}
		if !isCore {
			inputs["hydra_geoip"] = hash(hydraPath)
		}
		m := map[string]any{
			"schema": 2, "output_sha256": hash(good), "input_sha256": inputs, "review_as_of": "2026-12-16",
			"reviewed_reachable_cdn": map[string]any{"records": []map[string]string{{
				"address": "198.51.100.1", "provider": "Fixture", "provider_evidence": "https://example.com/provider",
				"ru_asn": "AS64500", "ru_measurement": "https://example.com/measure", "verified_on": "2026-12-10", "review_after": "2026-12-16",
			}}},
			"regional_admission_exclusions": map[string]any{"role": "exact-foreign-admission-review", "records": []map[string]string{{"prefix": "198.51.100.0/24", "reason": "reviewed"}}},
			"reviewed_ipv6_admission_exclusions": map[string]any{"role": "exact-foreign-admission-review", "records": []map[string]string{{
				"prefix": foreign, "origin_asn": "AS64500", "assignment_country": "US", "basis": "selected_origin_ASN",
				"checked_on": "2026-12-10", "rdap_url": "https://rdap.db.ripe.net/ip/" + foreign, "geofeed_url": "https://example.com/geofeed",
			}}},
		}
		if profile != "" {
			m["source_profile"], m["pipeline_contract"] = profile, contract
			m["normalized_manifest_sha256"] = hash(norm)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return write("candidate.json", raw)
	}
	check := func(man string, want bool, extra ...string) {
		t.Helper()
		args := []string{"reviewed-ipv6", "--table", v6, "--regional-table", region, "--core", core, "--manifest", man, "--geoip", good}
		var out, stderr bytes.Buffer
		got := runValidate(append(args, extra...), &out, &stderr)
		if (got == exitOK) != want {
			t.Fatalf("want pass=%v, code=%d: %s %s", want, got, out.String(), stderr.String())
		}
	}
	m := manifest("v42-authoritative-core", "v42-core-v1", true)
	check(m, true, "--normalized", dir)
	check(m, true, "--normalized", dir, "--hydra", filepath.Join(dir, "nonexistent.dat"))
	check(m, false)
	mixed := manifest("v42-authoritative-core", "v42-core-v1", false)
	check(mixed, false, "--normalized", dir)
	m = manifest("v42-authoritative-core", "v42-normalized-v1", false)
	check(m, false)
	check(m, true, "--hydra", hydraPath)
	if err := os.WriteFile(hydraPath, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(m, false, "--hydra", hydraPath)
	write("hydra.dat", hydraRaw)
	m = manifest("", "", false)
	check(m, true, "--hydra", hydraPath)
	check(m, false)
	dat("77.88.8.0/24", "198.51.100.1/32")
	m = manifest("v42-authoritative-core", "v42-core-v1", true)
	check(m, true, "--normalized", dir) // Reviewed CDN remains a valid exact exception.
	dat("77.88.8.0/24", "198.51.100.0/24", foreign)
	m = manifest("v42-authoritative-core", "v42-core-v1", true)
	check(m, false, "--normalized", dir)
	m = manifest("", "", false)
	check(m, true, "--hydra", hydraPath) // Historical Hydra exemptions retained.
	m = manifest("v42-authoritative-core", "v42-normalized-v1", false)
	check(m, false, "--hydra", hydraPath)
	dat("77.88.8.0/24")
	m = manifest("v42-authoritative-core", "v42-core-v1", true)
	raw, err := os.ReadFile(m)
	if err != nil {
		t.Fatal(err)
	}
	write("candidate.json", []byte(strings.Replace(string(raw), "\"review_as_of\":\"2026-12-16\"", "\"review_as_of\":\"2026-12-17\"", 1)))
	check(m, false, "--normalized", dir) // Expired reviewed CDN evidence fails.
}
