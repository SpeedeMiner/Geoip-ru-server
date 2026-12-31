package asn

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestCorporatePolicyDriftRIS(t *testing.T) {
	dir := t.TempDir()
	gzipBytes := func(s string) []byte {
		t.Helper()
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := z.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	v4 := gzipBytes("64512\t192.0.2.0/24\t5\n64513\t198.51.100.0/24\t4\n")
	v6 := gzipBytes("64514\t2001:db8::/32\t10\n")
	manifest := []byte(fmt.Sprintf(`{"schema":1,"min_peers_seeing":5,"sources":{"4":{"status":"available","url":"https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz","bytes":%d,"sha256":"%x"},"6":{"status":"available","url":"https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz","bytes":%d,"sha256":"%x"}}}`, len(v4), sha256.Sum256(v4), len(v6), sha256.Sum256(v6)))
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	tw := tar.NewWriter(z)
	for _, member := range []struct {
		name string
		data []byte
	}{{"riswhois-manifest.json", manifest}, {"riswhoisdump.IPv4.gz", v4}, {"riswhoisdump.IPv6.gz", v6}} {
		if err := tw.WriteHeader(&tar.Header{Name: member.name, Mode: 0600, Size: int64(len(member.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, corporateRISArchive)
	if err := os.WriteFile(archive, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	targets := []asnMonitorTarget{
		{asn: 64512, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64513, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64514, layer: "CORPORATE", class: "CORE_CORPORATE"},
	}
	check := func() {
		t.Helper()
		report := corporatePolicyDrift(targets, nil, dir, dir, nil)
		if report["index_status"] != "LOADED" || report["index_source"] != corporateRISArchive {
			t.Fatalf("unexpected report: %+v", report)
		}
		findings := report["findings"].([]corporateDriftFinding)
		if len(findings) != 1 || findings[0].ASN != 64513 || findings[0].Type != "CORE_CORPORATE_UNANNOUNCED" {
			t.Fatalf("unexpected findings: %+v", findings)
		}
	}
	check()
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"riswhoisdump.IPv4.gz": v4, "riswhoisdump.IPv6.gz": v6} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check()
	if err := os.WriteFile(filepath.Join(dir, "riswhoisdump.IPv6.gz"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if report := corporatePolicyDrift(targets, nil, dir, dir, nil); report["index_status"] != "UNAVAILABLE" || len(report["findings"].([]corporateDriftFinding)) != 0 {
		t.Fatalf("partial input produced findings: %+v", report)
	}
}

// Set this to a release directory to validate a downloaded RIS bundle locally.
func TestCorporateRISRelease(t *testing.T) {
	dir := os.Getenv("GEOIP_CORPORATE_RIS_RELEASE_DIR")
	if dir == "" {
		t.Skip("release RIS bundle not supplied")
	}
	counts, err := readCorporateRIS(dir)
	if err != nil || len(counts) == 0 {
		t.Fatalf("origins=%d err=%v", len(counts), err)
	}
}

func TestCorporatePolicyDrift(t *testing.T) {
	targets := []asnMonitorTarget{
		{asn: 64512, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64513, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64514, layer: "CORPORATE", class: "SHARED_INFRA", note: "Shared; LOCAL_CLOUD"},
		{asn: 64515, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64516, layer: "CORPORATE", class: "CORE_CORPORATE"},
		{asn: 64517, layer: "CORPORATE", class: "SHARED_INFRA"},
	}
	counts := map[uint32][2]int{64512: {1, 0}, 64514: {0, 1}, 64515: {1, 1}, 64516: {1, 0}}
	cache := map[string]any{
		"64514": map[string]any{"verified_facts": map[string]any{"peeringdb_type": "NSP"}},
		"64515": map[string]any{"verified_facts": map[string]any{"peeringdb_type": "Content"}, "registration_country": "RU"},
		"64516": map[string]any{"verified_facts": map[string]any{"peeringdb_type": "Content"}, "registration_country": "US"},
	}
	got := evaluateCorporateDrift(targets, map[uint32]bool{64513: true}, counts, cache)
	want := map[uint32][]string{
		64513: {"CORE_CORPORATE_GLOBAL_CONFLICT", "CORE_CORPORATE_UNANNOUNCED"},
		64514: {"CORE_CORPORATE_RECLASSIFY_SHARED"},
		64516: {"CORE_CORPORATE_RECLASSIFY_SHARED"},
	}
	actual := map[uint32][]string{}
	for _, f := range got {
		actual[f.ASN] = append(actual[f.ASN], f.Type)
	}
	if len(actual) != len(want) {
		t.Fatalf("unexpected findings: %+v", got)
	}
	for asn, kinds := range want {
		if strings.Join(actual[asn], ",") != strings.Join(kinds, ",") {
			t.Fatalf("AS%d: got %v want %v", asn, actual[asn], kinds)
		}
	}
	if got := evaluateCorporateDrift(targets[:1], nil, counts, nil); len(got) != 0 {
		t.Fatalf("clean active ASN flagged: %+v", got)
	}
	if got := evaluateCorporateDrift(targets[:1], nil, nil, nil); len(got) != 0 {
		t.Fatalf("unavailable index flagged: %+v", got)
	}
}

func TestCorporateOriginIndexBinding(t *testing.T) {
	dir := t.TempDir()
	registry := filepath.Join(dir, "registry.tsv")
	index := filepath.Join(dir, "origins.txt")
	if err := os.WriteFile(registry, []byte("ASN\r\nAS64512\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sha, err := corporateCanonicalSHA(registry)
	if err != nil {
		t.Fatal(err)
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(index, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("# company_asn_registry_sha256=" + sha + "\n192.0.2.0/24 # AS64512[Example],AS64513[RIR-RU]\n2001:db8::/48 # AS64512[Example][STATIC-DIRECT]\n")
	counts, err := readCorporateOriginIndex(index, registry)
	if err != nil || counts[64512] != [2]int{1, 1} || counts[64513] != [2]int{1, 0} {
		t.Fatalf("counts=%v err=%v", counts, err)
	}
	write("# company_asn_registry_sha256=wrong\n192.0.2.0/24 # AS64512\n")
	if _, err := readCorporateOriginIndex(index, registry); err == nil {
		t.Fatal("accepted mismatched registry")
	}
	write("# company_asn_registry_sha256=" + sha + "\n")
	if _, err := readCorporateOriginIndex(index, registry); err == nil {
		t.Fatal("accepted empty index")
	}
}

// Set this to a downloaded release index to verify its registry binding locally.
func TestCorporateOriginReleaseIndex(t *testing.T) {
	path := os.Getenv("GEOIP_CORPORATE_ORIGIN_INDEX")
	if path == "" {
		t.Skip("release index not supplied")
	}
	counts, err := readCorporateOriginIndex(path, filepath.Join("..", "..", ".github", "data", "geoip_RU_company_asns.tsv"))
	if err != nil || len(counts) == 0 {
		t.Fatalf("origins=%d err=%v", len(counts), err)
	}
}

func TestASNMonitoringEvidence(t *testing.T) {
	fetch := func(endpoint string) (map[string]any, error) {
		switch {
		case strings.Contains(endpoint, "/as-overview/"):
			return map[string]any{"status": "ok", "data": map[string]any{"holder": "Example Cloud", "country": "KZ", "announced": true}}, nil
		case strings.Contains(endpoint, "/announced-prefixes/"):
			return map[string]any{"status": "ok", "data": map[string]any{"prefixes": []any{map[string]any{"prefix": "192.0.2.0/24"}, map[string]any{"prefix": "2001:db8::/48"}}}}, nil
		case strings.Contains(endpoint, "/prefix-overview/"):
			return map[string]any{"status": "ok", "data": map[string]any{"asns": []any{map[string]any{"asn": json.Number("64513")}}}}, nil
		default:
			return nil, fmt.Errorf("unexpected endpoint")
		}
	}
	hard, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")})
	if err != nil {
		t.Fatal(err)
	}
	target := asnMonitorTarget{asn: 64512, layer: "CORPORATE", group: "Example", class: "CORE_CORPORATE"}
	old := &asnSnapshot{ASN: 64512, Holder: "Old", Country: "RU", IPv4: []string{"192.0.2.0/25", "198.51.100.0/24"}, IPv6: []string{}}
	row := monitorASN(target, true, hard, old, fetch, nil, nil)
	if row.Status != "REVIEW_REQUIRED" || row.Snapshot == nil || row.Delta["added_ipv4"] != "128" || row.Delta["removed_ipv4"] != "256" || row.Delta["added_ipv6"] != "1208925819614629174706176" {
		t.Fatalf("unexpected monitoring result: %+v", row)
	}
	findings := map[string]bool{}
	for _, finding := range row.Findings {
		findings[finding["type"]] = true
	}
	for _, kind := range []string{"GLOBAL_GUARD_OVERLAP", "POSSIBLE_MIXED_HOSTING", "OWNER_CHANGED", "COUNTRY_CHANGED_SIGNAL", "HARD_EXCLUSION_OVERLAP", "NEW_PREFIXES_DETECTED", "MOAS_OR_ORIGIN_CHANGE"} {
		if !findings[kind] {
			t.Fatalf("missing finding %s", kind)
		}
	}
	badFetch := func(string) (map[string]any, error) { return nil, fmt.Errorf("unavailable") }
	if row := monitorASN(target, false, hard, old, badFetch, nil, nil); row.Status != "SOURCE_UNAVAILABLE" || row.Snapshot != nil || row.Delta != nil {
		t.Fatalf("failed source produced negative evidence: %+v", row)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if report := buildASNMonitoring(ctx, []asnMonitorTarget{target}, nil, hard, nil, fetch); report["status"] != "PARTIAL_BUDGET" || report["total_monitored"] != 0 {
		t.Fatalf("invalid deadline report: %+v", report)
	}
}

func TestASNInverseDiscovery(t *testing.T) {
	targets := []asnMonitorTarget{
		{asn: 64512, layer: "CORPORATE", group: "A", evidence: "ORG-EXAMPLE-RIPE"},
		{asn: 64513, layer: "CORPORATE", group: "B"},
		{asn: 64514, layer: "VERIFIED_SERVICE_OVERLAY"},
	}
	object := func(asn uint32, attr, handle string) map[string]any {
		return map[string]any{"type": "aut-num", "primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": fmt.Sprintf("AS%d", asn)}}}, "attributes": map[string]any{"attribute": []any{map[string]any{"name": attr, "value": handle}, map[string]any{"name": "as-name", "value": "Candidate"}}}}
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		if u.Host == "stat.ripe.net" && u.Query().Get("resource") == "AS64513" {
			return map[string]any{"status": "ok", "data": map[string]any{"records": []any{[]any{map[string]any{"key": "mnt-by", "value": "EXAMPLE-MNT"}, map[string]any{"key": "mnt-by", "value": "RIPE-NCC-HM-MNT"}}}}}, nil
		}
		handle, attr := u.Query().Get("query-string"), u.Query().Get("inverse-attribute")
		if u.Host != "rest.db.ripe.net" || u.Query().Get("type-filter") != "aut-num" || (handle != "ORG-EXAMPLE-RIPE" && handle != "EXAMPLE-MNT") {
			t.Fatalf("unexpected query %s", endpoint)
		}
		return map[string]any{"objects": map[string]any{"object": []any{object(64512, attr, handle), object(64514, attr, handle), object(64515, attr, handle), object(64516, attr, handle), object(64517, attr, "WRONG-HANDLE"), object(64516, attr, handle)}}}, nil
	}
	r := discoverASNSeeds(context.Background(), targets, map[uint32]bool{64515: true}, fetch, 20)
	rows := r["candidates"].([]map[string]any)
	if r["status"] != "PARTIAL_MIGRATION" || len(rows) != 1 || rows[0]["asn"] != uint32(64516) || rows[0]["evidence_status"] != "INSUFFICIENT" || rows[0]["automatic_admission"] != false || rows[0]["presumed_group"] != "A, B" || len(rows[0]["discovery_sources"].([]string)) != 2 {
		t.Fatalf("unexpected discovery: %+v", r)
	}
	if r["whois_seed_queries"] != 1 || r["inverse_queries"] != 2 {
		t.Fatalf("unexpected query counts: %+v", r)
	}
	bad := func(string) (map[string]any, error) { return nil, fmt.Errorf("unavailable") }
	if r := discoverASNSeeds(context.Background(), targets, nil, bad, 1); r["status"] != "SOURCE_UNAVAILABLE" || len(r["candidates"].([]map[string]any)) != 0 {
		t.Fatalf("failed source fabricated candidates: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := discoverASNSeeds(ctx, targets, nil, fetch, 20); r["status"] != "PARTIAL_BUDGET" || r["whois_seed_queries"] != 0 || r["inverse_queries"] != 0 {
		t.Fatalf("deadline ignored: %+v", r)
	}
}

func TestASNInverseDiscoveryLargeMaintainer(t *testing.T) {
	targets := []asnMonitorTarget{{asn: 64512, layer: "CORPORATE", group: "A", evidence: "GENERIC-MNT ORG-EXAMPLE-RIPE"}}
	fetch := func(endpoint string) (map[string]any, error) {
		if !strings.Contains(endpoint, "GENERIC-MNT") {
			t.Fatalf("query limit ignored: %s", endpoint)
		}
		return map[string]any{"objects": map[string]any{"object": make([]any, 101)}}, nil
	}
	r := discoverASNSeeds(context.Background(), targets, nil, fetch, 1)
	if r["inverse_queries"] != 1 || r["inverse_total"] != 2 || len(r["skipped_generic_handles"].([]string)) != 0 || len(r["candidates"].([]map[string]any)) != 0 {
		t.Fatalf("large maintainer without regional objects: %+v", r)
	}
}
