package audit

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGeoIPCountryParsers(t *testing.T) {
	db := "198.18.0.1,198.18.0.3,RU\n198.18.0.2,198.18.0.4,RU\n198.18.1.0,198.18.1.255,BY\n2001:db8::1,2001:db8::3,KZ\n2001:db8:1::,2001:db8:1::ff,ZZ\n"
	s, err := parseDBIPCountry([]byte(db))
	if err != nil || s["RU"].V4.Count() != "4" || s["BY"].V4.Count() != "256" || s["KZ"].V6.Count() != "3" || s["UNKNOWN"].V6.Count() != "256" {
		t.Fatalf("incorrect DB-IP range conversion: %v", err)
	}
	boundary, err := parseDBIPCountry([]byte("0.0.0.0,255.255.255.255,RU\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,KZ\n"))
	if err != nil || boundary["RU"].V4.Count() != "4294967296" || boundary["KZ"].V6.Count() != "340282366920938463463374607431768211456" {
		t.Fatal("inclusive address-space boundary lost")
	}
	for _, invalid := range []string{"", "198.18.0.0,198.18.0.1,RU\n", db + "198.18.0.3,198.18.0.4,KZ\n", db + "2001:db8::3,2001:db8::1,RU\n", db + "198.18.0.0,2001:db8::1,RU\n", db + "garbage,garbage,US\n"} {
		if _, err := parseDBIPCountry([]byte(invalid)); err == nil {
			t.Fatal("invalid DB-IP accepted")
		}
	}
	loc := []byte("geoname_id,locale_code,country_iso_code\n1,en,RU\n2,en,BY\n3,en,KZ\n")
	head := "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id\n"
	v4 := []byte(head + "198.18.0.0/24,1,2,3\n198.18.1.0/24,,1,3\n198.18.2.0/24,999,1,3\n")
	v6 := []byte(head + "2001:db8::/32,3,1,2\n")
	s, err = parseMaxMindCountry(loc, v4, v6)
	if err != nil || s["RU"].V4.Count() != "256" || s["BY"].V4.Count() != "0" || s["KZ"].V6.Count() != "79228162514264337593543950336" || s["UNKNOWN"].V4.Count() != "512" {
		t.Fatalf("incorrect GeoLite located-country mapping: %v", err)
	}
	for _, invalid := range []string{head, head + "198.18.0.1/24,1,2,3\n", head + "2001:db8::/32,1,2,3\n", string(v4) + "198.18.0.0/25,2,1,3\n"} {
		if _, err := parseMaxMindCountry(loc, []byte(invalid), v6); err == nil {
			t.Fatal("invalid GeoLite blocks accepted")
		}
	}
}

func TestGeoIPDiscoveryPinnedAggregate(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write([]byte("198.18.0.0,198.18.0.255,RU\n2001:db8::,2001:db8::ff,KZ\n")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"dbip-country-lite.csv.gz": buf.Bytes(),
		"GeoLite2-Country-Locations-en.csv": []byte("geoname_id,locale_code,country_iso_code\n1,en,RU\n2,en,KZ\n"),
		"GeoLite2-Country-Blocks-IPv4.csv":  []byte("network,geoname_id,registered_country_geoname_id,represented_country_geoname_id\n198.18.0.128/25,1,,\n"),
		"GeoLite2-Country-Blocks-IPv6.csv":  []byte("network,geoname_id,registered_country_geoname_id,represented_country_geoname_id\n2001:db8::/121,2,,\n")}
	// Both new sources are available but do not overlap the RU/KZ fixture.
	networkCSV := []byte("network,country_code,asn\n198.19.0.0/24,US,AS1\n2001:db8:2::/48,US,AS2\n")
	var zipBuf, ipinfoBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	entry, err := zw.Create("ip-to-country.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(networkCSV); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(&ipinfoBuf)
	if _, err := gz.Write(networkCSV); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	files["ip-to-country.csv.zip"] = zipBuf.Bytes()
	files["ipinfo_lite.csv.gz"] = ipinfoBuf.Bytes()
	pins := map[string]geoIPPin{}
	for file, raw := range files {
		name := "maxmind"
		switch file {
		case "dbip-country-lite.csv.gz":
			name = "dbip"
		case "ip-to-country.csv.zip":
			name = "iplocate"
		case "ipinfo_lite.csv.gz":
			name = "ipinfo"
		}
		p := pins[name]
		if p.Files == nil {
			p = geoIPPin{AsOf: "2026-12-01", ObservedAt: now.Format(time.RFC3339), Files: map[string]string{}}
		}
		if name == "iplocate" {
			p.Revision = strings.Repeat("a", 40)
		}
		p.Files[file] = testSHA256(raw)
		pins[name] = p
		if err := os.WriteFile(filepath.Join(dir, file), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip-inputs.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	var legacy []DiscoveryObservation
	for _, s := range positiveDiscoverySources {
		legacy = append(legacy, DiscoveryObservation{Source: s.id, Status: "AVAILABLE", space: positiveFixtureSpace(t, "198.18.0.128/26")})
	}
	ru := positiveFixtureSpace(t, "198.18.0.0/26")
	private := positiveFixtureSpace(t, "198.18.0.64/27")
	hard := positiveFixtureSpace(t, "198.18.0.96/27")
	run := func(local bool, digest string, at time.Time) *geoIPDiscoveryReport {
		return analyzeGeoIPDiscovery(dir, digest, local, at, legacy, ru, private, hard, nil, false, false, discoveryReviewInputs{asOf: at})
	}
	pub := run(false, testSHA256(raw), now)
	m := pub.Countries["dbip-RU"]
	if pub.ComparisonComplete || pub.Inputs["maxmind"].Availability != "NOT_MEASURED" || m.Full.IPv4 != "256" || m.Eligible.IPv4 != "128" || m.Unique != nil || pub.MarginalVsLegacy["dbip-RU"].IPv4 != "64" || pub.AvailableUnique["dbip-RU"].IPv4 != "64" {
		t.Fatal("incorrect public partial aggregate")
	}
	local := run(true, testSHA256(raw), now)
	if len(local.LocalCandidateGroups["dbip-RU/IPv4/UNKNOWN"]) == 0 || len(pub.LocalCandidateGroups) != 0 {
		t.Fatal("local candidate group missing or leaked")
	}
	if !local.ComparisonComplete || local.Countries["dbip-KZ"].Unique.IPv6 != "128" || local.Countries["dbip-RU"].Unique.IPv4 != "0" || local.Countries["maxmind-KZ"].Unknown.IPv6 != "128" {
		t.Fatal("incorrect private exact comparison")
	}
	legacy[0].Status = "UNKNOWN"
	partial := run(true, testSHA256(raw), now)
	if partial.ComparisonComplete || len(partial.MarginalVsLegacy) != 0 || partial.Countries["dbip-RU"].Unique != nil {
		t.Fatal("partial comparison reported exact marginal/unique")
	}
	if run(true, strings.Repeat("0", 64), now).Inputs["dbip"].Availability != "CORRUPT" || run(true, testSHA256(raw), now.Add(60*24*time.Hour)).Inputs["maxmind"].Availability != "STALE" {
		t.Fatal("invalid provenance or stale database accepted")
	}
	output, _ := json.Marshal(pub)
	for _, secret := range []string{"198.18.", "2001:db8", testSHA256(files["GeoLite2-Country-Blocks-IPv4.csv"]), "GeoLite2-Country-Blocks"} {
		if strings.Contains(string(output), secret) {
			t.Fatal("public report leaks restricted rows or pins")
		}
	}
}

func TestNetworkCountry(t *testing.T) {
	head := "network,country_code,asn\n"
	raw := head + "198.18.0.0/24,RU,AS123\n198.19.0.1,BY,AS456\n2001:db8::/48,KZ,AS789\n"
	s, err := parseNetworkCountry([]byte(raw))
	if err != nil || s["RU"].V4.Count() != "256" || s["BY"].V4.Count() != "1" || s["KZ"].V6.Count() != "1208925819614629174706176" {
		t.Fatal("invalid network country conversion", err)
	}
	for _, invalid := range []string{head, raw + "198.18.0.0/25,KZ,AS1\n", raw + "198.18.0.1/24,RU,AS1\n", raw + "::ffff:198.18.0.1/128,RU,AS1\n"} {
		if _, err := parseNetworkCountry([]byte(invalid)); err == nil {
			t.Fatal("invalid network accepted")
		}
	}
}
