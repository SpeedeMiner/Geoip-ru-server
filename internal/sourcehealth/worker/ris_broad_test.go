package worker

import (
	"net/netip"
	"testing"
)

func TestHealthRISRegionalRoutesExcludeBroadPrefixes(t *testing.T) {
	for _, tc := range []struct {
		family int
		dump   string
		want   string
	}{
		{4, "12389\t8.0.0.0/7\t10\n12389\t9.0.0.0/8\t5\n12389\t10.0.0.0/8\t4\n", "9.0.0.0/8"},
		{6, "12389\t3000::/11\t10\n12389\t2400::/12\t5\n12389\t2600::/12\t4\n", "2400::/12"},
	} {
		path := writeHealthTest(t, "ris.gz", gzipHealthTest(t, []byte(tc.dump)))
		stats, err := parseRISStream(path, tc.family, healthMinPeers, func(risRow) {})
		if err != nil {
			t.Fatal(err)
		}
		input := &healthRISInput{Path: path, SHA256: stats.SHA256, Bytes: stats.Bytes, Counts: stats.Counts}
		var routes []netip.Prefix
		result, err := loadHealthRIS(input, tc.family, 1, func(row risRow) {
			if regionalRISRoute(row, [][2]uint64{{12389, 12389}}, map[uint32]bool{16509: true}) {
				routes = append(routes, row.prefix)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].String() != tc.want || len(result.groups[2]) != 1 {
			t.Fatalf("IPv%d: routes=%v, broad=%v", tc.family, routes, result.groups[2])
		}
	}
}

func TestHealthGuardRejectsInvalidRegistry(t *testing.T) {
	const header = "ASN\tEVIDENCE_URL\tIPVERSE_EVIDENCE\tIPVERSE_OWNER\tPOLICY\tPROVIDER\n"
	const valid = "12389\turl\tevidence\towner\tDENY_GEOIP_ONLY\tprovider\n"
	for _, data := range []string{
		"", header, header + valid + "broken\n", header + valid + valid,
		header + valid + "bad\turl\tevidence\towner\tDENY_GEOIP_ONLY\tprovider\n",
		header + valid + "\xff",
	} {
		if _, err := readHealthGuardASNs(writeHealthTest(t, "guard.tsv", []byte(data))); err == nil {
			t.Fatalf("accepted invalid registry %q", data)
		}
	}
	guards, err := readHealthGuardASNs(writeHealthTest(t, "guard.tsv", []byte(header+valid)))
	if err != nil || !guards[12389] {
		t.Fatalf("valid registry: %v, %v", guards, err)
	}
}
