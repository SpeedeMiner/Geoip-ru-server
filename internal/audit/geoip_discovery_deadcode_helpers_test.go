package audit

import (
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"io"
	"net/netip"
	"strconv"
)

// Only geoname_id (located country) is used, never registered or represented.
func parseMaxMindCountry(locations, ipv4, ipv6 []byte) (map[string]ipset.Space, error) {
	r, c, err := geoIPColumns(locations, "geoname_id", "locale_code", "country_iso_code")
	if err != nil {
		return nil, err
	}
	countries := map[string]string{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(countries) >= 100000 || rec[c[1]] != "en" {
			return nil, errGeoIPCSV
		}
		id := rec[c[0]]
		n, err := strconv.ParseUint(id, 10, 32)
		country, ok := geoIPCountry(rec[c[2]])
		if err != nil || n == 0 || !ok {
			return nil, errGeoIPCSV
		}
		if old, exists := countries[id]; exists && old != country {
			return nil, errGeoIPCSV
		}
		countries[id] = country
	}
	if len(countries) == 0 {
		return nil, errGeoIPCSV
	}
	var rows []geoIPRange
	for i, raw := range [][]byte{ipv4, ipv6} {
		r, c, err := geoIPColumns(raw, "network", "geoname_id", "registered_country_geoname_id", "represented_country_geoname_id")
		if err != nil {
			return nil, err
		}
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(rows) >= 4000000 {
				return nil, errGeoIPCSV
			}
			p, err := netip.ParsePrefix(rec[c[0]])
			if err != nil || p != p.Masked() || p.Addr().Is4() != (i == 0) || p.Addr().Is4In6() {
				return nil, errGeoIPCSV
			}
			id := rec[c[1]]
			if id != "" {
				n, err := strconv.ParseUint(id, 10, 32)
				if err != nil || n == 0 {
					return nil, errGeoIPCSV
				}
			}
			country := countries[id]
			if country == "" {
				country = "UNKNOWN"
			}
			a := p.Addr()
			var end netip.Addr
			if a.Is4() {
				v, _ := ipset.Uint32FromAddr(a)
				end = ipset.AddrFromUint32(v | (^uint32(0) >> p.Bits()))
			} else {
				v, _ := ipset.Uint128FromAddr(a)
				end = ipset.AddrFromUint128(v.BlockEnd(128 - p.Bits()))
			}
			rows = append(rows, geoIPRange{a, end, country})
		}
	}
	return geoIPSpaces(rows)
}
