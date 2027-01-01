package vpntunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleProfile = `client
dev tun
proto udp
remote 77.88.8.8 1194
cipher AES-128-CBC
up /some/unsafe/script
plugin /some/unsafe/plugin
redirect-gateway ipv6
<ca>
-----BEGIN CERTIFICATE-----
encoded
-----END CERTIFICATE-----
</ca>
`

func TestGateCatalogAndSanitizedConfig(t *testing.T) {
	encode := func(p string) string { return base64.StdEncoding.EncodeToString([]byte(p)) }
	csv := "*vpn_servers\r\n#HostName,IP,Score,CountryShort,OpenVPN_ConfigData_Base64\r\n" +
		"vpn1,77.88.8.8,50,RU," + encode(sampleProfile) + "\r\n" +
		"foreign,77.88.8.8,20,US," + encode(sampleProfile) + "\r\n" +
		"private,10.0.0.1,30,RU," + encode(sampleProfile) + "\r\n" +
		"mismatch,77.88.8.7,40,RU," + encode(sampleProfile) + "\r\n" +
		"malformed,77.88.8.8,60,RU," + encode(strings.ReplaceAll(sampleProfile, "</ca>", "")) + "\r\n*\r\n"
	servers, err := parseGateCatalog(csv)
	if err != nil || len(servers) != 1 || servers[0].host != "vpn1" {
		t.Fatalf("unexpected catalog %#v, %v", servers, err)
	}
	config, err := vpnTunnelConfig(servers[0].profile, servers[0].ip, "/tmp path/auth")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dev tun-v42", "remote 77.88.8.8 1194", "route-nopull", "redirect-gateway def1", "script-security 1", `auth-user-pass "/tmp path/auth"`} {
		if !strings.Contains(config, want+"\n") {
			t.Errorf("missing config line %q", want)
		}
	}
	for _, forbidden := range []string{"unsafe", "redirect-gateway ipv6"} {
		if strings.Contains(config, forbidden) {
			t.Errorf("untrusted directive survived: %q", forbidden)
		}
	}
}

func TestObratnoTrustedProfiles(t *testing.T) {
	const path = "/servers/vpn123.opengw.net/vpn123.opengw.net_ip_udp.ovpn"
	html := `<a href="` + path + `"></a>
<a href="https://evil.example` + path + `"></a>
<a href="http://vpnobratno.info` + path + `"></a>
<a href="https://vpnobratno.info:8443` + path + `"></a>
<a href="https://foo@vpnobratno.info` + path + `"></a>
<a href="` + path + `?unexpected=1"></a>
<a href="/servers/vpn1.opengw.net/vpn2.opengw.net_ip_udp.ovpn"></a>`
	url := "https://vpnobratno.info" + path
	fetch := func(_ context.Context, u string, _ int64) ([]byte, error) {
		switch u {
		case vpnObratnoListURL:
			return []byte(html), nil
		case url:
			return []byte(sampleProfile), nil
		default:
			t.Fatalf("unexpected fetch %q", u)
			return nil, errors.New("unexpected URL")
		}
	}
	links := vpnObratnoParseListing(html)
	if len(links) != 1 || links[0].URL != url {
		t.Fatalf("unexpected profile links: %+v", links)
	}
	servers, err := discoverObratno(context.Background(), fetch)
	if err != nil || len(servers) != 1 || servers[0].ip != "77.88.8.8" {
		t.Fatalf("unexpected Obratno servers: %+v, %v", servers, err)
	}
	if _, err := vpnObratnoResolveServerIP(context.Background(), "vpn123.opengw.net", "other.example", "ddns", nil); err == nil {
		t.Fatal("unrelated profile DDNS hostname was accepted")
	}
}

func TestSelectPoolUsesDistinctLongestPrefixHints(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefixes.txt")
	err := os.WriteFile(path, []byte("77.88.0.0/16 # AS100[RIR-RU]\n"+
		"77.88.8.0/24 # AS200[RIR-RU]\n"+
		"91.0.0.0/8 # AS100[RIR-RU]\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	// The released index decorates ASN tokens with their registries.
	hints := readHints(path)
	if hints[netip.MustParsePrefix("77.88.8.0/24")] != 200 {
		t.Fatalf("missing longest-prefix ASN hint: %v", hints)
	}
	pool := selectPool([]server{
		{host: "vpn1", ip: "77.88.3.1", score: 100},
		{host: "vpn2", ip: "91.0.0.1", score: 99},
		{host: "vpn3", ip: "77.88.8.8", score: 90},
		{host: "vpn1", ip: "91.0.0.2", score: 80},
	}, hints, 3)
	if len(pool) != 3 || pool[0].host != "vpn1" || pool[1].host != "vpn3" || pool[2].host != "vpn2" {
		t.Fatalf("pool did not prioritize independent origin ASNs: %+v", pool)
	}
}

func TestRuntimeUnavailable(t *testing.T) {
	lookup := func(name string) (string, error) {
		if name == "openvpn" {
			return "", os.ErrNotExist
		}
		return name, nil
	}
	if runtimeAvailable(func() bool { return true }, lookup) {
		t.Fatal("missing OpenVPN did not disable runtime")
	}
	if runtimeAvailable(func() bool { return false }, func(string) (string, error) {
		t.Fatal("lookup attempted with no TUN device")
		return "", nil
	}) {
		t.Fatal("missing TUN did not disable runtime")
	}
}

func TestVerifyExitRequiresTwoAgreeingRUChecksAndBGP(t *testing.T) {
	const ip = "77.88.8.8"
	makeFetch := func(otherCountry, origin string) catalogFetch {
		return func(_ context.Context, url string, _ int64) ([]byte, error) {
			switch url {
			case metadataURLs[0]:
				return []byte(`{"ip":"` + ip + `","country":"RU","org":"AS13238 Yandex"}`), nil
			case metadataURLs[1]:
				return []byte(`{"ip":"` + ip + `","cc":"` + otherCountry + `","asn":"AS13238"}`), nil
			case "https://stat.ripe.net/data/network-info/data.json?resource=" + ip:
				return []byte(`{"data":{"asns":["` + origin + `"]}}`), nil
			}
			return nil, errors.New("endpoint unavailable")
		}
	}
	exit, err := verifyExit(context.Background(), makeFetch("RU", "13238"))
	if err != nil || exit.IP != ip || exit.ASN != 13238 || len(exit.MetadataURLs) != 2 {
		t.Fatalf("unexpected exit: %+v, %v", exit, err)
	}
	if _, err := verifyExit(context.Background(), makeFetch("FI", "13238")); err == nil {
		t.Fatal("non-RU exit metadata accepted")
	}
	if _, err := verifyExit(context.Background(), makeFetch("RU", "1234")); err == nil {
		t.Fatal("conflicting BGP ASN accepted")
	}
}
