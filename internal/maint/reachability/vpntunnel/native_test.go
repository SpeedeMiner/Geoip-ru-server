package vpntunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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

func TestRuntimeBinaryFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want bool
	}{
		{name: "executable", mode: 0700, want: true},
		{name: "non-executable", mode: 0600},
		{name: "directory", mode: os.ModeDir | 0700},
		{name: "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "openvpn")
			switch {
			case tc.mode.IsDir():
				if err := os.Mkdir(path, tc.mode.Perm()); err != nil {
					t.Fatal(err)
				}
			case tc.mode != 0:
				if err := os.WriteFile(path, nil, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			lookup := func(name string) (string, error) {
				if name == "openvpn" {
					return "", os.ErrNotExist
				}
				return name, nil
			}
			if got := runtimeAvailable(func() bool { return true }, lookup, t.TempDir(), dir); got != tc.want {
				t.Errorf("runtimeAvailable = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVerifyExitRequiresTwoAgreeingRUChecksAndBGP(t *testing.T) {
	const ip = "77.88.8.8"
	const bgpURL = "https://stat.ripe.net/data/network-info/data.json?resource=" + ip
	const first = `{"ip":"77.88.8.8","country":"RU","org":"AS13238 Yandex"}`
	const second = `{"ip":"77.88.8.8","cc":"RU","asn":"AS13238"}`
	const third = `{"ip":"77.88.8.8","country_code":"RU","asn":13238}`
	const bgp = `{"data":{"asns":["13238"]}}`
	for _, tc := range []struct {
		name      string
		responses []string
		requests  []string
		accepted  []string
		wantErr   string
	}{
		{
			name:      "stops after two",
			responses: []string{first, second, "", bgp},
			requests:  []string{metadataURLs[0], metadataURLs[1], bgpURL},
			accepted:  metadataURLs[:2],
		},
		{
			name:      "fallback on fetch error",
			responses: []string{"", second, third, bgp},
			requests:  append(slices.Clone(metadataURLs), bgpURL),
			accepted:  metadataURLs[1:],
		},
		{
			name:      "fallback on invalid metadata",
			responses: []string{first, `{"ip":"77.88.8.8","cc":"??"}`, third, bgp},
			requests:  append(slices.Clone(metadataURLs), bgpURL),
			accepted:  []string{metadataURLs[0], metadataURLs[2]},
		},
		{
			name:      "country conflict",
			responses: []string{first, `{"ip":"77.88.8.8","cc":"FI"}`, third, bgp},
			requests:  metadataURLs[:2],
			wantErr:   "exit identity conflict",
		},
		{
			name:      "IP conflict",
			responses: []string{first, `{"ip":"77.88.8.1","cc":"RU"}`, third, bgp},
			requests:  metadataURLs[:2],
			wantErr:   "exit identity conflict",
		},
		{
			name:      "metadata ASN conflict",
			responses: []string{first, `{"ip":"77.88.8.8","cc":"RU","asn":1234}`, third, bgp},
			requests:  metadataURLs[:2],
			wantErr:   "exit ASN conflict",
		},
		{
			name:      "BGP ASN conflict",
			responses: []string{first, second, third, `{"data":{"asns":["1234"]}}`},
			requests:  []string{metadataURLs[0], metadataURLs[1], bgpURL},
			wantErr:   "exit BGP origin conflict",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			urls := append(slices.Clone(metadataURLs), bgpURL)
			fetch := func(_ context.Context, url string, _ int64) ([]byte, error) {
				requests = append(requests, url)
				i := slices.Index(urls, url)
				if i >= 0 && tc.responses[i] != "" {
					return []byte(tc.responses[i]), nil
				}
				return nil, errors.New("endpoint unavailable")
			}
			exit, err := verifyExit(context.Background(), fetch)
			if !slices.Equal(requests, tc.requests) {
				t.Errorf("fetched %v, want %v", requests, tc.requests)
			}
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("verifyExit error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || exit.IP != ip || exit.Country != "RU" || exit.ASN != 13238 ||
				exit.BGPURL != bgpURL || !slices.Equal(exit.MetadataURLs, tc.accepted) {
				t.Fatalf("unexpected exit: %+v, %v", exit, err)
			}
		})
	}
}
