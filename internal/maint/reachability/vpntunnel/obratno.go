package vpntunnel

import (
	"context"
	"errors"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	vpnObratnoHost            = "vpnobratno.info"
	vpnObratnoListURL         = "https://vpnobratno.info/russia_server_list.html"
	vpnObratnoListMaxBytes    = 2 * 1024 * 1024
	vpnObratnoProfileMaxBytes = 64000
	vpnObratnoDownloadLimit   = 48
)

var (
	vpnObratnoHrefRe    = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>` + "`" + `]+))`)
	vpnObratnoProfileRe = regexp.MustCompile(`(?i)^/servers/(vpn[0-9]+\.opengw\.net)/(vpn[0-9]+\.opengw\.net)_(ddns|ip)_(udp|tcp)\.ovpn$`)
	vpnObratnoHostRe    = regexp.MustCompile(`^vpn[0-9]+\.opengw\.net$`)
)

var vpnObratnoVariantOrder = map[string]int{
	"ip_udp":   0,
	"ddns_udp": 1,
	"ip_tcp":   2,
	"ddns_tcp": 3,
}

type vpnObratnoLink struct {
	Hostname    string
	AddressMode string
	Transport   string
	Variant     string
	URL         string
}

func vpnObratnoTrustedURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "https") ||
		!strings.EqualFold(u.Hostname(), vpnObratnoHost) ||
		(u.Port() != "" && u.Port() != "443") ||
		u.User != nil {
		return nil, errors.New("VPNObratno URL is not on trusted HTTPS origin")
	}
	return u, nil
}

func vpnObratnoParseListing(html string) []vpnObratnoLink {
	base, err := url.Parse(vpnObratnoListURL)
	if err != nil {
		return nil
	}
	seenURL := map[string]bool{}
	byHost := map[string][]vpnObratnoLink{}
	var hostOrder []string

	for _, match := range vpnObratnoHrefRe.FindAllStringSubmatch(html, -1) {
		href := match[1]
		if href == "" {
			href = match[2]
		}
		if href == "" {
			href = match[3]
		}
		href = strings.TrimSpace(href)
		if href == "" {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if _, err := vpnObratnoTrustedURL(abs.String()); err != nil {
			continue
		}
		if abs.RawQuery != "" || abs.Fragment != "" {
			continue
		}
		pm := vpnObratnoProfileRe.FindStringSubmatch(abs.Path)
		if len(pm) != 5 {
			continue
		}
		h1, h2 := strings.ToLower(pm[1]), strings.ToLower(pm[2])
		if h1 != h2 {
			continue
		}
		addrMode := strings.ToLower(pm[3])
		transport := strings.ToLower(pm[4])
		variant := addrMode + "_" + transport
		if _, ok := vpnObratnoVariantOrder[variant]; !ok {
			continue
		}
		profileURL := "https://" + vpnObratnoHost + abs.Path
		if seenURL[profileURL] {
			continue
		}
		seenURL[profileURL] = true
		link := vpnObratnoLink{
			Hostname:    h1,
			AddressMode: addrMode,
			Transport:   transport,
			Variant:     variant,
			URL:         profileURL,
		}
		if _, exists := byHost[h1]; !exists {
			hostOrder = append(hostOrder, h1)
		}
		byHost[h1] = append(byHost[h1], link)
	}

	// Interleave variants across hostnames (ip_udp -> ddns_udp -> ip_tcp -> ddns_tcp)
	// so bounded discovery sees one preferred profile per server before alternatives.
	for _, h := range hostOrder {
		sort.SliceStable(byHost[h], func(i, j int) bool {
			return vpnObratnoVariantOrder[byHost[h][i].Variant] < vpnObratnoVariantOrder[byHost[h][j].Variant]
		})
	}
	variants := []string{"ip_udp", "ddns_udp", "ip_tcp", "ddns_tcp"}
	ordered := make([]vpnObratnoLink, 0, len(seenURL))
	for _, v := range variants {
		for _, h := range hostOrder {
			for _, item := range byHost[h] {
				if item.Variant == v {
					ordered = append(ordered, item)
				}
			}
		}
	}
	return ordered
}

func vpnObratnoResolveServerIP(ctx context.Context, expectedHost, remoteHost, addrMode string, lookup func(context.Context, string) ([]string, error)) (string, error) {
	expected := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."))
	if !vpnObratnoHostRe.MatchString(expected) {
		return "", errors.New("unsupported VPNObratno server hostname")
	}
	remote := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(remoteHost), "."))
	switch addrMode {
	case "ip":
		if !vpnPublicExit(remote) {
			return "", errors.New("VPNObratno IP profile remote is not a public IPv4")
		}
		return remote, nil
	case "ddns":
		if remote != expected {
			return "", errors.New("VPNObratno DDNS profile remote does not match listing hostname")
		}
		if lookup == nil {
			lookup = vpnObratnoLookupIPv4
		}
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := lookup(dctx, expected)
		if err != nil {
			return "", err
		}
		for _, ip := range ips {
			if vpnPublicExit(ip) {
				return ip, nil
			}
		}
		return "", errors.New("VPNObratno DDNS hostname resolved no public IPv4")
	default:
		return "", errors.New("unsupported VPNObratno address mode")
	}
}

func vpnObratnoLookupIPv4(ctx context.Context, host string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if v4 := a.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	sort.Strings(out)
	return out, nil
}
