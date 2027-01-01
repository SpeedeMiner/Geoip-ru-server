package vpntunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type vpnTunnelProfile struct {
	RemoteHost         string            `json:"remote_host"`
	Proto              string            `json:"proto"`
	Port               int               `json:"port"`
	Cipher             string            `json:"cipher"`
	Auth               string            `json:"auth"`
	KeyDirection       string            `json:"key_direction"`
	TLSVersionMin      string            `json:"tls_version_min"`
	TLSVersionMax      string            `json:"tls_version_max"`
	TLSCipher          string            `json:"tls_cipher"`
	TLSCiphersuites    string            `json:"tls_ciphersuites"`
	TLSCertProfile     string            `json:"tls_cert_profile"`
	RemoteCertEKU      string            `json:"remote_cert_eku"`
	RemoteCertKU       []string          `json:"remote_cert_ku"`
	VerifyX509Name     string            `json:"verify_x509_name"`
	VerifyX509NameMode string            `json:"verify_x509_name_mode"`
	Blocks             map[string]string `json:"blocks"`
}

func vpnTunnelConfig(p vpnTunnelProfile, ip, auth string) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || p.Port < 1 || p.Port > 65535 ||
		(p.Proto != "udp" && p.Proto != "tcp-client") || auth == "" || strings.ContainsAny(auth, "\r\n\x00") {
		return "", errors.New("invalid tunnel endpoint or authentication path")
	}
	valid := func(value, pattern string) bool {
		return value == "" || regexp.MustCompile("^(?:"+pattern+")$").MatchString(value)
	}
	for _, field := range [][2]string{
		{p.Cipher, `[A-Za-z0-9_.:+-]{1,80}`}, {p.Auth, `[A-Za-z0-9_.:+-]{1,80}`},
		{p.KeyDirection, `[01]`}, {p.TLSVersionMin, `1\.[0-3]|or-highest|default`},
		{p.TLSVersionMax, `1\.[0-3]|or-highest|default`},
		{p.TLSCipher, `[-A-Za-z0-9_:.!@,+=/]{1,256}`}, {p.TLSCiphersuites, `[-A-Za-z0-9_:.!@,+=/]{1,256}`},
		{p.TLSCertProfile, `legacy|preferred`}, {p.RemoteCertEKU, `[A-Za-z0-9_.: -]{1,120}`},
		{p.VerifyX509Name, `[A-Za-z0-9_.:,=/+ -]{1,200}`}, {p.VerifyX509NameMode, `name|subject`},
	} {
		if !valid(field[0], field[1]) {
			return "", errors.New("invalid tunnel profile option")
		}
	}
	if len(p.RemoteCertKU) > 4 {
		return "", errors.New("invalid tunnel key usage")
	}
	for _, ku := range p.RemoteCertKU {
		if ku == "" || !valid(ku, `0x[0-9A-Fa-f]{1,8}`) {
			return "", errors.New("invalid tunnel key usage")
		}
	}
	if !strings.Contains(p.Blocks["ca"], "-----BEGIN CERTIFICATE-----") {
		return "", errors.New("missing tunnel CA")
	}
	lines := []string{"client", "dev " + tunnelDevice, "proto " + p.Proto, fmt.Sprintf("remote %s %d", ip, p.Port),
		"nobind", "persist-key", "persist-tun", "remote-cert-tls server", "auth-user-pass " + strconv.Quote(auth),
		"auth-nocache", "resolv-retry infinite", "route-nopull", "script-security 1", "redirect-gateway def1",
		"connect-retry 2 5", "connect-retry-max 1", "remap-usr1 SIGTERM", "verb 4", "mute 10", "data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC"}
	if p.Cipher != "" {
		lines = append(lines, "cipher "+p.Cipher, "data-ciphers-fallback "+p.Cipher)
	}
	if p.Auth != "" {
		lines = append(lines, "auth "+p.Auth)
	}
	for _, option := range [][2]string{{"tls-version-min", p.TLSVersionMin}, {"tls-version-max", p.TLSVersionMax},
		{"tls-cipher", p.TLSCipher}, {"tls-ciphersuites", p.TLSCiphersuites}, {"tls-cert-profile", p.TLSCertProfile},
		{"remote-cert-eku", p.RemoteCertEKU}} {
		if option[1] == "" {
			continue
		}
		value := option[1]
		if option[0] == "remote-cert-eku" {
			value = strconv.Quote(value)
		}
		lines = append(lines, option[0]+" "+value)
	}
	if len(p.RemoteCertKU) > 0 {
		lines = append(lines, "remote-cert-ku "+strings.Join(p.RemoteCertKU, " "))
	}
	if p.VerifyX509Name != "" {
		line := "verify-x509-name \"" + p.VerifyX509Name + "\""
		if p.VerifyX509NameMode != "" {
			line += " " + p.VerifyX509NameMode
		}
		lines = append(lines, line)
	}
	if p.KeyDirection != "" && p.Blocks["tls-auth"] != "" {
		lines = append(lines, "key-direction "+p.KeyDirection)
	}
	for _, name := range []string{"ca", "tls-auth", "tls-crypt", "tls-crypt-v2"} {
		block, ok := p.Blocks[name]
		if !ok {
			continue
		}
		parts := strings.Split(block, "\n")
		if len(block) > 64000 || len(parts) < 3 || !strings.EqualFold(parts[0], "<"+name+">") || parts[len(parts)-1] != "</"+name+">" {
			return "", errors.New("invalid tunnel inline block")
		}
		for _, line := range parts[1 : len(parts)-1] {
			if strings.Contains(line, "<") || strings.ContainsAny(line, "\r\x00") {
				return "", errors.New("invalid tunnel inline block")
			}
		}
		lines = append(lines, block)
	}
	return strings.Join(lines, "\n") + "\n", nil
}
