package vpntunnel

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Split the limited OpenVPN directive syntax used by the pinned profile
// reader. Malformed quoted lines are ignored, as in the upstream reader.
func vpnTunnelTokens(line string) []string {
	var tokens []string
	var word strings.Builder
	var quote rune
	started := false
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\') {
				i++
				c = runes[i]
			}
			word.WriteRune(c)
			continue
		}
		if c == '#' {
			break
		}
		if unicode.IsSpace(c) {
			if started {
				tokens = append(tokens, word.String())
				word.Reset()
				started = false
			}
			continue
		}
		started = true
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '\\' {
			if i+1 == len(runes) {
				return nil
			}
			i++
			c = runes[i]
		}
		word.WriteRune(c)
	}
	if quote != 0 {
		return nil
	}
	if started {
		tokens = append(tokens, word.String())
	}
	return tokens
}

var vpnTunnelBlockStart = regexp.MustCompile(`(?i)^<(ca|tls-auth|tls-crypt|tls-crypt-v2)>$`)
var vpnTunnelHost = regexp.MustCompile(`^([a-z0-9-]+\.)*[a-z0-9-]+$`)

func vpnTunnelInspect(config string) (vpnTunnelProfile, error) {
	p := vpnTunnelProfile{Blocks: map[string]string{}, RemoteCertKU: []string{}}
	invalid := func() (vpnTunnelProfile, error) { return vpnTunnelProfile{}, errors.New("invalid OpenVPN profile") }
	if len(config) > 64000 || !utf8.ValidString(config) || strings.ContainsRune(config, 0) {
		return invalid()
	}
	config = strings.ReplaceAll(strings.ReplaceAll(config, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(config, "\n")
	var directives [][]string
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if match := vpnTunnelBlockStart.FindStringSubmatch(line); match != nil {
			name := strings.ToLower(match[1])
			if _, exists := p.Blocks[name]; exists {
				return invalid()
			}
			block := []string{line}
			end := "</" + name + ">"
			i++
			for i < len(lines) && !strings.EqualFold(strings.TrimSpace(lines[i]), end) {
				block = append(block, lines[i])
				i++
			}
			if i == len(lines) {
				return invalid()
			}
			p.Blocks[name] = strings.Join(append(block, end), "\n")
		} else if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, ";") {
			if tokens := vpnTunnelTokens(line); len(tokens) > 0 {
				directives = append(directives, tokens)
			}
		}
	}
	var remote, proto []string
	for _, d := range directives {
		switch strings.ToLower(d[0]) {
		case "remote":
			if remote == nil {
				remote = d
			}
		case "proto":
			if proto == nil {
				proto = d
			}
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			name := strings.ToLower(d[0])
			if _, ok := p.Blocks[name]; !ok && (len(d) < 2 || !strings.EqualFold(d[1], "[inline]")) {
				return invalid()
			}
		}
	}
	if len(remote) < 3 || len(proto) < 2 || !strings.Contains(p.Blocks["ca"], "-----BEGIN CERTIFICATE-----") {
		return invalid()
	}
	p.RemoteHost = strings.ToLower(strings.TrimRight(strings.TrimSpace(remote[1]), "."))
	if len(p.RemoteHost) > 253 || !vpnTunnelHost.MatchString(p.RemoteHost) {
		return invalid()
	}
	port, err := strconv.Atoi(strings.TrimSpace(remote[2]))
	if err != nil || port < 1 || port > 65535 {
		return invalid()
	}
	p.Port = port
	switch strings.ToLower(proto[1]) {
	case "tcp", "tcp4", "tcp-client", "tcp4-client":
		p.Proto = "tcp-client"
	case "udp", "udp4":
		p.Proto = "udp"
	default:
		return invalid()
	}
	selected := func(name, pattern string) string {
		for _, d := range directives {
			if strings.EqualFold(d[0], name) && len(d) == 2 {
				if regexp.MustCompile("^(?:" + pattern + ")$").MatchString(d[1]) {
					return d[1]
				}
				return ""
			}
		}
		return ""
	}
	p.Cipher = selected("cipher", "[A-Za-z0-9_.:+-]{1,80}")
	p.Auth = selected("auth", "[A-Za-z0-9_.:+-]{1,80}")
	p.KeyDirection = selected("key-direction", "[01]")
	p.TLSVersionMin = selected("tls-version-min", `1\.[0-3]|or-highest|default`)
	p.TLSVersionMax = selected("tls-version-max", `1\.[0-3]|or-highest|default`)
	p.TLSCipher = selected("tls-cipher", "[-A-Za-z0-9_:.!@,+=/]{1,256}")
	p.TLSCiphersuites = selected("tls-ciphersuites", "[-A-Za-z0-9_:.!@,+=/]{1,256}")
	p.TLSCertProfile = selected("tls-cert-profile", "legacy|preferred")
	p.RemoteCertEKU = selected("remote-cert-eku", "[A-Za-z0-9_.: -]{1,120}")
	x509 := regexp.MustCompile(`^[A-Za-z0-9_.:,=/+ -]{1,200}$`)
	ku := regexp.MustCompile(`^0x[0-9A-Fa-f]{1,8}$`)
	for _, d := range directives {
		switch strings.ToLower(d[0]) {
		case "verify-x509-name":
			if p.VerifyX509Name != "" || (len(d) != 2 && len(d) != 3) || !x509.MatchString(d[1]) {
				continue
			}
			mode := ""
			if len(d) == 3 {
				mode = strings.ToLower(d[2])
			}
			if mode == "" || mode == "name" || mode == "subject" {
				p.VerifyX509Name = d[1]
				p.VerifyX509NameMode = mode
			}
		case "remote-cert-ku":
			if len(p.RemoteCertKU) > 0 || len(d) < 2 || len(d) > 5 {
				continue
			}
			ok := true
			for _, v := range d[1:] {
				if !ku.MatchString(v) {
					ok = false
				}
			}
			if ok {
				p.RemoteCertKU = append(p.RemoteCertKU, d[1:]...)
			}
		}
	}
	// Reject unusable inline blocks during discovery, before an attempt starts.
	if _, err := vpnTunnelConfig(p, "1.1.1.1", "auth"); err != nil {
		return invalid()
	}
	return p, nil
}
