package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"net"
	"net/netip"

	"strconv"
	"strings"
)

func parsePythonCIDR(raw string) (prefix netip.Prefix, family int, hostBitsSet bool, err error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsRune(raw, '%') {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	if p, parseErr := netip.ParsePrefix(raw); parseErr == nil {
		fam := 6
		if p.Addr().Is4() {
			fam = 4
		}
		masked := p.Masked()
		return masked, fam, p != masked, nil
	}
	addrPart, bitsPart, hasSlash := strings.Cut(raw, "/")
	if !hasSlash {
		addr, addrErr := netip.ParseAddr(raw)
		if addrErr != nil || addr.Zone() != "" {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
		}
		fam := 6
		if addr.Is4() {
			fam = 4
		}
		return netip.PrefixFrom(addr, addr.BitLen()), fam, false, nil
	}
	addr, addrErr := netip.ParseAddr(addrPart)
	if addrErr != nil || addr.Zone() != "" {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	bits, convErr := strconv.Atoi(bitsPart)
	if !bgpindex.IsASCIIDigits(bitsPart) && addr.Is4() {
		mask, maskErr := netip.ParseAddr(bitsPart)
		if maskErr == nil && mask.Is4() {
			octets := mask.As4()
			var width int
			bits, width = net.IPMask(octets[:]).Size()
			if width == 0 {
				for i := range octets {
					octets[i] = ^octets[i]
				}
				bits, width = net.IPMask(octets[:]).Size()
			}
			if width == 32 {
				convErr = nil
			}
		}
	}
	if convErr != nil || bits < 0 || bits > addr.BitLen() ||
		(!bgpindex.IsASCIIDigits(bitsPart) && !strings.Contains(bitsPart, ".")) {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid CIDR: %q", raw)
	}
	p := netip.PrefixFrom(addr, bits)
	masked := p.Masked()
	fam := 6
	if addr.Is4() {
		fam = 4
	}
	return masked, fam, p != masked, nil
}

func parseJSONStrictInt(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	start := 0
	if b[0] == '-' {
		start = 1
	}
	if start >= len(b) {
		return 0, false
	}
	for i := start; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func withoutIntegerSeparators(token string) (string, error) {
	if strings.Contains(token, "_") {
		for i := range len(token) {
			if token[i] == '_' && (i == 0 || i == len(token)-1 ||
				!bgpindex.IsASCIIDigits(token[i-1:i]) || !bgpindex.IsASCIIDigits(token[i+1:i+2])) {
				return "", errors.New("invalid integer separator")
			}
		}
		token = strings.ReplaceAll(token, "_", "")
	}
	return token, nil
}

func parsePythonInt64(token string) (int64, error) {
	token, err := withoutIntegerSeparators(token)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(token, 10, 64)
}
