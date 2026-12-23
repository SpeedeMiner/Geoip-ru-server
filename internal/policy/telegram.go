package policy

import (
	"errors"
	"net/netip"
	"os"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// ReadOfficialTelegram returns the exact validated feed records, before any union.
func ReadOfficialTelegram(path string) ([]netip.Prefix, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseOfficialTelegram(raw)
}

// ParseOfficialTelegram validates the exact records from an official feed snapshot.
func ParseOfficialTelegram(raw []byte) ([]netip.Prefix, error) {
	if len(raw) == 0 || len(raw) > 16384 {
		return nil, errors.New("invalid Telegram feed size")
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	var v4, v6 bool
	for line := range strings.FieldsFuncSeq(string(raw), func(r rune) bool { return r == '\r' || r == '\n' }) {
		p, err := netip.ParsePrefix(line)
		if err != nil || p != p.Masked() || replay.FormatPrefixPython(p) != line ||
			seen[p] || !policyGlobalPrefix(p) {
			return nil, errors.New("invalid or duplicate Telegram feed record")
		}
		if p.Addr().Is4() {
			if p.Bits() < 16 {
				return nil, errors.New("overly broad Telegram IPv4 prefix")
			}
			v4 = true
		} else {
			if p.Bits() < 24 {
				return nil, errors.New("overly broad Telegram IPv6 prefix")
			}
			v6 = true
		}
		seen[p] = true
		prefixes = append(prefixes, p)
	}
	if !v4 || !v6 {
		return nil, errors.New("Telegram feed must contain both IPv4 and IPv6")
	}
	return prefixes, nil
}
