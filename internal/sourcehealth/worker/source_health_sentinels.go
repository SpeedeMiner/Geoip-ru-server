package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func readHealthSentinels(path, digest string) (map[string][]netip.Addr, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return nil, &healthWorkerError{"INPUT_BINDING_MISMATCH", "routing-fixtures"}
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid routing fixture encoding")
	}
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.Comma, reader.FieldsPerRecord = '\t', -1
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	// DictReader takes the last column when a field name repeats.
	slices.Reverse(header)
	addressColumn, roleColumn := slices.Index(header, "address"), slices.Index(header, "expected")
	if addressColumn < 0 || roleColumn < 0 {
		return nil, errors.New("invalid source sentinel schema")
	}
	addressColumn, roleColumn = len(header)-1-addressColumn, len(header)-1-roleColumn
	controls := make(map[string][]netip.Addr)
	seen := make(map[netip.Addr]string)
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(row) <= max(addressColumn, roleColumn) {
			return nil, errors.New("invalid source sentinel row")
		}
		address, err := netip.ParseAddr(row[addressColumn])
		role := row[roleColumn]
		if err != nil || address.Zone() != "" || (role != "DIRECT" && role != "PROXY" && role != "PRIVATE") {
			return nil, errors.New("invalid source sentinel")
		}
		if previous, found := seen[address]; found {
			if previous != role {
				return nil, errors.New("conflicting source sentinel role")
			}
			continue
		}
		seen[address] = role
		controls[role] = append(controls[role], address)
	}
	if len(controls) != 3 {
		return nil, errors.New("incomplete source sentinel roles")
	}
	return controls, nil
}

// Invalid or empty registry evidence cannot prove a changed broad RIS prefix safe.
func readHealthGuardASNs(path string) (map[uint32]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid guard registry encoding")
	}
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.Comma, reader.FieldsPerRecord = '\t', 6
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("read guard registry header: %w", err)
	}
	sorted := slices.Clone(header)
	slices.Sort(sorted)
	if !slices.Equal(sorted, []string{"ASN", "EVIDENCE_URL", "IPVERSE_EVIDENCE", "IPVERSE_OWNER", "POLICY", "PROVIDER"}) {
		return nil, errors.New("invalid guard registry header")
	}
	asnColumn, policyColumn := slices.Index(header, "ASN"), slices.Index(header, "POLICY")
	active, seen := make(map[uint32]bool), make(map[uint32]bool)
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			if len(active) == 0 {
				return nil, errors.New("empty guard registry")
			}
			return active, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read guard registry row: %w", err)
		}
		if slices.ContainsFunc(row, func(s string) bool { return strings.TrimSpace(s) == "" }) {
			return nil, errors.New("empty guard registry field")
		}
		token := strings.TrimPrefix(row[asnColumn], "AS")
		value, err := strconv.ParseUint(token, 10, 32)
		asn, policy := uint32(value), row[policyColumn]
		if err != nil || !isASCIIDigits(token) || asn == 0 || seen[asn] || (policy != "SHADOW_ONLY" && policy != "DENY_GEOIP_ONLY") {
			return nil, errors.New("invalid or duplicate guard registry ASN or policy")
		}
		seen[asn] = true
		if policy == "DENY_GEOIP_ONLY" {
			active[asn] = true
		}
	}
}

func healthSentinelRoles(name string) []string {
	switch name {
	case "Telegram", "telegram-official-cidrs.txt", "antifilter-ip.lst", "antifilter-subnet.lst",
		"geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
		"geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst":
		return []string{"PROXY"}
	case "Loyalsoldier:PRIVATE", "loyalsoldier-private.dat:PRIVATE", "hydra-geoip.dat:PRIVATE":
		return []string{"PRIVATE"}
	case healthIPverseName:
		return []string{"DIRECT", "PROXY"}
	case "selected-origins", "W1ZARDZ:IPv4", "w1zardz-ru-ipv4.txt", "hydra-geoip.dat:DIRECT",
		"hydra-geoip.dat:WHITELIST", "loyalsoldier-ru.dat:RU", "loyalsoldier-by.dat:BY",
		"v2fly-geoip.dat:RU", "v2fly-geoip.dat:BY", "v2fly-geoip.dat:KZ":
		return []string{"DIRECT"}
	}
	if strings.HasPrefix(name, "iana-") {
		if strings.HasSuffix(name, ":False") {
			return []string{"PRIVATE", "PROXY"}
		}
		return []string{"DIRECT", "PROXY"}
	}
	if strings.HasPrefix(name, "RIR:") || strings.HasPrefix(name, "delegated-") {
		return []string{"DIRECT"}
	}
	return nil
}
