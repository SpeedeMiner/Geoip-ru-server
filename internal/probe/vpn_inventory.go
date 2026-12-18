package probe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxExactTargetsJSONBytes = 8192
	MinExactTargets          = 1
	MaxExactTargets          = 6
	ApprovedProbePort        = 443
	MinAllowedPrefixBits     = 8
)

var (
	exactTargetIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	exactTargetHostRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

	// ianaSpecialIPv4Prefixes mirrors v41_vpn_exact_probe.py SPECIAL:
	// reject all IANA special-purpose IPv4 space, including globally reachable
	// special-purpose ranges that standard private checks alone would admit.
	ianaSpecialIPv4Prefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.31.196.0/24",
		"192.52.193.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"192.175.48.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// CheckNoDuplicateJSONKeys walks the JSON token stream recursively and rejects
// duplicate object keys at any nesting level as well as trailing non-whitespace data.
func CheckNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected string object key, got %T", keyTok)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("expected closing object delimiter")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return fmt.Errorf("expected closing array delimiter")
		}
	}
	return nil
}

// DecodeStrictJSON enforces no duplicate keys, no unknown struct fields, and no trailing tokens.
func DecodeStrictJSON(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("empty JSON input")
	}
	if err := CheckNoDuplicateJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

// ParsePublicIPv4 validates that raw is a canonical, non-special public IPv4 address.
func ParsePublicIPv4(raw string) (netip.Addr, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return netip.Addr{}, fmt.Errorf("IPv4 must be a canonical non-empty string")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() || addr.String() != raw {
		return netip.Addr{}, fmt.Errorf("expected canonical IPv4 address: %q", raw)
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("non-public IPv4 address rejected: %q", raw)
	}
	for _, special := range ianaSpecialIPv4Prefixes {
		if special.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("IANA special-purpose IPv4 address rejected: %q", raw)
		}
	}
	return addr, nil
}

// ExactTarget represents a single bounded, canonical VPN probe target.
type ExactTarget struct {
	ID            string `json:"id"`
	IP            string `json:"ip"`
	Prefix        string `json:"prefix"`
	Domain        string `json:"domain,omitempty"`
	Port          int    `json:"port"`
	GeoIPCategory string `json:"geoip_category,omitempty"`
}

type rawExactTarget struct {
	ID     string `json:"id"`
	IP     string `json:"ip"`
	Prefix string `json:"prefix"`
	Domain string `json:"domain,omitempty"`
	Port   *int   `json:"port,omitempty"`
}

// ValidateExactTarget validates and normalizes a single exact target.
func ValidateExactTarget(t ExactTarget) (ExactTarget, error) {
	if !exactTargetIDRe.MatchString(t.ID) {
		return ExactTarget{}, fmt.Errorf("invalid target id %q", t.ID)
	}
	addr, err := ParsePublicIPv4(t.IP)
	if err != nil {
		return ExactTarget{}, fmt.Errorf("target %q: %w", t.ID, err)
	}
	if t.Prefix == "" || strings.TrimSpace(t.Prefix) != t.Prefix {
		return ExactTarget{}, fmt.Errorf("target %q: canonical IPv4 prefix required", t.ID)
	}
	pfx, err := netip.ParsePrefix(t.Prefix)
	if err != nil || !pfx.Addr().Is4() || pfx.Masked().String() != t.Prefix {
		return ExactTarget{}, fmt.Errorf("target %q: non-canonical IPv4 prefix %q", t.ID, t.Prefix)
	}
	if pfx.Bits() < MinAllowedPrefixBits {
		return ExactTarget{}, fmt.Errorf("target %q: overly broad prefix %q (min /%d)", t.ID, t.Prefix, MinAllowedPrefixBits)
	}
	if !pfx.Contains(addr) {
		return ExactTarget{}, fmt.Errorf("target %q: prefix %q does not contain ip %q", t.ID, t.Prefix, t.IP)
	}
	for _, special := range ianaSpecialIPv4Prefixes {
		if pfx.Overlaps(special) {
			return ExactTarget{}, fmt.Errorf("target %q: prefix %q overlaps IANA special-purpose space %q", t.ID, t.Prefix, special)
		}
	}
	if t.Domain != "" {
		if len(t.Domain) > 253 || !exactTargetHostRe.MatchString(t.Domain) {
			return ExactTarget{}, fmt.Errorf("target %q: invalid lowercase DNS hostname %q", t.ID, t.Domain)
		}
	}
	port := t.Port
	if port == 0 {
		port = ApprovedProbePort
	}
	if port != ApprovedProbePort {
		return ExactTarget{}, fmt.Errorf("target %q: only approved TCP/%d endpoints are supported (got %d)", t.ID, ApprovedProbePort, port)
	}
	return ExactTarget{
		ID:            t.ID,
		IP:            addr.String(),
		Prefix:        pfx.String(),
		Domain:        t.Domain,
		Port:          port,
		GeoIPCategory: t.GeoIPCategory,
	}, nil
}

// ValidateExactTargets validates a slice of 1..6 targets for uniqueness and canonical form.
func ValidateExactTargets(targets []ExactTarget) ([]ExactTarget, error) {
	if len(targets) < MinExactTargets || len(targets) > MaxExactTargets {
		return nil, fmt.Errorf("expected %d-%d explicit endpoints, got %d", MinExactTargets, MaxExactTargets, len(targets))
	}
	ids := make(map[string]struct{}, len(targets))
	endpoints := make(map[string]struct{}, len(targets))
	out := make([]ExactTarget, 0, len(targets))
	for _, raw := range targets {
		norm, err := ValidateExactTarget(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := ids[norm.ID]; dup {
			return nil, fmt.Errorf("duplicate target id %q", norm.ID)
		}
		epKey := fmt.Sprintf("%s:%d:%s", norm.IP, norm.Port, norm.Domain)
		if _, dup := endpoints[epKey]; dup {
			return nil, fmt.Errorf("duplicate endpoint %s", epKey)
		}
		ids[norm.ID] = struct{}{}
		endpoints[epKey] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// ParseExactTargetsJSON strictly parses and validates 1..6 exact targets from JSON (1..8192 bytes).
func ParseExactTargetsJSON(raw []byte) ([]ExactTarget, error) {
	if len(raw) == 0 || len(raw) > MaxExactTargetsJSONBytes {
		return nil, fmt.Errorf("exact target JSON size must be 1-%d bytes (got %d)", MaxExactTargetsJSONBytes, len(raw))
	}
	var items []rawExactTarget
	if err := DecodeStrictJSON(raw, &items); err != nil {
		return nil, fmt.Errorf("parse exact targets: %w", err)
	}
	targets := make([]ExactTarget, 0, len(items))
	for _, it := range items {
		port := ApprovedProbePort
		if it.Port != nil {
			if *it.Port != ApprovedProbePort {
				return nil, fmt.Errorf("target %q: only approved TCP/%d endpoints are supported (got %d)", it.ID, ApprovedProbePort, *it.Port)
			}
			port = *it.Port
		}
		targets = append(targets, ExactTarget{
			ID:     it.ID,
			IP:     it.IP,
			Prefix: it.Prefix,
			Domain: it.Domain,
			Port:   port,
		})
	}
	return ValidateExactTargets(targets)
}

func targetTupleKey(t ExactTarget) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d", t.ID, t.IP, t.Prefix, t.Domain, t.Port)
}

// AuthorizeExactTargets enforces exact tuple authorization against the approved inventory,
// not merely membership in a CIDR, and revalidates every target.
func AuthorizeExactTargets(targets, approved []ExactTarget) ([]ExactTarget, error) {
	validApproved, err := ValidateExactTargets(approved)
	if err != nil {
		return nil, fmt.Errorf("approved service inventory invalid: %w", err)
	}
	validTargets, err := ValidateExactTargets(targets)
	if err != nil {
		return nil, fmt.Errorf("requested targets invalid: %w", err)
	}
	allowedSet := make(map[string]struct{}, len(validApproved))
	for _, a := range validApproved {
		allowedSet[targetTupleKey(a)] = struct{}{}
	}
	for _, t := range validTargets {
		if _, ok := allowedSet[targetTupleKey(t)]; !ok {
			return nil, fmt.Errorf("target %q (%s/%s) is not authorized by approved service inventory", t.ID, t.IP, t.Prefix)
		}
	}
	return validTargets, nil
}

// SnapshotPin binds exact-target measurements to one immutable release snapshot.
type SnapshotPin struct {
	ReleaseSHA     string `json:"release_sha"`
	ManifestSHA256 string `json:"manifest_sha256"`
	DatSHA256      string `json:"dat_sha256,omitempty"`
	SourceCommit   string `json:"source_commit,omitempty"`
}

// ValidateSnapshotPin validates immutable lowercase hex pins.
func ValidateSnapshotPin(pin SnapshotPin) error {
	if !sha40Re.MatchString(pin.ReleaseSHA) {
		return fmt.Errorf("release_sha must be 40-char lowercase hex")
	}
	if !sha64Re.MatchString(pin.ManifestSHA256) {
		return fmt.Errorf("manifest_sha256 must be 64-char lowercase hex")
	}
	if pin.DatSHA256 != "" && !sha64Re.MatchString(pin.DatSHA256) {
		return fmt.Errorf("dat_sha256 must be 64-char lowercase hex")
	}
	if pin.SourceCommit != "" && !sha40Re.MatchString(pin.SourceCommit) {
		return fmt.Errorf("source_commit must be 40-char lowercase hex")
	}
	return nil
}

// BoundInventory is the deterministic, authorized, snapshot-bound target inventory.
type BoundInventory struct {
	Snapshot SnapshotPin   `json:"snapshot"`
	Targets  []ExactTarget `json:"targets"`
}

// BuildExactTargetInventory validates, authorizes, binds to a trusted snapshot pin,
// enforces RU ∩ PRIVATE = 0 (rejecting any target mapped to PRIVATE), and returns
// targets in deterministic sorted order by ID.
func BuildExactTargetInventory(pin SnapshotPin, requested, approved []ExactTarget, membershipByIP map[string]string) (BoundInventory, error) {
	if err := ValidateSnapshotPin(pin); err != nil {
		return BoundInventory{}, fmt.Errorf("snapshot pin invalid: %w", err)
	}
	authorized, err := AuthorizeExactTargets(requested, approved)
	if err != nil {
		return BoundInventory{}, err
	}
	bound := make([]ExactTarget, 0, len(authorized))
	for _, t := range authorized {
		cat := "OUTSIDE"
		if membershipByIP != nil {
			if c, ok := membershipByIP[t.IP]; ok && c != "" {
				cat = strings.ToUpper(strings.TrimSpace(c))
			}
		}
		switch cat {
		case "RU", "OUTSIDE":
			t.GeoIPCategory = cat
		case "PRIVATE":
			return BoundInventory{}, fmt.Errorf("target %q (%s) resolves to PRIVATE category (prohibited by RU ∩ PRIVATE = 0)", t.ID, t.IP)
		default:
			return BoundInventory{}, fmt.Errorf("target %q (%s) has invalid geoip category %q", t.ID, t.IP, cat)
		}
		bound = append(bound, t)
	}
	sort.Slice(bound, func(i, j int) bool {
		return bound[i].ID < bound[j].ID
	})
	return BoundInventory{
		Snapshot: pin,
		Targets:  bound,
	}, nil
}
