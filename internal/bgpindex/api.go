package bgpindex

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
)

// Config configures immutable BGP index construction.
type Config struct {
	IPverseArchive      string
	RISIPv4             string
	RISIPv6             string
	RIRRUASNs           string
	RIRBYKZASNs         string
	CompanyASNs         string
	TargetASNs          string
	GlobalASNs          string
	ScopePrefixes       string
	OutDir              string
	MinPeers            int
	MinRISIPv6PrefixLen int
}

// Manifest describes a built BGP index directory.
type Manifest = bgpIndexManifest

// SchemaVersion is the supported BGP index manifest schema version.
const SchemaVersion = bgpIndexSchemaVersion

// RegionalASNObservation is an exported alias for a regional ASN observation record.
type RegionalASNObservation = regionalASNObservation

// GlobalASNIPverseRecord is an exported alias for a global ipverse ASN record.
type GlobalASNIPverseRecord = globalASNIPverseRecord

// ParseASNToken parses an ASN token such as "AS12389" or "12389".
func ParseASNToken(raw string) (uint32, error) { return parseASNToken(raw) }

// ParseStrictPrefix parses the exact CIDR forms used in source inventories.
func ParseStrictPrefix(raw string) (netip.Prefix, error) {
	prefix, _, hostBits, err := parsePythonCIDR(raw)
	if err == nil && hostBits {
		err = fmt.Errorf("prefix has host bits: %q", raw)
	}
	return prefix, err
}

// ParsePythonCIDR parses a CIDR or bare address with the repository's
// Python-compatible lexical, netmask, and host-bit rules.
func ParsePythonCIDR(raw string) (netip.Prefix, int, bool, error) {
	return parsePythonCIDR(raw)
}

// ParseJSONStrictInt accepts only a JSON integer token without decimal or exponent syntax.
func ParseJSONStrictInt(raw json.RawMessage) (int64, bool) { return parseJSONStrictInt(raw) }

// IsASCIIString reports whether all bytes in s are ASCII.
func IsASCIIString(s string) bool { return isASCIIString(s) }

// WithoutIntegerSeparators validates and removes Python-style integer underscores.
func WithoutIntegerSeparators(token string) (string, error) {
	return withoutIntegerSeparators(token)
}

// ParseRISPeerCountParts returns the exact bounded and wide representations of a RIS count.
func ParseRISPeerCountParts(token string) (int64, *string, error) {
	count, err := parseRISPeerCount(token)
	return count.small, count.wide, err
}

// RISPeerCountGreater compares canonical decimal RIS peer-count strings.
func RISPeerCountGreater(a, b string) bool {
	left, leftErr := parseRISPeerCount(a)
	right, rightErr := parseRISPeerCount(b)
	return leftErr == nil && rightErr == nil && left.greater(right)
}

// BuiltInPrivatePrefixes returns the built-in local/reserved prefixes used by extract.go.
func BuiltInPrivatePrefixes() []string {
	return []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		// RFC 7526: the deprecated 6to4 relay anycast prefix is not globally reachable.
		"192.88.99.0/24",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
	}
}

// NormalizeName trims and lowercases a GeoIP category name.
func NormalizeName(value string) string { return normalizeName(value) }

// Build constructs the immutable BGP index directory from pinned raw inputs.
func Build(cfg Config) (*Manifest, error) {
	internalCfg := bgpIndexConfig{
		IPverseArchive:      cfg.IPverseArchive,
		RISIPv4:             cfg.RISIPv4,
		RISIPv6:             cfg.RISIPv6,
		RIRRUASNs:           cfg.RIRRUASNs,
		RIRBYKZASNs:         cfg.RIRBYKZASNs,
		CompanyASNs:         cfg.CompanyASNs,
		TargetASNs:          cfg.TargetASNs,
		GlobalASNs:          cfg.GlobalASNs,
		ScopePrefixes:       cfg.ScopePrefixes,
		OutDir:              cfg.OutDir,
		MinPeers:            cfg.MinPeers,
		MinRISIPv6PrefixLen: cfg.MinRISIPv6PrefixLen,
	}
	if err := buildBGPIndex(internalCfg); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(cfg.OutDir, "index-manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ExtractNormalized extracts normalized CIDR sets and manifests from a replay input dir.
func ExtractNormalized(inDir, outDir, pipelineMode string) error {
	if pipelineMode != "core-v42" {
		return fmt.Errorf("unsupported normalized pipeline mode %q: only core-v42 is supported", pipelineMode)
	}
	return ExtractCoreNormalized(inDir, outDir)
}
