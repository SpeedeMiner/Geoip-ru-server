package sourcehealth

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var normalizedSourcePattern = regexp.MustCompile(`^[a-z0-9-]+$`)
var decimalPattern = regexp.MustCompile(`^[0-9]+$`)

type normalizedCount struct {
	CIDRs     *int   `json:"cidrs"`
	Addresses string `json:"addresses"`
}

type normalizedStats struct {
	V4 normalizedCount `json:"ipv4"`
	V6 normalizedCount `json:"ipv6"`
}

func (s normalizedStats) valid() bool {
	for _, count := range []normalizedCount{s.V4, s.V6} {
		if count.CIDRs == nil || *count.CIDRs < 0 || !decimalPattern.MatchString(count.Addresses) {
			return false
		}
	}
	return true
}

type normalizedSet struct {
	Source   string          `json:"source_id"`
	Category string          `json:"raw_category"`
	Path     string          `json:"path"`
	SHA      string          `json:"normalized_sha256"`
	Before   normalizedStats `json:"before"`
	After    normalizedStats `json:"after"`
	Min4     *int            `json:"min_bits_32"`
	Min6     *int            `json:"min_bits_128"`
}

func readNormalizedPrivate(dir, expectedSHA string) (ipset.Space, error) {
	return readNormalizedPrivateProfile(dir, expectedSHA, false)
}

func readNormalizedPrivateProfile(dir, expectedSHA string, core bool) (ipset.Space, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != expectedSHA {
		return ipset.Space{}, errors.New("normalized manifest SHA-256 mismatch")
	}
	var manifest struct {
		Schema  string `json:"schema_version"`
		Profile string `json:"source_profile"`
		Inputs  []struct {
			Source  string `json:"source_id"`
			SHA     string `json:"input_sha256"`
			Status  string `json:"status"`
			Invalid *int   `json:"invalid"`
			Skipped *int   `json:"skipped"`
		} `json:"inputs"`
		Sets []normalizedSet `json:"sets"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return ipset.Space{}, errors.New("invalid normalized manifest")
	}
	schema := "v42-normalized-v1"
	if core {
		schema = manifest.Schema
		if schema != "v42-core-v1" && schema != "v42-core-v2" {
			return ipset.Space{}, errors.New("invalid Core normalized schema")
		}
	}
	if manifest.Schema != schema || len(manifest.Inputs) == 0 || (core && manifest.Profile != "core-v42") {
		return ipset.Space{}, errors.New("invalid normalized manifest")
	}
	sources := make(map[string]bool)
	for _, item := range manifest.Inputs {
		if !normalizedSourcePattern.MatchString(item.Source) || item.Source == "private" || sources[item.Source] ||
			!sha256Pattern.MatchString(item.SHA) || item.Status != "ok" || item.Invalid == nil ||
			*item.Invalid < 0 || item.Skipped == nil || *item.Skipped < 0 {
			return ipset.Space{}, errors.New("invalid normalized manifest source")
		}
		sources[item.Source] = true
	}
	if core && (((manifest.Schema == "v42-core-v1" && (len(sources) != 3 || !sources["loyalsoldier-private"])) || (manifest.Schema == "v42-core-v2" && len(sources) != 2)) || !sources["iana-global-exceptions"] || !sources["iana-non-global"]) {
		return ipset.Space{}, errors.New("unexpected Core normalized source inventory")
	}
	seen, represented := make(map[[2]string]bool), make(map[string]bool)
	var private normalizedSet
	for _, set := range manifest.Sets {
		key := [2]string{set.Source, set.Category}
		wantPath := fmt.Sprintf("%s/c-%x.cidr.gz", set.Source, sha256.Sum256([]byte(set.Category)))
		if key == [2]string{"private", "PRIVATE"} {
			wantPath, private = "private.cidr.gz", set
		} else if !sources[set.Source] {
			return ipset.Space{}, errors.New("unknown normalized set source")
		}
		if set.Path != wantPath || seen[key] || !sha256Pattern.MatchString(set.SHA) ||
			!set.Before.valid() || !set.After.valid() {
			return ipset.Space{}, errors.New("invalid normalized set")
		}
		seen[key], represented[set.Source] = true, true
		if hasAdvisoryMask(set) && (set.Min4 == nil || set.Min6 == nil || *set.Min4 < 8 || *set.Min6 < 24) {
			return ipset.Space{}, errors.New("overly broad normalized advisory input")
		}
	}
	if private.Path == "" || len(represented) != len(sources)+1 {
		return ipset.Space{}, errors.New("incomplete normalized manifest")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ipset.Space{}, err
	}
	defer root.Close()
	body, err := root.ReadFile(private.Path)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != private.SHA {
		return ipset.Space{}, errors.New("normalized PRIVATE SHA-256 mismatch")
	}
	gzipReader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return ipset.Space{}, err
	}
	defer gzipReader.Close()
	scanner := bufio.NewScanner(gzipReader)
	var prefixes []netip.Prefix
	var counts [2]int
	var addresses [2]big.Int
	for scanner.Scan() {
		p, err := readStrictPrefix(scanner.Text())
		if err != nil {
			return ipset.Space{}, err
		}
		index := 0
		if !p.Addr().Is4() {
			index = 1
		}
		counts[index]++
		addresses[index].Add(&addresses[index], new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
		prefixes = append(prefixes, p)
	}
	if err := scanner.Err(); err != nil {
		return ipset.Space{}, err
	}
	for index, field := range []normalizedCount{private.After.V4, private.After.V6} {
		expected, _ := new(big.Int).SetString(field.Addresses, 10)
		if *field.CIDRs != counts[index] || addresses[index].Cmp(expected) != 0 {
			return ipset.Space{}, errors.New("normalized PRIVATE statistics mismatch")
		}
	}
	return ipset.FromPrefixes(prefixes)
}

func hasAdvisoryMask(set normalizedSet) bool {
	source, category := strings.ToLower(strings.TrimSpace(set.Source)), strings.ToLower(strings.TrimSpace(set.Category))
	switch source {
	case "v2fly":
		return category == "ru" || category == "by" || category == "kz"
	case "loyalsoldier":
		return category == "ru"
	case "loyalsoldier-by":
		return category == "by"
	case "hydra":
		return category == "direct" || category == "whitelist"
	case "w1zardz-ru":
		return category == "text"
	}
	return false
}

// verifyProfile reconstructs the reduced virtual base from the same inputs as
// the strict publication gate. RIR/blocked are validated even though reduced
// reconstruction uses neither to add or subtract pre-overlay RU.
func verifyProfile(opts Options, manifest buildPolicy) error {
	core := manifest.Pipeline == "v42-core-v1" || manifest.Pipeline == "v42-core-v2"
	if manifest.Profile != "v42-authoritative-core" || (!core && manifest.Pipeline != "v42-normalized-v1") || (core && !manifest.CoreBlocks) ||
		manifest.Reduced != nil && !*manifest.Reduced || !sha256Pattern.MatchString(manifest.PreOverlay) ||
		!sha256Pattern.MatchString(manifest.NormalizedSHA) {
		return errors.New("invalid authoritative profile binding")
	}
	if core {
		raw, err := os.ReadFile(filepath.Join(opts.NormalizedDir, "manifest.json"))
		var normalized struct {
			Schema string `json:"schema_version"`
		}
		if err != nil || json.Unmarshal(raw, &normalized) != nil || normalized.Schema != manifest.Pipeline {
			return errors.New("Core pipeline and normalized schema mismatch")
		}
	}
	private, err := readNormalizedPrivateProfile(opts.NormalizedDir, manifest.NormalizedSHA, core)
	if err != nil {
		return err
	}
	for _, path := range []string{opts.BaseRIR, opts.BaseBlocked} {
		if err := verifyBaseSidecar(path, path == opts.BaseBlocked, manifest.CoreBlocks); err != nil {
			return err
		}
	}
	origins, err := readOrigins(opts.BaseOrigins, false)
	if err != nil {
		return err
	}
	ru, err := admittedBase(opts, origins)
	if err != nil {
		return err
	}
	if policy.PreOverlaySHA256(private, ru.Subtract(private)) != manifest.PreOverlay {
		return errors.New("pre-overlay digest mismatch")
	}
	return nil
}

func admittedBase(opts Options, origins originRecords) (ipset.Space, error) {
	root := filepath.Dir(opts.BaseOrigins)
	ru, err := replay.ReadRIRASNFile(filepath.Join(root, "geoip_RU_registered_asns.txt"), "RIR-RU", 1)
	if err != nil {
		return ipset.Space{}, err
	}
	bykz, err := replay.ReadRIRASNFile(filepath.Join(root, "geoip_BY_KZ_registered_asns.txt"), "RIR-BY/KZ", 1)
	if err != nil {
		return ipset.Space{}, err
	}
	registry, err := replay.ReadCompanyASNRegistry(filepath.Join(opts.DataDir, "geoip_RU_company_asns.tsv"), nil, 1)
	if err != nil {
		return ipset.Space{}, err
	}
	classes, err := replay.ReadCompanyASNPolicy(filepath.Join(opts.DataDir, "geoip_RU_company_asn_policy.tsv"), registry, nil)
	if err != nil {
		return ipset.Space{}, err
	}
	static, err := replay.ReadStaticOverrides(filepath.Join(opts.DataDir, "v41-static-overrides.tsv"))
	if err != nil {
		return ipset.Space{}, err
	}
	for _, row := range static {
		if _, found := origins[row.Prefix]; !found {
			return ipset.Space{}, errors.New("missing reviewed static origin pin")
		}
	}
	var admitted []netip.Prefix
	for prefix, asns := range origins {
		_, allow := static[replay.FormatPrefixPython(prefix)]
		attributed := allow
		for _, asn := range asns {
			row, corporate := classes[asn]
			regional := ru[asn] || bykz[asn]
			attributed = attributed || regional || corporate
			allow = allow || regional || corporate && (row.Class == "CORE_CORPORATE" ||
				slices.Contains(strings.Split(row.Note, "; "), "LOCAL_CLOUD"))
		}
		if !attributed {
			return ipset.Space{}, errors.New("unattributed selected origin")
		}
		if allow {
			admitted = append(admitted, prefix)
		}
	}
	return ipset.FromPrefixes(admitted)
}

func verifyBaseSidecar(path string, blocked, coreBlocks bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	seen := make(map[netip.Prefix]bool)
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if strings.TrimSpace(line) == "" {
			continue
		}
		p, ok, err := replay.ParseBlockedLine(line)
		if err != nil || !ok || p.Bits() == 0 {
			return errors.New("invalid reduced base sidecar prefix")
		}
		if blocked && ((p.Addr().Is4() && p.Bits() < 16) || (!p.Addr().Is4() && p.Bits() < 112)) &&
			!slices.Contains(replay.TelegramPrefixes, replay.FormatPrefixPython(p)) {
			return errors.New("unsafe blocked sidecar prefix")
		}
		seen[p] = true
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(seen) == 0 || blocked && !coreBlocks && len(seen) < 1000 {
		return errors.New("insufficient reduced base sidecar records")
	}
	return nil
}
