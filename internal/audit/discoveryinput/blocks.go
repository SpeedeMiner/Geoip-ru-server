package discoveryinput

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// ReadDiscoveryBlockFeed prefers the published feed. Core releases
// may omit it; only reviewed IP records and bounded subnet entries are direct
// block evidence in that case.
func ReadDiscoveryBlockFeed(releaseDir, dataDir, legacyPath string) (ipset.Space, error) {
	var zero ipset.Space
	if legacyPath != "" {
		prefixes, _, invalid, err := replay.ReadBlockedFeed(legacyPath)
		if err == nil {
			if invalid != 0 || len(prefixes) == 0 {
				return zero, fmt.Errorf("invalid published exclusions")
			}
			return ipset.FromPrefixes(prefixes)
		}
		if !os.IsNotExist(err) {
			return zero, err
		}
	}
	if releaseDir == "" {
		return zero, fmt.Errorf("release directory unavailable")
	}
	reviewed, err := replay.ReadConfirmedIPRecords(filepath.Join(dataDir, "v41-reviewed-rkn-ip-records.tsv"))
	if err != nil {
		return zero, err
	}
	var prefixes []netip.Prefix
	for p := range reviewed {
		prefixes = append(prefixes, p)
	}
	subnets, err := ReadSubnetFeed(releaseDir)
	if err != nil && !os.IsNotExist(err) {
		return zero, err
	}
	for _, p := range subnets {
		if (p.Addr().Is4() && p.Bits() >= 16) || (p.Addr().Is6() && p.Bits() >= 112) {
			prefixes = append(prefixes, p)
		}
	}
	return ipset.FromPrefixes(prefixes)
}

// ReadDiscoveryMasks retains the legacy verifier when its sidecar exists.
// Core binds admission records directly in the existing data manifest.
func ReadDiscoveryMasks(releaseDir, dataDir, datSHA string) (ipset.Space, ipset.Space, error) {
	var zero ipset.Space
	hardPath := filepath.Join(releaseDir, "geoip_RU_blocked_ip_exclusions.txt")
	manifestPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	tgPath := filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	regPath := filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv")
	v6Path := filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv")
	if _, err := os.Stat(hardPath); err == nil {
		return gate.ReadASNResearchMasks(manifestPath, datSHA, hardPath, tgPath, regPath, v6Path)
	} else if !os.IsNotExist(err) {
		return zero, zero, err
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return zero, zero, err
	}
	var man struct {
		Schema   int               `json:"schema"`
		Core     bool              `json:"core_blocks"`
		Output   string            `json:"output_sha256"`
		Inputs   map[string]string `json:"input_sha256"`
		Telegram struct {
			SHA string `json:"input_sha256"`
		} `json:"telegram_official"`
		Regional struct {
			Role    string
			Records []map[string]string
		} `json:"regional_admission_exclusions"`
		IPv6 struct {
			Role    string
			Records []map[string]string
		} `json:"reviewed_ipv6_admission_exclusions"`
	}
	if json.Unmarshal(raw, &man) != nil || man.Schema != 2 || !man.Core || datSHA == "" || man.Output != datSHA {
		return zero, zero, fmt.Errorf("Core research manifest does not bind DAT")
	}
	for path, want := range map[string]string{
		tgPath:  man.Telegram.SHA,
		regPath: man.Inputs["regional_admission_exclusions"],
		v6Path:  man.Inputs["reviewed_ipv6_admission_exclusions"],
	} {
		asset, err := replay.DescribeAsset(path, replay.MaxAssetBytes)
		if err != nil || want == "" || asset.SHA256 != want {
			return zero, zero, fmt.Errorf("Core research input hash mismatch: %s", filepath.Base(path))
		}
	}
	telegram, err := policy.ReadOfficialTelegram(tgPath)
	if err != nil {
		return zero, zero, err
	}
	reviewed, err := replay.ReadConfirmedIPRecords(filepath.Join(dataDir, "v41-reviewed-rkn-ip-records.tsv"))
	if err != nil {
		return zero, zero, err
	}
	for p := range reviewed {
		telegram = append(telegram, p)
	}
	subnets, err := ReadSubnetFeed(releaseDir)
	if err != nil && !os.IsNotExist(err) {
		return zero, zero, err
	}
	for _, p := range subnets {
		if (p.Addr().Is4() && p.Bits() >= 16) || (p.Addr().Is6() && p.Bits() >= 112) {
			telegram = append(telegram, p)
		}
	}
	reg, regRows, err := readDiscoveryAdmission(regPath)
	if err != nil {
		return zero, zero, err
	}
	v6, v6Rows, err := gate.ReadReviewedIPv6Admission(v6Path)
	if err != nil {
		return zero, zero, err
	}
	equal := func(a, b []map[string]string) bool { return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b) }
	if man.Regional.Role != gate.DirectAdmissionRole || man.IPv6.Role != gate.DirectAdmissionRole ||
		!equal(man.Regional.Records, regRows) || !equal(man.IPv6.Records, v6Rows) {
		return zero, zero, fmt.Errorf("Core admission records mismatch")
	}
	hard, err := ipset.FromPrefixes(telegram)
	if err != nil {
		return zero, zero, err
	}
	admission, err := ipset.FromPrefixes(append(reg, v6...))
	return hard, admission, err
}

func readDiscoveryAdmission(path string) ([]netip.Prefix, []map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, nil, err
	}
	index := -1
	for i, col := range header {
		if col == "prefix" {
			index = i
		}
	}
	if index < 0 {
		return nil, nil, fmt.Errorf("missing admission prefix column")
	}
	var prefixes []netip.Prefix
	var rows []map[string]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) != len(header) {
			return nil, nil, fmt.Errorf("invalid admission row")
		}
		p, err := netip.ParsePrefix(rec[index])
		if err != nil || p != p.Masked() {
			return nil, nil, fmt.Errorf("invalid admission prefix")
		}
		row := make(map[string]string, len(header))
		for i, col := range header {
			row[col] = rec[i]
		}
		prefixes = append(prefixes, p)
		rows = append(rows, row)
	}
	return prefixes, rows, nil
}

// Keep the checksum requirement for published effective feeds.
func DiscoveryBlockDigest(legacyPath string, space ipset.Space) (string, error) {
	if _, err := os.Stat(legacyPath); err == nil {
		checksum, err := os.ReadFile(legacyPath + ".sha256sum")
		asset, assetErr := replay.DescribeAsset(legacyPath, replay.MaxAssetBytes)
		fields := strings.Fields(string(checksum))
		if err != nil || assetErr != nil || len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != filepath.Base(legacyPath) || fields[0] != asset.SHA256 {
			return "", fmt.Errorf("effective exclusions checksum mismatch")
		}
		return asset.SHA256, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	return space.BinaryDigest(), nil
}
