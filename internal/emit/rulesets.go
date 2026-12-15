package emit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// VerifyDAT validates geoip_RU.dat SHA-256 against manifest output_sha256,
// requires exact non-empty RU and PRIVATE categories, and checks IPv4/IPv6 disjointness.
func VerifyDAT(datPath, manifestPath string) (map[string]ipset.Space, error) {
	payload, err := os.ReadFile(datPath)
	if err != nil {
		return nil, err
	}
	manRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var man struct {
		OutputSHA256 string `json:"output_sha256"`
	}
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return nil, err
	}
	if sha256Hex(payload) != man.OutputSHA256 {
		return nil, fmt.Errorf("GeoIP DAT SHA-256 mismatch: %s", filepath.Base(datPath))
	}
	cats, err := DecodeDAT(payload)
	if err != nil {
		return nil, err
	}
	ru, hasRU := cats["RU"]
	priv, hasPriv := cats["PRIVATE"]
	if len(cats) != 2 || !hasRU || !hasPriv || ru.IsEmpty() || priv.IsEmpty() {
		return nil, errors.New("Full DAT must contain non-empty RU and PRIVATE categories only")
	}
	ov := ru.Intersect(priv)
	if !ov.V4.IsEmpty() {
		return nil, errors.New("IPv4 RU and PRIVATE overlap in the Full DAT")
	}
	if !ov.V6.IsEmpty() {
		return nil, errors.New("IPv6 RU and PRIVATE overlap in the Full DAT")
	}
	return cats, nil
}

// ParseDecompiledSRS reads a sing-box decompiled rule-set JSON (version=1, single ip_cidr rule).
func ParseDecompiledSRS(path string) (ipset.Space, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, err
	}
	var doc struct {
		Version int                          `json:"version"`
		Rules   []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ipset.Space{}, err
	}
	if doc.Version != 1 || len(doc.Rules) != 1 || len(doc.Rules[0]) != 1 {
		return ipset.Space{}, fmt.Errorf("unexpected decompiled rule-set structure: %s", path)
	}
	cidrRaw, ok := doc.Rules[0]["ip_cidr"]
	if !ok {
		return ipset.Space{}, fmt.Errorf("unexpected decompiled rule-set structure: %s", path)
	}
	var list []string
	if err := json.Unmarshal(cidrRaw, &list); err != nil || len(list) == 0 {
		return ipset.Space{}, fmt.Errorf("empty or invalid decompiled rule-set: %s", path)
	}
	prefixes := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, perr := netip.ParsePrefix(s)
		if perr != nil || p != p.Masked() {
			return ipset.Space{}, fmt.Errorf("invalid CIDR %q in decompiled rule-set %s", s, path)
		}
		prefixes = append(prefixes, p)
	}
	return ipset.FromPrefixes(prefixes)
}

func runTool(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", filepath.Base(name), strings.Join(args, " "), err, string(out))
	}
	return nil
}

// ParseMRSCIDRText parses mihomo convert-ruleset ipcidr mrs plain-text output.
func ParseMRSCIDRText(text, name string) (ipset.Space, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var prefixes []netip.Prefix
	for _, line := range lines {
		if line == "" {
			continue
		}
		if !strings.ContainsRune(line, '/') {
			return ipset.Space{}, fmt.Errorf("Empty or malformed mihomo CIDR export: %s", name)
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return ipset.Space{}, fmt.Errorf("Invalid CIDR in mihomo export: %s: %w", name, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	if len(prefixes) == 0 {
		return ipset.Space{}, fmt.Errorf("Empty or malformed mihomo CIDR export: %s", name)
	}
	return ipset.FromPrefixes(prefixes)
}

func assertSpaceEqual(actual, expected ipset.Space, name, reference string) error {
	extra, missing := actual.Diff(expected)
	if extra.IsEmpty() && missing.IsEmpty() {
		return nil
	}
	var parts []string
	if !extra.V4.IsEmpty() || !missing.V4.IsEmpty() {
		parts = append(parts, fmt.Sprintf("IPv4 +%s / -%s addresses", extra.V4.Count(), missing.V4.Count()))
	}
	if !extra.V6.IsEmpty() || !missing.V6.IsEmpty() {
		parts = append(parts, fmt.Sprintf("IPv6 +%s / -%s addresses", extra.V6.Count(), missing.V6.Count()))
	}
	return fmt.Errorf("MRS coverage differs from %s: %s (%s)", reference, name, strings.Join(parts, ", "))
}

// VerifyMRSOptions configures VerifyMRS.
type VerifyMRSOptions struct {
	FullDAT    string
	Manifest   string
	RUSRS      string
	MihomoBin  string
	SingBoxBin string
	OutputDir  string
	VerifyOnly bool
}

// VerifyMRS validates geoip_RU.mrs (and compiles if VerifyOnly is false) against Full DAT and geoip_RU.srs.
func VerifyMRS(opts VerifyMRSOptions) error {
	if err := RejectPrivateMRS(opts.OutputDir); err != nil {
		return err
	}
	cats, err := VerifyDAT(opts.FullDAT, opts.Manifest)
	if err != nil {
		return err
	}
	ru := cats["RU"]
	mihomoPath, err := filepath.Abs(opts.MihomoBin)
	if err != nil {
		return err
	}
	singBoxPath, err := filepath.Abs(opts.SingBoxBin)
	if err != nil {
		return err
	}
	gotSHA, _, err := replay.SHA256File(mihomoPath)
	if err != nil {
		return err
	}
	if gotSHA != PinnedMihomoLinuxSHA256 {
		return errors.New("mihomo binary SHA-256 does not match the official pinned build")
	}

	tmpSRS, err := os.MkdirTemp("", "v41-ru-srs-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpSRS)
	srsJSON := filepath.Join(tmpSRS, "ru.json")
	if err := runTool(60*time.Second, singBoxPath, "rule-set", "decompile", "--output", srsJSON, opts.RUSRS); err != nil {
		return err
	}
	srsSpace, err := ParseDecompiledSRS(srsJSON)
	if err != nil {
		return err
	}
	if ru.IsEmpty() || srsSpace.IsEmpty() {
		return errors.New("Empty RU category in DAT or SRS")
	}

	work, err := os.MkdirTemp(opts.OutputDir, ".v41-mrs-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	binPath := filepath.Join(work, MihomoRUFile)
	if opts.VerifyOnly {
		binPath = filepath.Join(opts.OutputDir, MihomoRUFile)
	}
	sidecarPath := filepath.Join(filepath.Dir(binPath), MihomoRUFile+".sha256sum")

	if !opts.VerifyOnly {
		var sb strings.Builder
		for _, p := range ru.V4.ToCIDRs() {
			sb.WriteString(p.String())
			sb.WriteByte('\n')
		}
		for _, p := range ru.V6.ToCIDRs() {
			sb.WriteString(p.String())
			sb.WriteByte('\n')
		}
		src := filepath.Join(work, "ru.txt")
		if err := os.WriteFile(src, []byte(sb.String()), 0o644); err != nil {
			return err
		}
		if err := runTool(60*time.Second, mihomoPath, "convert-ruleset", "ipcidr", "text", src, binPath); err != nil {
			return err
		}
	}

	payload, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	expectedSum := fmt.Sprintf("%s  %s\n", sha256Hex(payload), MihomoRUFile)
	if opts.VerifyOnly {
		sidecarRaw, serr := os.ReadFile(sidecarPath)
		if serr != nil {
			return serr
		}
		if string(sidecarRaw) != expectedSum {
			return fmt.Errorf("checksum sidecar does not match %s", MihomoRUFile)
		}
	}
	if len(payload) < len(zstdMagic) || !bytes.Equal(payload[:len(zstdMagic)], zstdMagic) {
		return fmt.Errorf("Unexpected MRS frame: %s", MihomoRUFile)
	}
	roundtrip := filepath.Join(work, "ru.roundtrip.txt")
	if err := runTool(60*time.Second, mihomoPath, "convert-ruleset", "ipcidr", "mrs", binPath, roundtrip); err != nil {
		return err
	}
	rtRaw, err := os.ReadFile(roundtrip)
	if err != nil {
		return err
	}
	mrsSpace, err := ParseMRSCIDRText(string(rtRaw), MihomoRUFile)
	if err != nil {
		return err
	}
	if err := assertSpaceEqual(mrsSpace, ru, MihomoRUFile, "the Full DAT"); err != nil {
		return err
	}
	if err := assertSpaceEqual(mrsSpace, srsSpace, MihomoRUFile, "geoip_RU.srs"); err != nil {
		return err
	}
	if !opts.VerifyOnly {
		if err := writeAtomicLF(filepath.Join(opts.OutputDir, MihomoRUFile), payload); err != nil {
			return err
		}
		if err := writeAtomicLF(filepath.Join(opts.OutputDir, MihomoRUFile+".sha256sum"), []byte(expectedSum)); err != nil {
			return err
		}
	}
	return nil
}
