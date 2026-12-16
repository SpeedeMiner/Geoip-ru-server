package emit

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	// MihomoRUFile is the sole allowed MRS artifact (geoip_PRIVATE.mrs is forbidden).
	MihomoRUFile = "geoip_RU.mrs"
	// PinnedMihomoLinuxSHA256 is the official MetaCubeX v1.19.35 linux-amd64-compatible digest.
	PinnedMihomoLinuxSHA256 = "ca4825ba317d5c3bdc0822e64216c0f103fa58e4d80e1b2ee38f4e6f073526d4"
)

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

// RejectPrivateMRS fails closed if forbidden geoip_PRIVATE.mrs* artifacts exist.
func RejectPrivateMRS(outDir string) error {
	for _, name := range []string{"geoip_PRIVATE.mrs", "geoip_PRIVATE.mrs.sha256sum"} {
		if _, err := os.Lstat(filepath.Join(outDir, name)); err == nil {
			return &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("forbidden v41 artifact exists: %s", name)}
		}
	}
	return nil
}

// WriteMRS compiles geoip_RU.mrs using the pinned mihomo binary, verifies Zstd magic,
// round-trips via convert-ruleset ipcidr mrs, checks zero SymDiff against ru, and
// writes geoip_RU.mrs + geoip_RU.mrs.sha256sum.
func WriteMRS(outDir string, ru ipset.Space, mihomoPath, expectedSHA256 string) (ArtifactDigest, ArtifactDigest, error) {
	if err := RejectPrivateMRS(outDir); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	if ru.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("cannot encode empty RU MRS")
	}
	if mihomoPath == "" {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("mihomo binary path is required to emit %s", MihomoRUFile)
	}
	if expectedSHA256 != "" {
		got, _, err := replay.SHA256File(mihomoPath)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("hash mihomo binary: %w", err)
		}
		if !strings.EqualFold(got, expectedSHA256) {
			return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("mihomo binary SHA-256 mismatch: got %s, want %s", got, expectedSHA256)}
		}
	}
	tmpDir, err := os.MkdirTemp("", "geoip-mrs-*")
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	defer os.RemoveAll(tmpDir)

	var sb strings.Builder
	for _, p := range ru.V4.ToCIDRs() {
		sb.WriteString(p.String())
		sb.WriteByte('\n')
	}
	for _, p := range ru.V6.ToCIDRs() {
		sb.WriteString(p.String())
		sb.WriteByte('\n')
	}
	srcPath := filepath.Join(tmpDir, "ru.txt")
	binPath := filepath.Join(tmpDir, MihomoRUFile)
	decPath := filepath.Join(tmpDir, "ru.roundtrip.txt")
	if err := os.WriteFile(srcPath, []byte(sb.String()), 0644); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	if out, err := exec.Command(mihomoPath, "convert-ruleset", "ipcidr", "text", srcPath, binPath).CombinedOutput(); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("mihomo compile %s: %w: %s", MihomoRUFile, err, string(out))
	}
	payload, err := os.ReadFile(binPath)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	if len(payload) < len(zstdMagic) || !bytes.Equal(payload[:len(zstdMagic)], zstdMagic) {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("unexpected MRS Zstd magic in %s", MihomoRUFile)}
	}
	if out, err := exec.Command(mihomoPath, "convert-ruleset", "ipcidr", "mrs", binPath, decPath).CombinedOutput(); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("mihomo round-trip %s: %w: %s", MihomoRUFile, err, string(out))
	}
	decRaw, err := os.ReadFile(decPath)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(strings.ReplaceAll(string(decRaw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("invalid CIDR %q in mihomo round-trip", line)}
		}
		prefixes = append(prefixes, p)
	}
	actual, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	if extra, missing := actual.Diff(ru); !extra.IsEmpty() || !missing.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("MRS round-trip SymDiff non-zero for %s", MihomoRUFile)}
	}
	if err := writeAtomicLF(filepath.Join(outDir, MihomoRUFile), payload); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	sidecar, err := writeChecksumSidecar(outDir, MihomoRUFile, payload)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	return ArtifactDigest{
		Name:   MihomoRUFile,
		Bytes:  len(payload),
		SHA256: sha256Hex(payload),
	}, sidecar, nil
}
