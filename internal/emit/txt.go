package emit

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const RUPlaintextCIDRFile = "geoip_RU.txt"

// WriteRUPlaintextCIDRs writes the canonical RU IPv4 and IPv6 CIDRs, one per LF
// terminated line, and a sha256sum sidecar.
func WriteRUPlaintextCIDRs(outDir string, ru ipset.Space) (ArtifactDigest, ArtifactDigest, error) {
	if ru.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("cannot write empty RU CIDR space")
	}
	var content bytes.Buffer
	for _, prefixes := range [][]netip.Prefix{ru.V4.ToCIDRs(), ru.V6.ToCIDRs()} {
		for _, prefix := range prefixes {
			content.WriteString(prefix.String())
			content.WriteByte('\n')
		}
	}
	data := content.Bytes()
	if err := writeAtomicLF(filepath.Join(outDir, RUPlaintextCIDRFile), data); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	file := ArtifactDigest{Name: RUPlaintextCIDRFile, Bytes: len(data), SHA256: sha256Hex(data)}
	sidecar, err := writeChecksumSidecar(outDir, RUPlaintextCIDRFile, data)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	return file, sidecar, nil
}

// ParseRUPlaintextCIDRs accepts only the canonical plaintext format emitted by
// WriteRUPlaintextCIDRs: canonical prefixes, sorted by family, LF terminated.
func ParseRUPlaintextCIDRs(path string) (ipset.Space, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, err
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || bytes.Contains(raw, []byte("\r")) {
		return ipset.Space{}, fmt.Errorf("%s must be non-empty LF-terminated plaintext", path)
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	prefixes := make([]netip.Prefix, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			return ipset.Space{}, fmt.Errorf("empty CIDR line %d in %s", i+1, path)
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil || prefix.String() != line {
			return ipset.Space{}, fmt.Errorf("non-canonical CIDR %q on line %d in %s", line, i+1, path)
		}
		prefixes = append(prefixes, prefix)
	}
	space, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return ipset.Space{}, err
	}
	var canonical strings.Builder
	for _, family := range [][]netip.Prefix{space.V4.ToCIDRs(), space.V6.ToCIDRs()} {
		for _, prefix := range family {
			canonical.WriteString(prefix.String())
			canonical.WriteByte('\n')
		}
	}
	if !bytes.Equal(raw, []byte(canonical.String())) {
		return ipset.Space{}, fmt.Errorf("%s is not sorted and canonical", path)
	}
	return space, nil
}
