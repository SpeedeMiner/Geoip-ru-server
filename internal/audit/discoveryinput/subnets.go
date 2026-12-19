package discoveryinput

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// ReadSubnetFeed reads the standalone subnet feed or its Core bundle member.
// Only an absent file permits fallback. A present but invalid archive fails closed.
func ReadSubnetFeed(releaseDir string) ([]netip.Prefix, error) {
	const name = "antifilter-subnet.lst"
	prefixes, _, invalid, err := replay.ReadBlockedFeed(filepath.Join(releaseDir, name))
	if err == nil {
		if invalid != 0 {
			return nil, fmt.Errorf("invalid subnet feed")
		}
		return prefixes, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.Open(filepath.Join(releaseDir, "v41-block-inputs.tar.gz"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: (128 << 20) + 1}
	archive := tar.NewReader(limited)
	var raw []byte
	found := false
	for {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Name != name {
			continue
		}
		if found || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Size > 64<<20 {
			return nil, fmt.Errorf("invalid subnet archive member")
		}
		found = true
		raw, err = io.ReadAll(archive)
		if err != nil {
			return nil, err
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, err
	}
	if limited.N == 0 || !found {
		return nil, fmt.Errorf("missing subnet member or oversized block archive")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		p, ok, err := replay.ParseBlockedLine(line)
		if err != nil {
			return nil, fmt.Errorf("invalid subnet feed: %w", err)
		}
		if ok {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}
