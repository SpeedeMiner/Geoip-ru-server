package policy

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestAdmissionRemovalIPv6CountJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "v41-reviewed-unreachable.tsv"), []byte("cidr\n2001:db8::/64\n"), 0600); err != nil {
		t.Fatal(err)
	}
	space, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("2001:db8::/64")})
	if err != nil {
		t.Fatal(err)
	}
	res := &BuildResult{Stages: map[string]ipset.Space{"P07": space}}
	_, _, v4, v6 := computeAdmissionRemovalCounts(res, dir)
	encoded, err := json.Marshal(map[string]any{"removed_after_other_policy": map[string]any{"ipv4": v4, "ipv6": json.Number(v6)}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"ipv6":18446744073709551616`) {
		t.Fatalf("unexpected JSON: %s", encoded)
	}
}
