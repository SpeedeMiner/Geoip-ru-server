package sourcehealth

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func TestIANAOnlyCoreNormalizedPrivate(t *testing.T) {
	raw := t.TempDir()
	for name, body := range map[string]string{
		"geoip_RU_iana_non_global_prefixes.txt": "192.0.0.0/24\n2001:db8::/32\n",
		"geoip_RU_iana_global_exceptions.txt":   "192.0.0.9/32\n2001:db8::1/128\n",
	} {
		if err := os.WriteFile(filepath.Join(raw, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(raw, out); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	space, err := readNormalizedPrivateProfile(out, fmt.Sprintf("%x", sha256.Sum256(manifest)))
	if err != nil {
		t.Fatal(err)
	}
	if space.V4.IsEmpty() || space.V6.IsEmpty() {
		t.Fatal("missing address family")
	}
	oldLabel := bytes.Replace(manifest, []byte("v42-core-v2"), []byte("v42-core-v1"), 1)
	if bytes.Equal(oldLabel, manifest) {
		t.Fatal("expected v2 manifest")
	}
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), oldLabel, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNormalizedPrivateProfile(out, fmt.Sprintf("%x", sha256.Sum256(oldLabel))); err == nil {
		t.Fatal("v1 schema accepted IANA-only inventory")
	}
}

func TestNativeSnapshotSpecExcludesThirdPartyDAT(t *testing.T) {
	spec, paths := snapshotSpec(Snapshot{Upstream: "up", Registry: "registry", Block: "block", IPverse: "ipverse"})
	dat, ok := spec["dat"].([]map[string]any)
	if !ok || len(dat) != 0 {
		t.Fatalf("native DAT inventory: %#v", spec["dat"])
	}
	for name := range paths {
		if strings.HasSuffix(name, ".dat") {
			t.Fatalf("unexpected DAT retained: %s", name)
		}
	}
	for _, name := range []string{"telegram-official-cidrs.txt", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv", "antifilter-subnet.lst"} {
		if paths[name] == "" {
			t.Fatalf("missing required input %s", name)
		}
	}
}
