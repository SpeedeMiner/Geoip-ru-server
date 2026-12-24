package health

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

var recoveryTagCases = []struct {
	tag   string
	valid bool
}{
	{"geoip-v41-snapshot-50399446452.1", true},
	{"v41.41", true},
	{"v41.0", true},
	{"geoip-v41-snapshot-50399446452x1", false},
	{"v41x41", false},
	{`geoip-v41-snapshot-50399446452\.1`, false},
	{`v41\.41`, false},
	{"geoip-v41-snapshot-050399446452.1", false},
	{"geoip-v41-snapshot-50399446452.0", false},
	{"v41.041", false},
	{"v41.41.extra", false},
	{"", false},
}

func TestRecoveryTag(t *testing.T) {
	for _, tc := range recoveryTagCases {
		t.Run(tc.tag, func(t *testing.T) {
			if got := recoveryTag.MatchString(tc.tag); got != tc.valid {
				t.Errorf("recoveryTag.MatchString(%q) = %v, want %v", tc.tag, got, tc.valid)
			}
		})
	}
}

func TestLoadFixedInputRecoveryTags(t *testing.T) {
	space := func(prefix string) ipset.Space {
		t.Helper()
		s, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(prefix)})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	dat, err := emit.EncodeDAT(space("10.0.0.0/8"), space("77.88.8.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	hash := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	for _, tc := range recoveryTagCases {
		t.Run(tc.tag, func(t *testing.T) {
			dir := t.TempDir()
			datPath := filepath.Join(dir, "recovery.dat")
			path := filepath.Join(dir, "recovery.json")
			const scope = "77.88.8.0/24"
			doc := map[string]any{
				"schema": "v42-fixed-input-recovery-v1",
				"provenance": map[string]any{
					"repository":                   "SpeedeMiner/Geoip-ru-server",
					"method":                       "INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION",
					"source_commit":                fmt.Sprintf("%040d", 1),
					"snapshot_tag":                 tc.tag,
					"snapshot_manifest_sha256":     hash([]byte("manifest")),
					"input_set_sha256":             hash([]byte("inputs")),
					"without_retention_dat_sha256": hash(dat),
				},
				"entries": map[string]any{scope: map[string]any{
					"scope_kind": "PREFIX", "scope": scope,
					"fixed_input_without_retention_covered": true,
					"verified_at":                           "2026-12-19T00:00:00Z",
				}},
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(datPath, dat, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			got := loadFixedInputRecovery(path, hash(raw), datPath)
			if tc.valid && (len(got) != 1 || got[scope]["scope"] != scope) {
				t.Errorf("valid tag %q: expected recovered scope, got %v", tc.tag, got)
			} else if !tc.valid && got != nil {
				t.Errorf("invalid tag %q: expected rejection, got %v", tc.tag, got)
			}
		})
	}
}
