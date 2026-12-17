package maint

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

var recoveryHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var recoveryCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var recoveryTag = regexp.MustCompile(`^(geoip-v41-snapshot-[1-9][0-9]{0,19}\\.[1-9][0-9]{0,9}|v41\\.(0|[1-9][0-9]{0,5}))$`)

func readRecoveryFile(path string, limit int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil
	}
	return raw
}

func recoveryField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// loadFixedInputRecovery restores the explicit Wave 7A evidence contract.
// The independently supplied pin authenticates the producer's claim; live
// observations and an ordinary previous release DAT are not recovery proof.
func loadFixedInputRecovery(path, pin, datPath string) map[string]map[string]any {
	if path == "" || datPath == "" || !recoveryHash.MatchString(pin) {
		return nil
	}
	raw := readRecoveryFile(path, 4<<20)
	if len(raw) == 0 || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin {
		return nil
	}
	doc, err := DecodeStateJSONStrict(raw)
	if err != nil || len(doc) != 3 || doc["schema"] != "v42-fixed-input-recovery-v1" {
		return nil
	}
	prov, ok := doc["provenance"].(map[string]any)
	if !ok || len(prov) != 7 || prov["repository"] != "SpeedeMiner/Geoip-ru-server" ||
		prov["method"] != "INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION" ||
		!recoveryCommit.MatchString(recoveryField(prov, "source_commit")) ||
		!recoveryTag.MatchString(recoveryField(prov, "snapshot_tag")) {
		return nil
	}
	for _, key := range []string{"snapshot_manifest_sha256", "input_set_sha256", "without_retention_dat_sha256"} {
		if !recoveryHash.MatchString(recoveryField(prov, key)) {
			return nil
		}
	}
	dat := readRecoveryFile(datPath, 8<<20)
	if len(dat) == 0 || fmt.Sprintf("%x", sha256.Sum256(dat)) != prov["without_retention_dat_sha256"] {
		return nil
	}
	cats, err := emit.DecodeDAT(dat)
	if err != nil || len(cats) != 2 || cats["RU"].IsEmpty() || cats["PRIVATE"].IsEmpty() ||
		!cats["RU"].Intersect(cats["PRIVATE"]).IsEmpty() {
		return nil
	}
	entries, ok := doc["entries"].(map[string]any)
	if !ok {
		return nil
	}
	result := make(map[string]map[string]any, len(entries))
	for scope, value := range entries {
		entry, ok := value.(map[string]any)
		p, err := netip.ParsePrefix(scope)
		if !ok || len(entry) != 4 || err != nil || p != p.Masked() || p.String() != scope || !p.Addr().Is4() ||
			p.Bits() != 24 || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() ||
			entry["scope_kind"] != "PREFIX" || entry["scope"] != scope || entry["fixed_input_without_retention_covered"] != true {
			return nil
		}
		for _, reserved := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4") {
			if netip.MustParsePrefix(reserved).Contains(p.Addr()) {
				return nil
			}
		}
		if _, ok := parseHoldUTC(entry["verified_at"]); !ok {
			return nil
		}
		exact, err := ipset.FromPrefixes([]netip.Prefix{p})
		if err != nil || !exact.Subtract(cats["RU"]).IsEmpty() || !exact.Intersect(cats["PRIVATE"]).IsEmpty() {
			return nil
		}
		result[scope] = entry
	}
	return result
}
