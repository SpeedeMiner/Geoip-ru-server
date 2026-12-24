package asn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var StateFiles = maintstate.StateFiles

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func auditInt(value any) (int64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func decodeStateJSON(data []byte) (map[string]any, error) {
	var state map[string]any
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid state JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&state); err != nil || state == nil {
		return nil, fmt.Errorf("state must be a JSON object")
	}
	return state, nil
}

func readJSONMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeStateJSON(data)
}

func writeJSON(path string, value any) error {
	if path == "" {
		return fmt.Errorf("output path is required")
	}
	return fileutil.WriteJSONAtomic(path, value, 0o644)
}

func atomicWriteFile(path string, data []byte, mode fs.FileMode) error {
	return fileutil.WriteAtomicFile(path, data, mode)
}

func cloneStateMap(value map[string]any) map[string]any {
	return maintstate.CloneStateMap(value)
}

func DecodeStateJSONStrict(data []byte) (map[string]any, error) {
	return maintstate.DecodeStateJSONStrict(data)
}

func MergeResearchStates(remote, local map[string]any, admitted map[uint32]bool) map[string]any {
	return maintstate.MergeResearchStates(remote, local, admitted)
}

func MergeFindingsStates(remote, local map[string]any) map[string]any {
	return maintstate.MergeFindingsStates(remote, local)
}

func planningDecode[T any](value any) (T, error) {
	var result T
	data, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(data, &result)
	}
	return result, err
}

func IsUnavailableSource(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "UNAVAILABLE", "SOURCE_UNAVAILABLE", "TIMEOUT", "TIMED_OUT", "ERROR", "UNKNOWN", "RATE_LIMITED":
		return true
	default:
		return false
	}
}

func loadAuditDATSpaces(releaseDir string) (map[string]ipset.Space, *replay.ReleaseManifest, error) {
	manifest, err := replay.ParseAndValidateReleaseManifest(filepath.Join(releaseDir, replay.ReleaseManifestName), "", false)
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(releaseDir, "geoip_RU.dat")
	want := manifest.Assets["geoip_RU.dat"]
	asset, err := replay.DescribeAsset(path, want.Bytes)
	if err != nil || asset != want {
		return nil, nil, fmt.Errorf("release DAT size or SHA-256 mismatch")
	}
	cats, digest, err := gate.ReadStrictDAT(path)
	if err != nil || digest != want.SHA256 {
		return nil, nil, fmt.Errorf("invalid or unbound release DAT")
	}
	ru, ok := cats["RU"]
	if !ok || ru.IsEmpty() {
		return nil, nil, fmt.Errorf("release DAT lacks RU coverage")
	}
	return cats, manifest, nil
}
