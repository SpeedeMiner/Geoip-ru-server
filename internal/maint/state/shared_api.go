package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
)

func ParseAsOfTime(raw string, nowFn func() time.Time) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if nowFn != nil {
			return nowFn().UTC(), nil
		}
		return time.Now().UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, time.DateOnly} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid --as-of timestamp %q (expected YYYY-MM-DD or RFC3339)", raw)
}
func EnsureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	m := map[string]any{}
	parent[key] = m
	return m
}
func ToAnyStringMap(values map[string]string) map[string]any {
	out := make(map[string]any, len(values))
	for k, v := range values {
		out[k] = v
	}
	return out
}
func PersistStateIfChanged(path string, value map[string]any, before []byte, now time.Time, writers ...func(string, map[string]any) error) (bool, error) {
	if path == "" || value == nil {
		return false, nil
	}
	after, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	if bytes.Equal(before, after) {
		return false, nil
	}
	version, _ := sharedStateVersion(value["state_version"])
	value["state_version"] = version + 1
	value["updated_at"] = now.UTC().Format("2006-01-02T15:04:05.999999999+00:00")
	if len(writers) > 0 && writers[0] != nil {
		err = writers[0](path, value)
	} else {
		err = fileutil.WriteJSONAtomic(path, value, 0o644)
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
func sharedStateVersion(value any) (int, error) {
	switch v := value.(type) {
	case nil:
		return 0, nil
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case float64:
		return int(v), nil
	case json.Number:
		n, err := strconv.Atoi(v.String())
		return n, err
	default:
		return 0, fmt.Errorf("invalid state version %T", value)
	}
}
func StateVersionPath(path string) bool { return filepath.Base(path) == "v42-asn-research-state.json" }
