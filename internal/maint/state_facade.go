package maint

import (
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

var ErrStateCorruption = maintstate.ErrStateCorruption

func IsManagedStateFile(name string) bool { return maintstate.IsManagedStateFile(name) }

func DecodeStateJSONStrict(data []byte) (map[string]any, error) {
	return maintstate.DecodeStateJSONStrict(data)
}

func CanonicalStateBytes(value map[string]any) ([]byte, error) {
	return maintstate.CanonicalStateBytes(value)
}

func StateFingerprint(value map[string]any) (string, error) {
	return maintstate.StateFingerprint(value)
}

func SemanticStateFingerprint(value map[string]any) (string, error) {
	return maintstate.SemanticStateFingerprint(value)
}
