package maint

import (
	"path/filepath"
	"time"

	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

var ErrStateCorruption = maintstate.ErrStateCorruption
var ErrCASConflict = maintstate.ErrCASConflict

const HoldWindow = maintstate.HoldWindow
const HoldRecoveryTTL = maintstate.HoldRecoveryTTL

type MergePushResult = maintstate.MergePushResult
type InMemoryStateStore = maintstate.InMemoryStateStore

var NewInMemoryStateStore = maintstate.NewInMemoryStateStore
var MergeResearchStates = maintstate.MergeResearchStates
var MergeProductionHealthStates = maintstate.MergeProductionHealthStates
var MergeFindingsStates = maintstate.MergeFindingsStates
var MergeReviewStates = maintstate.MergeReviewStates
var MergeMaintenanceActionsStates = maintstate.MergeMaintenanceActionsStates
var MergeASNAuditPrev = maintstate.MergeASNAuditPrev
var MergeDNSBGPAuditPrev = maintstate.MergeDNSBGPAuditPrev
var MergeStateFile = maintstate.MergeStateFile
var RecoveryClaim = maintstate.RecoveryClaim
var RecoveryWatermark = maintstate.RecoveryWatermark
var RetentionFailureAnchor = maintstate.RetentionFailureAnchor
var MergeRetentionFailureAnchor = maintstate.MergeRetentionFailureAnchor
var RetentionFailureDiagnostics = maintstate.RetentionFailureDiagnostics
var RunStateMergeFixture = maintstate.RunStateMergeFixture

func cloneStateMap(value map[string]any) map[string]any { return maintstate.CloneStateMap(value) }

func parseAsOfTime(raw string, nowFn func() time.Time) (time.Time, error) {
	return maintstate.ParseAsOfTime(raw, nowFn)
}

func persistStateIfChanged(path string, value map[string]any, before []byte, now time.Time) (bool, error) {
	writer := func(path string, value map[string]any) error {
		if filepath.Base(path) == "v42-asn-research-state.json" {
			return writeResearchState(path, value)
		}
		return writeJSON(path, value)
	}
	return maintstate.PersistStateIfChanged(path, value, before, now, writer)
}

func ensureMap(parent map[string]any, key string) map[string]any {
	return maintstate.EnsureMap(parent, key)
}

func toAnyStringMap(values map[string]string) map[string]any {
	return maintstate.ToAnyStringMap(values)
}

func mapFromStringKeys(value map[string]string) map[string]bool {
	return maintstate.MapFromStringKeys(value)
}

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

func stateInt(value any) int { return maintstate.StateInt(value) }

func parseHoldUTC(value any) (time.Time, bool) { return maintstate.ParseHoldUTC(value) }

func formatHoldUTC(value time.Time) string { return maintstate.FormatHoldUTC(value) }

func decodeFixtureJSON(data []byte, dst any) error { return maintstate.DecodeFixtureJSON(data, dst) }
