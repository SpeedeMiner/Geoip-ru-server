package health

import (
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/ghclient"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

func DecodeStateJSONStrict(raw []byte) (map[string]any, error) {
	return maintstate.DecodeStateJSONStrict(raw)
}
func parseHoldUTC(value any) (time.Time, bool) { return maintstate.ParseHoldUTC(value) }
func validAdmissionRepo(repo string) bool      { return ghclient.ValidAdmissionRepo(repo) }
func admissionGitHubClient() *http.Client      { return ghclient.AdmissionHTTPClient() }
func readJSONMap(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return maintstate.DecodeStateJSONStrict(raw)
}
func writeJSON(path string, value any) error {
	if path == "" {
		return fmt.Errorf("output path is required")
	}
	return fileutil.WriteJSONAtomic(path, value, 0o644)
}
func cloneStateMap(value map[string]any) map[string]any { return maintstate.CloneStateMap(value) }

func CanonicalStateBytes(v map[string]any) ([]byte, error) { return maintstate.CanonicalStateBytes(v) }
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return fileutil.WriteAtomicFile(path, data, mode)
}
func researchText(v any) string     { return maintasn.ResearchText(v) }
func geofeedRegional(v string) bool { return maintasn.GeofeedRegional(v) }

const ruBlockedSchema = "v42-ru-blocked-fp-audit-v1"

func ruBlockedHost(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	tld := s[strings.LastIndexByte(s, '.')+1:]
	if !strings.ContainsAny(tld, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

type asnMonitorTarget struct {
	asn                                                  uint32
	layer, group, class, country, entity, evidence, note string
	excluded                                             map[string]bool
}

func readASNMonitorTargets(dataDir string) ([]asnMonitorTarget, map[uint32]bool, error) {
	ts, guards, err := maintasn.ReadASNMonitorTargets(dataDir)
	if err != nil {
		return nil, nil, err
	}
	out := make([]asnMonitorTarget, 0, len(ts))
	for _, t := range ts {
		out = append(out, asnMonitorTarget{asn: t.ASN, layer: t.Layer, group: t.Group, class: t.Class, country: t.Country, entity: t.Entity, evidence: t.Evidence, note: t.Note, excluded: t.Excluded})
	}
	return out, guards, nil
}
func readKnownOperatorSeeds(path string, seeds map[uint32]bool) error {
	return maintasn.ReadKnownOperatorSeeds(path, seeds)
}
func readCAIDASeedProviders(path string) (map[uint32]bool, error) {
	return maintasn.ReadCAIDASeedProviders(path)
}
func maintenanceAutoMergeEligibleAt(plan map[string]any, now time.Time) bool {
	return pr.MaintenanceAutoMergeEligibleAt(plan, now)
}

type geofeedForeignPrefix = maintasn.GeofeedForeignPrefix

func planningDecode[T any](value any) (T, error)        { return planning.PlanningDecode[T](value) }
func ixpDiscoverySources(value map[string]any) []string { return maintasn.IXPDiscoverySources(value) }
func researchCountry(value string) string               { return maintasn.ResearchCountry(value) }
func ixpRegionalCountry(value string) bool              { return maintasn.IXPRegionalCountry(value) }
func LoadFixedInputRecovery(path, pin, datPath string) map[string]map[string]any {
	return loadFixedInputRecovery(path, pin, datPath)
}
func AppendSummaryText(path, content string) error { return appendSummaryText(path, content) }
func HealthClientFiles() []string                  { return append([]string{}, healthClientFiles...) }
func MakeHealthFetcher(client *http.Client, rawBase, releasesBase, cdnBase string) pubgen.FetchFunc {
	return makeHealthFetcher(client, rawBase, releasesBase, cdnBase)
}
func InspectProductionHealth(repo string, now time.Time, fetch pubgen.FetchFunc, api HealthAPI) map[string]any {
	return inspectProductionHealth(repo, now, fetch, api)
}
func HealthDigest(raw []byte) string                   { return healthDigest(raw) }
func HealthString(m map[string]any, key string) string { return healthString(m, key) }
func HealthInt64(value any) int64                      { return healthInt64(value) }
