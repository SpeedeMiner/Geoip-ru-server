package planning

import (
	"fmt"
	"os"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

type researchCoverageMasks struct {
	ru, private, effective, mandatory, admission *ipset.Space
	datSHA, maskSHA                              string
	errors                                       []string
}

func asnMasks(m researchCoverageMasks) maintasn.ResearchCoverageMasks {
	return maintasn.ResearchCoverageMasks{RU: m.ru, Private: m.private, Effective: m.effective, Mandatory: m.mandatory, Admission: m.admission, DatSHA: m.datSHA, MaskSHA: m.maskSHA, Errors: m.errors}
}
func localMasks(m maintasn.ResearchCoverageMasks) researchCoverageMasks {
	return researchCoverageMasks{ru: m.RU, private: m.Private, effective: m.Effective, mandatory: m.Mandatory, admission: m.Admission, datSHA: m.DatSHA, maskSHA: m.MaskSHA, errors: m.Errors}
}

func researchText(v any) string         { return maintasn.ResearchText(v) }
func researchTime(v any) time.Time      { return maintasn.ResearchTime(v) }
func researchStrings(v ...any) []string { return maintasn.ResearchStrings(v...) }
func normalizeResearchGroup(org string, asn uint32) string {
	return maintasn.NormalizeResearchGroup(org, asn)
}
func researchIndependence(e map[string]any) map[string]any { return maintasn.ResearchIndependence(e) }
func researchSourceSpec(source string) (string, string, string, string, string) {
	return maintasn.ResearchSourceSpec(source)
}
func revalidateResearchClaims(e map[string]any, key, kind string) map[string]any {
	return maintasn.RevalidateResearchClaims(e, key, kind)
}
func ixpDiscoverySources(e map[string]any) []string { return maintasn.IXPDiscoverySources(e) }
func ixpRegionalCountry(c string) bool              { return maintasn.IXPRegionalCountry(c) }

const findingsRules = "v42-findings-v2"

func loadResearchProgress(path string, importedOnly ...bool) (map[string]any, error) {
	return maintasn.LoadResearchProgress(path, importedOnly...)
}
func loadFindingsProgress(path string) (map[string]any, error) {
	return maintasn.LoadFindingsProgress(path)
}
func loadResearchCoverageFrom(releaseDir, dataDir string, effective *ipset.Space) researchCoverageMasks {
	return localMasks(maintasn.LoadResearchCoverageFrom(releaseDir, dataDir, effective))
}
func loadAuditRUSpace(releaseDir string) (ipset.Space, error) {
	return maintasn.LoadAuditRUSpace(releaseDir)
}
func computeExactResearchCoverage(v4, v6 []string, m researchCoverageMasks) (map[string]any, error) {
	return maintasn.ComputeExactResearchCoverage(v4, v6, asnMasks(m))
}
func parseAsOfTime(raw string, now func() time.Time) (time.Time, error) {
	return maintstate.ParseAsOfTime(raw, now)
}
func persistStateIfChanged(path string, value map[string]any, before []byte, now time.Time) (bool, error) {
	writer := func(path string, value map[string]any) error {
		if maintstate.StateVersionPath(path) {
			return maintasn.WriteResearchState(path, value)
		}
		return fileutil.WriteJSONAtomic(path, value, 0o644)
	}
	return maintstate.PersistStateIfChanged(path, value, before, now, writer)
}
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

func ensureMap(parent map[string]any, key string) map[string]any {
	return maintstate.EnsureMap(parent, key)
}
func toAnyStringMap(values map[string]string) map[string]any {
	return maintstate.ToAnyStringMap(values)
}
func DecodeStateJSONStrict(data []byte) (map[string]any, error) {
	return maintstate.DecodeStateJSONStrict(data)
}

const ManagedAdmissionBranch = "auto/v42-asn-admission"

type asnMonitorTarget struct {
	asn                                                  uint32
	layer, group, class, country, entity, evidence, note string
	excluded                                             map[string]bool
}

func readASNMonitorTargets(dataDir string) ([]asnMonitorTarget, map[uint32]bool, error) {
	targets, guards, err := maintasn.ReadASNMonitorTargets(dataDir)
	if err != nil {
		return nil, nil, err
	}
	out := make([]asnMonitorTarget, 0, len(targets))
	for _, t := range targets {
		out = append(out, asnMonitorTarget{asn: t.ASN, layer: t.Layer, group: t.Group, class: t.Class, country: t.Country, entity: t.Entity, evidence: t.Evidence, note: t.Note, excluded: t.Excluded})
	}
	return out, guards, nil
}

func appendSummaryText(path, content string) error {
	if path == "" || content == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func evaluateResearchCandidate(e map[string]any, known, guards map[uint32]bool) map[string]any {
	return maintasn.EvaluateResearchCandidate(e, known, guards)
}
func toIntSlice(value any) []int {
	switch raw := value.(type) {
	case []int:
		return append([]int{}, raw...)
	case []any:
		out := make([]int, 0, len(raw))
		for _, item := range raw {
			if n := maintstate.StateInt(item); n > 0 {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}
