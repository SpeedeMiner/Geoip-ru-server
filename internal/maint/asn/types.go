package asn

import (
	"context"
	"io"
	"sort"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

type JSONFetcher func(string) (map[string]any, error)

type auditJSONFetcher = JSONFetcher

type Snapshot = asnSnapshot
type MonitorRow = asnMonitorRow
type GeofeedForeignPrefix = geofeedForeignPrefix
type IncrementalObservation = incrementalObservation

type MonitorTarget struct {
	ASN                       uint32
	Layer, Group, Class       string
	Country, Entity, Evidence string
	Note                      string
	Excluded                  map[string]bool
}

func ReadASNMonitorTargets(dataDir string) ([]MonitorTarget, map[uint32]bool, error) {
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return nil, nil, err
	}
	result := make([]MonitorTarget, 0, len(targets))
	for _, target := range targets {
		result = append(result, MonitorTarget{
			ASN: target.asn, Layer: target.layer, Group: target.group, Class: target.class,
			Country: target.country, Entity: target.entity, Evidence: target.evidence,
			Note: target.note, Excluded: target.excluded,
		})
	}
	return result, guards, nil
}

func ResearchText(value any) string { return researchText(value) }

func ResearchTime(value any) time.Time { return researchTime(value) }

func ResearchStrings(values ...any) []string { return researchStrings(values...) }

func LoadResearchProgress(path string, importedOnly ...bool) (map[string]any, error) {
	return loadResearchProgress(path, importedOnly...)
}

func SaveResearchProgress(path string, state map[string]any, now time.Time) error {
	return saveResearchProgress(path, state, now)
}

func ResearchCounter(value any) (int, error) { return researchCounter(value) }

func WriteResearchState(path string, state map[string]any) error {
	return writeResearchState(path, state)
}

func EnqueueResearchCandidates(state map[string]any, rows []map[string]any, now time.Time) {
	enqueueResearchCandidates(state, rows, now)
}

func LoadFindingsProgress(path string) (map[string]any, error) {
	return loadFindingsProgress(path)
}

func FindingISO(now time.Time) string { return findingISO(now) }

func CompactResearchCandidate(entry map[string]any) map[string]any {
	return compactResearchCandidate(entry)
}

func DiscoverIncrementalPrefixes(rows []IncrementalObservation, known, guards map[uint32]bool, ru, private, hard *ipset.Space) (map[string]any, error) {
	return discoverIncrementalPrefixes(rows, known, guards, ru, private, hard)
}

func PrioritizeImportedNetNew(queue []uint32, entries map[string]any, masks ResearchCoverageMasks, now time.Time) ([]uint32, []uint32) {
	return prioritizeImportedNetNew(queue, entries, masks, now)
}

func ResearchBackoff(attempt int, now time.Time) string { return researchBackoff(attempt, now) }

func ResearchQueue(state map[string]any, now time.Time) ([]uint32, int) {
	return researchQueue(state, now)
}

func ResearchProgressPath(path string, others ...string) error {
	return researchProgressPath(path, others...)
}

func PruneFindings(state map[string]any, now time.Time) { pruneFindings(state, now) }

func MeasureShadowValue(candidate ipset.Space, ru, private, hard *ipset.Space) map[string]any {
	return measureShadowValue(candidate, ru, private, hard)
}

func FetchIncrementalObservations(ctx context.Context, seeds map[uint32]map[string]bool, offset, limit int, fetch JSONFetcher) ([]IncrementalObservation, *int, []string) {
	return fetchIncrementalObservations(ctx, seeds, offset, limit, fetch)
}

func FindingsRules() string { return findingsRules }

func ResearchStateSchema() string { return researchStateSchema }

func CandidateImportHeader() string { return candidateImportHeader }

func CorporateOriginIndex() string { return corporateOriginIndex }

func FindingFingerprint(value any) string { return findingFingerprint(value) }

func EvaluateResearchCandidate(evidence map[string]any, known, guards map[uint32]bool) map[string]any {
	return evaluateResearchCandidate(evidence, known, guards)
}

func ApplyResearchEvidence(entry, evidence map[string]any, known, guards map[uint32]bool, masks ResearchCoverageMasks) bool {
	return applyResearchEvidence(entry, evidence, known, guards, masks)
}

func UpdateASNAuditBaseline(baselinePath, previousPath string, report map[string]any) error {
	return updateASNAuditBaseline(baselinePath, previousPath, report)
}

func DeriveASNAuditStatus(monitoring, discovery, research map[string]any) string {
	return deriveASNAuditStatus(monitoring, discovery, research)
}

func ResearchCountry(raw string) string { return researchCountry(raw) }

func CompactResearchStateBytes(state map[string]any) ([]byte, error) {
	return compactResearchStateBytes(state)
}

func FetchASNSnapshot(fetch JSONFetcher, asn uint32) (*Snapshot, error) {
	return fetchASNSnapshot(fetch, asn)
}

func ReadKnownOperatorSeeds(path string, seeds map[uint32]bool) error {
	return readKnownOperatorSeeds(path, seeds)
}

func GeofeedRegional(country string) bool { return geofeedRegional(country) }

func LoadResearchCoverageFrom(releaseDir, dataDir string, effective *ipset.Space) ResearchCoverageMasks {
	return loadResearchCoverageFrom(releaseDir, dataDir, effective)
}

func LoadAuditRUSpace(releaseDir string) (ipset.Space, error) {
	categories, _, err := loadAuditDATSpaces(releaseDir)
	if err != nil {
		return ipset.Space{}, err
	}
	return categories["RU"], nil
}

func RunPersistentASNResearch(ctx context.Context, path string, state map[string]any, fetch JSONFetcher, limit int, known, guards map[uint32]bool, masks ResearchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	return runPersistentASNResearch(ctx, path, state, fetch, limit, known, guards, masks, now, importedOnly...)
}

func RunPersistentASNResearchWithWorkers(ctx context.Context, path string, state map[string]any, fetch JSONFetcher, limit, maxWorkers int, known, guards map[uint32]bool, masks ResearchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	return runPersistentASNResearchWithWorkers(ctx, path, state, fetch, limit, maxWorkers, known, guards, masks, now, importedOnly...)
}

func RefreshImportedCoverage(state map[string]any, masks ResearchCoverageMasks) (bool, error) {
	return refreshImportedCoverage(state, masks)
}

func ScanIncrementalRIR(r io.Reader, seeds map[uint32]map[string]bool) error {
	return scanIncrementalRIR(r, seeds)
}

func CorporatePolicyDrift(dataDir, releaseDir string, research map[string]any) map[string]any {
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return map[string]any{"index_status": "UNAVAILABLE", "cache_status": "UNAVAILABLE", "findings": []any{}, "error": err.Error(), "automatic_admission": false, "production_registry_mutation": false}
	}
	return corporatePolicyDrift(targets, guards, dataDir, releaseDir, research)
}

func ResearchIndependence(evidence map[string]any) map[string]any {
	return researchIndependence(evidence)
}

func NormalizeResearchGroup(org string, asn uint32) string { return normalizeResearchGroup(org, asn) }

func ComputeExactResearchCoverage(v4, v6 []string, masks ResearchCoverageMasks) (map[string]any, error) {
	return computeExactResearchCoverage(v4, v6, masks)
}

func IXPDiscoverySources(entry map[string]any) []string { return ixpDiscoverySources(entry) }

func IXPRegionalCountry(country string) bool { return ixpRegionalCountry(country) }

func ResearchSourceSpec(source string) (issuer, dataset, family, endpoint, kind string) {
	return researchSourceSpec(source)
}

func RevalidateResearchClaims(evidence map[string]any, key, kind string) map[string]any {
	return revalidateResearchClaims(evidence, key, kind)
}

func foreignOrigins(origins []uint32, expected uint32) []uint32 {
	out := make([]uint32, 0, len(origins))
	seen := map[uint32]bool{}
	for _, origin := range origins {
		if origin != 0 && origin != expected && !seen[origin] {
			seen[origin] = true
			out = append(out, origin)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
