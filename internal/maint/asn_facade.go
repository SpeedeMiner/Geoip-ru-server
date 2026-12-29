package maint

import (
	"context"
	"io"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
)

type ASNAuditOptions = maintasn.ASNAuditOptions
type asnSnapshot = maintasn.Snapshot
type asnMonitorRow = maintasn.MonitorRow
type IndependentRoutingStatus = maintasn.IndependentRoutingStatus
type PrefixOriginObservation = maintasn.PrefixOriginObservation
type BGPOriginInvestigationInput = maintasn.BGPOriginInvestigationInput
type MixedHostingInput = maintasn.MixedHostingInput
type BGPOriginInvestigationResult = maintasn.BGPOriginInvestigationResult
type MixedHostingResult = maintasn.MixedHostingResult
type geofeedForeignPrefix = maintasn.GeofeedForeignPrefix

const findingsRules = "v42-findings-v2"
const findingsSchema = "v42-findings-state-v1"
const researchStateSchema = "v42-asn-research-state-v1"
const candidateImportHeader = "ASN\tCOUNTRY\tPROPOSED_CLASS\tLOCAL_CLOUD_CANDIDATE\tREVIEW_STATUS"
const corporateOriginIndex = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"

type asnMonitorTarget struct {
	asn                 uint32
	layer, group, class string
	country             string
	entity, evidence    string
	note                string
	excluded            map[string]bool
}

type researchCoverageMasks struct {
	ru, private, effective, mandatory, admission *ipset.Space
	datSHA, maskSHA                              string
	errors                                       []string
}

func RunASNAuditWithOptions(opts ASNAuditOptions) error {
	opts.DueRecheckHandler = runASNDueRecheck
	return maintasn.RunASNAuditWithOptions(opts)
}

func EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir string, now time.Time) (int, error) {
	return maintasn.EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir, now)
}

func readASNMonitorTargets(dataDir string) ([]asnMonitorTarget, map[uint32]bool, error) {
	targets, guards, err := maintasn.ReadASNMonitorTargets(dataDir)
	if err != nil {
		return nil, nil, err
	}
	result := make([]asnMonitorTarget, 0, len(targets))
	for _, target := range targets {
		result = append(result, asnMonitorTarget{
			asn: target.ASN, layer: target.Layer, group: target.Group, class: target.Class,
			country: target.Country, entity: target.Entity, evidence: target.Evidence,
			note: target.Note, excluded: target.Excluded,
		})
	}
	return result, guards, nil
}

func researchText(value any) string { return maintasn.ResearchText(value) }

func researchTime(value any) time.Time { return maintasn.ResearchTime(value) }

func researchStrings(values ...any) []string { return maintasn.ResearchStrings(values...) }

func loadResearchProgress(path string, importedOnly ...bool) (map[string]any, error) {
	return maintasn.LoadResearchProgress(path, importedOnly...)
}

func saveResearchProgress(path string, state map[string]any, now time.Time) error {
	return maintasn.SaveResearchProgress(path, state, now)
}

func researchCounter(value any) (int, error) { return maintasn.ResearchCounter(value) }

func writeResearchState(path string, state map[string]any) error {
	return maintasn.WriteResearchState(path, state)
}

func enqueueResearchCandidates(state map[string]any, rows []map[string]any, now time.Time) {
	maintasn.EnqueueResearchCandidates(state, rows, now)
}

func loadFindingsProgress(path string) (map[string]any, error) {
	return maintasn.LoadFindingsProgress(path)
}

func findingISO(now time.Time) string { return maintasn.FindingISO(now) }

func loadResearchCoverageFrom(releaseDir, dataDir string, effective *ipset.Space) researchCoverageMasks {
	m := maintasn.LoadResearchCoverageFrom(releaseDir, dataDir, effective)
	return researchCoverageMasks{ru: m.RU, private: m.Private, effective: m.Effective, mandatory: m.Mandatory, admission: m.Admission, datSHA: m.DatSHA, maskSHA: m.MaskSHA, errors: m.Errors}
}

func corporatePolicyDrift(dataDir, releaseDir string, research map[string]any) map[string]any {
	return maintasn.CorporatePolicyDrift(dataDir, releaseDir, research)
}

func researchIndependence(evidence map[string]any) map[string]any {
	return maintasn.ResearchIndependence(evidence)
}

func normalizeResearchGroup(org string, asn uint32) string {
	return maintasn.NormalizeResearchGroup(org, asn)
}

func computeExactResearchCoverage(v4, v6 []string, masks researchCoverageMasks) (map[string]any, error) {
	return maintasn.ComputeExactResearchCoverage(v4, v6, maintasn.ResearchCoverageMasks{
		RU: masks.ru, Private: masks.private, Effective: masks.effective, Mandatory: masks.mandatory, Admission: masks.admission,
		DatSHA: masks.datSHA, MaskSHA: masks.maskSHA, Errors: masks.errors,
	})
}

func ixpDiscoverySources(entry map[string]any) []string { return maintasn.IXPDiscoverySources(entry) }

func ixpRegionalCountry(country string) bool { return maintasn.IXPRegionalCountry(country) }

func researchSourceSpec(source string) (issuer, dataset, family, endpoint, kind string) {
	return maintasn.ResearchSourceSpec(source)
}

func revalidateResearchClaims(evidence map[string]any, key, kind string) map[string]any {
	return maintasn.RevalidateResearchClaims(evidence, key, kind)
}

func fetchASNSnapshot(fetch auditJSONFetcher, asn uint32) (*asnSnapshot, error) {
	return maintasn.FetchASNSnapshot(fetch, asn)
}

func readKnownOperatorSeeds(path string, seeds map[uint32]bool) error {
	return maintasn.ReadKnownOperatorSeeds(path, seeds)
}

func geofeedRegional(country string) bool { return maintasn.GeofeedRegional(country) }

func InvestigateBGPOriginMigration(in BGPOriginInvestigationInput, now time.Time) BGPOriginInvestigationResult {
	return maintasn.InvestigateBGPOriginMigration(in, now)
}

func InvestigateMixedHosting(in MixedHostingInput, now time.Time) MixedHostingResult {
	return maintasn.InvestigateMixedHosting(in, now)
}

func compactResearchStateBytes(state map[string]any) ([]byte, error) {
	return maintasn.CompactResearchStateBytes(state)
}

func findingFingerprint(value any) string { return maintasn.FindingFingerprint(value) }

func evaluateResearchCandidate(evidence map[string]any, known, guards map[uint32]bool) map[string]any {
	return maintasn.EvaluateResearchCandidate(evidence, known, guards)
}

func applyResearchEvidence(entry, evidence map[string]any, known, guards map[uint32]bool, masks researchCoverageMasks) bool {
	return maintasn.ApplyResearchEvidence(entry, evidence, known, guards, toASNResearchCoverage(masks))
}

func updateASNAuditBaseline(baselinePath, previousPath string, report map[string]any) error {
	return maintasn.UpdateASNAuditBaseline(baselinePath, previousPath, report)
}

func deriveASNAuditStatus(monitoring, discovery, research map[string]any) string {
	return maintasn.DeriveASNAuditStatus(monitoring, discovery, research)
}

func researchCountry(raw string) string { return maintasn.ResearchCountry(raw) }

func ImportCandidateTSV(statePath, tsvPath string, now time.Time) (int, int, error) {
	return maintasn.ImportCandidateTSV(statePath, tsvPath, now)
}

func runPersistentASNResearch(ctx context.Context, path string, state map[string]any, fetch auditJSONFetcher, limit int, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	return maintasn.RunPersistentASNResearch(ctx, path, state, fetch, limit, known, guards, toASNResearchCoverage(masks), now, importedOnly...)
}

func runPersistentASNResearchWithWorkers(ctx context.Context, path string, state map[string]any, fetch auditJSONFetcher, limit, maxWorkers int, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	return maintasn.RunPersistentASNResearchWithWorkers(ctx, path, state, fetch, limit, maxWorkers, known, guards, toASNResearchCoverage(masks), now, importedOnly...)
}

func refreshImportedCoverage(state map[string]any, masks researchCoverageMasks) (bool, error) {
	return maintasn.RefreshImportedCoverage(state, toASNResearchCoverage(masks))
}

func scanIncrementalRIR(r io.Reader, seeds map[uint32]map[string]bool) error {
	return maintasn.ScanIncrementalRIR(r, seeds)
}

func toASNResearchCoverage(m researchCoverageMasks) maintasn.ResearchCoverageMasks {
	return maintasn.ResearchCoverageMasks{RU: m.ru, Private: m.private, Effective: m.effective, Mandatory: m.mandatory, Admission: m.admission, DatSHA: m.datSHA, MaskSHA: m.maskSHA, Errors: m.errors}
}

func FinalizeCoveredImportedCandidates(state map[string]any, masks researchCoverageMasks, now time.Time) ([]string, error) {
	return maintasn.FinalizeCoveredImportedCandidates(state, toASNResearchCoverage(masks), now)
}

func RunKnownIncrementalShadow(dataDir, datPath, risDir, ipversePath, importedState string, now time.Time, stdout io.Writer) error {
	return maintasn.RunKnownIncrementalShadow(dataDir, datPath, risDir, ipversePath, importedState, now, stdout)
}

func RunIncrementalShadow(dataDir, seedPath string, rirPaths []string, datPath, hardPath string, offset, limit, budgetSeconds int, stdout io.Writer) error {
	return maintasn.RunIncrementalShadow(dataDir, seedPath, rirPaths, datPath, hardPath, offset, limit, budgetSeconds, stdout)
}

type incrementalObservation = maintasn.IncrementalObservation

func discoverIncrementalPrefixes(rows []incrementalObservation, known, guards map[uint32]bool, ru, private, hard *ipset.Space) (map[string]any, error) {
	return maintasn.DiscoverIncrementalPrefixes(rows, known, guards, ru, private, hard)
}

func prioritizeImportedNetNew(queue []uint32, entries map[string]any, masks researchCoverageMasks, now time.Time) ([]uint32, []uint32) {
	return maintasn.PrioritizeImportedNetNew(queue, entries, toASNResearchCoverage(masks), now)
}

func measureShadowValue(candidate ipset.Space, ru, private, hard *ipset.Space) map[string]any {
	return maintasn.MeasureShadowValue(candidate, ru, private, hard)
}

func fetchIncrementalObservations(ctx context.Context, seeds map[uint32]map[string]bool, offset, limit int, fetch auditJSONFetcher) ([]incrementalObservation, *int, []string) {
	return maintasn.FetchIncrementalObservations(ctx, seeds, offset, limit, fetch)
}

func compactResearchCandidate(entry map[string]any) map[string]any {
	return maintasn.CompactResearchCandidate(entry)
}

func researchBackoff(attempt int, now time.Time) string {
	return maintasn.ResearchBackoff(attempt, now)
}

func researchQueue(state map[string]any, now time.Time) ([]uint32, int) {
	return maintasn.ResearchQueue(state, now)
}

func researchProgressPath(path string, others ...string) error {
	return maintasn.ResearchProgressPath(path, others...)
}

func pruneFindings(state map[string]any, now time.Time) { maintasn.PruneFindings(state, now) }
