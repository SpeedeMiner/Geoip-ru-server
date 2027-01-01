package maint

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/cleanup"
)

// StalenessInputs provides all offline local registries and precomputed audit
// reports consumed by EvaluateMaintenanceStalenessWithInputs.
type StalenessInputs struct {
	DataDir         string
	FindingsState   map[string]any
	Registries      map[string]map[string]map[string]any
	CompanyASNs     map[uint32]bool
	GlobalGuards    map[uint32]bool
	ReviewReport    map[string]any
	ReviewDatesPath string
	RUBlockedFPPath string
	ExtraCandidates []cleanup.Candidate
	Coverage        *cleanup.CoverageSnapshot
}

// EvaluateMaintenanceStaleness runs all offline staleness detectors across local
// registries, findings state, optional RKN freshness report, and explicit
// candidates, producing confirmed safe cleanup actions plus the owner review
// queue for mandatory hard exclusions and escalated items.
func EvaluateMaintenanceStaleness(
	dataDir string,
	findingsState map[string]any,
	policyRows map[string]map[string]any,
	reviewDatesPath string,
	extraCandidates []cleanup.Candidate,
	coverage *cleanup.CoverageSnapshot,
	now time.Time,
) (cleanup.CleanupPlan, error) {
	registries := map[string]map[string]map[string]any{}
	if policyRows != nil {
		registries[companyPlanFile] = policyRows
	}
	return EvaluateMaintenanceStalenessWithInputs(StalenessInputs{
		DataDir:         dataDir,
		FindingsState:   findingsState,
		Registries:      registries,
		ReviewDatesPath: reviewDatesPath,
		ExtraCandidates: extraCandidates,
		Coverage:        coverage,
	}, now)
}

// EvaluateMaintenanceStalenessWithInputs runs all 8 offline staleness classes
// across local TSV registries, findings state, review-schedule (including RU
// reachability), verify-review-dates (including RKN freshness), optional
// ru_blocked_fp audit, and explicit extra candidates.
func EvaluateMaintenanceStalenessWithInputs(in StalenessInputs, now time.Time) (cleanup.CleanupPlan, error) {
	candidates := make([]cleanup.Candidate, 0, len(in.ExtraCandidates))
	seen := map[string]bool{}
	appendUnique := func(batch []cleanup.Candidate) {
		for _, c := range batch {
			key := fmt.Sprintf("%s|%s|%s", c.Class, c.TargetFile, c.EntryKey)
			if seen[key] {
				continue
			}
			seen[key] = true
			candidates = append(candidates, c)
		}
	}

	// Class 8: Offline exact duplicate & strict subsumption scan.
	if in.DataDir != "" {
		dupCands, err := cleanup.ScanRegistryDuplicates(in.DataDir, now)
		if err != nil {
			return cleanup.CleanupPlan{}, fmt.Errorf("scan registry duplicates: %w", err)
		}
		appendUnique(dupCands)
	}

	// Classes 1, 2, 3, 4: Live findings state translation.
	if len(in.FindingsState) > 0 {
		var companyRows, policyRows map[string]map[string]any
		if in.Registries != nil {
			companyRows = in.Registries[companyPlanFile]
			policyRows = in.Registries[policyPlanFile]
		}
		appendUnique(cleanup.CandidatesFromFindingsStateWithContext(
			in.FindingsState,
			companyRows,
			policyRows,
			in.GlobalGuards,
			now,
		))
	}

	// Classes 5, 6, 7 (non-mandatory): Review schedule investigations & RU reachability.
	if len(in.ReviewReport) > 0 {
		appendUnique(cleanup.CandidatesFromReviewSchedule(
			in.ReviewReport,
			in.Registries,
			in.CompanyASNs,
			in.GlobalGuards,
			now,
		))
	}

	// Class 7 (mandatory RKN freshness) and Class 6 fallback: verify-review-dates report.
	if in.ReviewDatesPath != "" {
		if doc, err := readJSONMap(in.ReviewDatesPath); err == nil {
			appendUnique(cleanup.CandidatesFromReviewDates(doc, in.Registries, in.CompanyASNs, now))
		} else if !os.IsNotExist(err) {
			return cleanup.CleanupPlan{}, fmt.Errorf("read review-dates report: %w", err)
		}
	}

	// Class 7 (non-mandatory): Optional ru_blocked_fp audit report.
	if in.RUBlockedFPPath != "" {
		if doc, err := readJSONMap(in.RUBlockedFPPath); err == nil {
			appendUnique(cleanup.CandidatesFromRUBlockedFP(doc, in.Registries, now))
		} else if !os.IsNotExist(err) {
			return cleanup.CleanupPlan{}, fmt.Errorf("read ru-blocked-fp report: %w", err)
		}
	}

	// Explicit caller-supplied candidates are always evaluated.
	candidates = append(candidates, in.ExtraCandidates...)
	return cleanup.BuildCleanupPlan(candidates, in.Coverage, now), nil
}

// recordOwnerReviewQueue synchronizes mState["owner_review_queue"] with the
// current run's owner review packets, removing stale or resolved entries that
// are no longer active so the queue does not accumulate indefinitely.
func recordOwnerReviewQueue(mState map[string]any, reviews []cleanup.OwnerReviewPacket, now time.Time) {
	if mState == nil {
		return
	}
	if len(reviews) == 0 {
		if existing, ok := mState["owner_review_queue"].(map[string]any); ok && len(existing) > 0 {
			mState["owner_review_queue"] = map[string]any{}
			mState["owner_review_queue_synced_at"] = findingISO(now)
		}
		return
	}
	queue := make(map[string]any, len(reviews))
	for _, rev := range reviews {
		if rev.ReviewID == "" {
			continue
		}
		item := map[string]any{
			"review_id":                rev.ReviewID,
			"class":                    string(rev.Class),
			"target_file":              rev.TargetFile,
			"entry_key":                rev.EntryKey,
			"mandatory_hard_exclusion": rev.MandatoryHard,
			"protection_reason":        rev.ProtectionReason,
			"recommended_action":       rev.RecommendedAction,
			"summary":                  rev.Summary,
			"evidence":                 rev.Evidence,
			"evidence_fingerprint":     rev.EvidenceFingerprint,
			"collected_at":             rev.CollectedAt,
		}
		if rev.ASN > 0 {
			item["asn"] = rev.ASN
		}
		if rev.Prefix != "" {
			item["prefix"] = rev.Prefix
		}
		if rev.SplitAdvisory != nil {
			item["split_advisory"] = rev.SplitAdvisory
		}
		queue[rev.ReviewID] = item
	}
	mState["owner_review_queue"] = queue
	mState["owner_review_queue_synced_at"] = findingISO(now)
}

var fallbackPrivateCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

func fallbackPrivateSpace() ipset.Space {
	prefixes := make([]netip.Prefix, 0, len(fallbackPrivateCIDRs))
	for _, raw := range fallbackPrivateCIDRs {
		if p, err := netip.ParsePrefix(raw); err == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	sp, _ := ipset.FromPrefixes(prefixes)
	return sp
}

func parseFlexiblePrefix(raw string) (netip.Prefix, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "-" {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(trimmed); err == nil {
		if !p.IsValid() || p.Bits() == 0 || p.Addr().Is4In6() {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil && !addr.Is4In6() {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

func parseTSVColumnSpace(content, col string) ipset.Space {
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(content, "\xef\xbb\xbf"), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return ipset.Space{}
	}
	header := strings.Split(lines[0], "\t")
	colIdx := -1
	for i, h := range header {
		if strings.EqualFold(strings.TrimSpace(h), col) {
			colIdx = i
			break
		}
	}
	if colIdx < 0 {
		return ipset.Space{}
	}
	prefixes := []netip.Prefix{}
	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if colIdx >= len(fields) {
			continue
		}
		for _, part := range strings.Split(fields[colIdx], ",") {
			if p, ok := parseFlexiblePrefix(part); ok {
				prefixes = append(prefixes, p)
			}
		}
	}
	sp, _ := ipset.FromPrefixes(prefixes)
	return sp
}

func parseCIDRListSpace(content string) ipset.Space {
	prefixes := []netip.Prefix{}
	for _, line := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(content, "\xef\xbb\xbf"), "\r\n", "\n"), "\n") {
		token, _, _ := strings.Cut(line, "#")
		if p, ok := parseFlexiblePrefix(token); ok {
			prefixes = append(prefixes, p)
		}
	}
	sp, _ := ipset.FromPrefixes(prefixes)
	return sp
}

func spaceFromCIDRStrings(cidrs []string) ipset.Space {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		if p, ok := parseFlexiblePrefix(raw); ok {
			prefixes = append(prefixes, p)
		}
	}
	sp, _ := ipset.FromPrefixes(prefixes)
	return sp
}

func isExclusionRegistryTarget(target string) bool {
	switch target {
	case "v41-regional-admission-exclusions.tsv",
		"v41-reviewed-ipv6-admission-exclusions.tsv",
		"v41-reviewed-unreachable.tsv":
		return true
	default:
		return false
	}
}

// buildPlannedCoverageSnapshot constructs a real before/after CoverageSnapshot
// from local registries, planned in-memory updatedContents, selected actions,
// and optional published release DAT/masks so VerifyCleanupInvariants is
// enforced on the live maintenance planning path.
func buildPlannedCoverageSnapshot(
	dataDir string,
	releaseDir string,
	selected []map[string]any,
	updatedContents map[string]string,
	cleanupPlan cleanup.CleanupPlan,
) (cleanup.CoverageSnapshot, error) {
	readFile := func(name string, after bool) (string, error) {
		if after {
			if content, ok := updatedContents[name]; ok {
				return content, nil
			}
		}
		raw, err := os.ReadFile(filepath.Join(dataDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				return "", nil
			}
			return "", err
		}
		return string(raw), nil
	}

	var privateSpace, releaseRU ipset.Space
	hasReleaseDAT := false
	datSHA := ""
	if releaseDir != "" {
		if cats, manifest, err := loadAuditDATSpaces(releaseDir); err == nil {
			hasReleaseDAT = true
			releaseRU = cats["RU"]
			privateSpace = cats["PRIVATE"]
			datSHA = manifest.Assets["geoip_RU.dat"].SHA256
		}
	}
	if !hasReleaseDAT {
		privateSpace = fallbackPrivateSpace()
	}

	rknAfterRaw, err := readFile("v41-reviewed-rkn-ip-records.tsv", true)
	if err != nil {
		return cleanup.CoverageSnapshot{}, err
	}
	tgBeforeRaw, err := readFile(telegramPlanFile, false)
	if err != nil {
		return cleanup.CoverageSnapshot{}, err
	}
	tgAfterRaw, err := readFile(telegramPlanFile, true)
	if err != nil {
		return cleanup.CoverageSnapshot{}, err
	}
	rknAfter := parseTSVColumnSpace(rknAfterRaw, "CIDR")
	tgBefore := parseCIDRListSpace(tgBeforeRaw)
	tgAfter := parseCIDRListSpace(tgAfterRaw)
	tgAdded := tgAfter.Subtract(tgBefore)

	mandatoryHard := rknAfter.Union(tgAfter)
	if hasReleaseDAT && datSHA != "" {
		if relMand, _, mErr := discoveryinput.ReadDiscoveryMasks(releaseDir, dataDir, datSHA); mErr == nil {
			mandatoryHard = relMand.Subtract(tgBefore.Subtract(tgAfter)).Union(rknAfter).Union(tgAfter)
		}
	}

	type regCol struct {
		file      string
		col       string
		protected bool
	}
	directSpecs := []regCol{
		{file: "v41-static-overrides.tsv", col: "cidr", protected: true},
		{file: "v41-reviewed-corporate-byoip.tsv", col: "prefix", protected: true},
		{file: "v41-reviewed-reachable-cdn.tsv", col: "address", protected: true},
		{file: "v41-reviewed-operator-prefixes.tsv", col: "prefix", protected: false},
		{file: "v41-temporary-release-retention.tsv", col: "prefix", protected: false},
	}
	exclSpecs := []regCol{
		{file: "v41-regional-admission-exclusions.tsv", col: "prefix"},
		{file: "v41-reviewed-ipv6-admission-exclusions.tsv", col: "prefix"},
		{file: "v41-reviewed-unreachable.tsv", col: "cidr"},
	}

	var beforeDirect, afterDirect, beforeProtectedReg ipset.Space
	for _, spec := range directSpecs {
		bRaw, err := readFile(spec.file, false)
		if err != nil {
			return cleanup.CoverageSnapshot{}, err
		}
		aRaw, err := readFile(spec.file, true)
		if err != nil {
			return cleanup.CoverageSnapshot{}, err
		}
		bSp := parseTSVColumnSpace(bRaw, spec.col)
		aSp := parseTSVColumnSpace(aRaw, spec.col)
		beforeDirect = beforeDirect.Union(bSp)
		afterDirect = afterDirect.Union(aSp)
		if spec.protected {
			beforeProtectedReg = beforeProtectedReg.Union(bSp)
		}
	}

	var beforeExcl, afterExcl ipset.Space
	for _, spec := range exclSpecs {
		bRaw, err := readFile(spec.file, false)
		if err != nil {
			return cleanup.CoverageSnapshot{}, err
		}
		aRaw, err := readFile(spec.file, true)
		if err != nil {
			return cleanup.CoverageSnapshot{}, err
		}
		beforeExcl = beforeExcl.Union(parseTSVColumnSpace(bRaw, spec.col))
		afterExcl = afterExcl.Union(parseTSVColumnSpace(aRaw, spec.col))
	}

	ovBeforeRaw, err := readFile(overlayPlanFile, false)
	if err != nil {
		return cleanup.CoverageSnapshot{}, err
	}
	ovAfterRaw, err := readFile(overlayPlanFile, true)
	if err != nil {
		return cleanup.CoverageSnapshot{}, err
	}
	beforeOverlayExcl := parseTSVColumnSpace(ovBeforeRaw, "excluded_prefixes")
	afterOverlayExcl := parseTSVColumnSpace(ovAfterRaw, "excluded_prefixes")
	overlayExclAdded := afterOverlayExcl.Subtract(beforeOverlayExcl)

	directAdded, directRemoved := afterDirect.Diff(beforeDirect)
	exclAdded, exclRemoved := afterExcl.Diff(beforeExcl)

	var beforeRU, beforeProtected ipset.Space
	if hasReleaseDAT {
		beforeRU = releaseRU
		beforeProtected = beforeProtectedReg.Intersect(releaseRU)
	} else {
		beforeRU = beforeDirect.Subtract(privateSpace).Subtract(mandatoryHard).Subtract(beforeExcl)
		beforeProtected = beforeProtectedReg.Intersect(beforeRU)
	}

	restoredFromExcl := exclRemoved.Subtract(privateSpace).Subtract(mandatoryHard)
	afterRU := beforeRU.Union(directAdded).Union(restoredFromExcl).
		Subtract(directRemoved).
		Subtract(exclAdded).
		Subtract(overlayExclAdded).
		Subtract(tgAdded)

	findingsByKey := map[string]cleanup.Finding{}
	for _, f := range cleanupPlan.Findings {
		if !f.ConfirmedStale {
			continue
		}
		sk := fmt.Sprintf("%s:%s:%s", f.Class, f.TargetFile, f.EntryKey)
		findingsByKey[sk] = f
	}

	var explainedRemovals, expectedRestorations ipset.Space
	for _, act := range selected {
		actType := researchText(act["action_type"])
		target := researchText(act["target_file"])
		source := researchText(act["source"])
		sourceKey := researchText(act["source_key"])

		if source == "staleness_cleanup" {
			if f, ok := findingsByKey[sourceKey]; ok {
				switch f.Disposition {
				case cleanup.DispositionSplitPrefix:
					if f.Split != nil {
						sp := spaceFromCIDRStrings(f.Split.RemovedCIDRs)
						if isExclusionRegistryTarget(target) {
							expectedRestorations = expectedRestorations.Union(sp)
						} else {
							explainedRemovals = explainedRemovals.Union(sp)
						}
					}
				case cleanup.DispositionAutoCleanup:
					if f.Prefix != "" {
						sp := spaceFromCIDRStrings([]string{f.Prefix})
						if isExclusionRegistryTarget(target) {
							expectedRestorations = expectedRestorations.Union(sp)
						} else {
							explainedRemovals = explainedRemovals.Union(sp)
						}
					}
				}
			}
			continue
		}

		if actType == "REMOVE_STALE_RULE" && (target == "v41-static-overrides.tsv" || target == "v41-temporary-release-retention.tsv") {
			if orig, ok := act["original_record"].(map[string]any); ok {
				raw := firstNonEmpty(researchText(orig["cidr"]), researchText(orig["prefix"]))
				if raw != "" {
					explainedRemovals = explainedRemovals.Union(spaceFromCIDRStrings([]string{raw}))
				}
			}
		}
		if actType == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
			explainedRemovals = explainedRemovals.Union(tgAdded)
		}
	}

	return cleanup.CoverageSnapshot{
		BeforeRU:             beforeRU,
		AfterRU:              afterRU,
		BeforeProtected:      beforeProtected,
		PrivateSpace:         privateSpace,
		MandatoryHardSpace:   mandatoryHard,
		ExplainedRemovals:    explainedRemovals,
		ExpectedRestorations: expectedRestorations,
	}, nil
}
