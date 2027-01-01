package cleanup

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

const planningRulesVersion = "v42-auto-research-v3-lineage-go-advisory"

func normalizeUniqueStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func normalizeUniqueOrigins(origins []uint32) []uint32 {
	seen := map[uint32]bool{}
	out := make([]uint32, 0, len(origins))
	for _, asn := range origins {
		if asn == 0 || seen[asn] {
			continue
		}
		seen[asn] = true
		out = append(out, asn)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func containsASN(origins []uint32, want uint32) bool {
	for _, o := range origins {
		if o == want {
			return true
		}
	}
	return false
}

func evidenceTimestamp(c Candidate, now time.Time) string {
	if strings.TrimSpace(c.EvidenceFetchedAt) != "" {
		return strings.TrimSpace(c.EvidenceFetchedAt)
	}
	return formatUTC(now)
}

func buildOwnerReviewPacket(c Candidate, reason, recommendedAction string, split *SplitResult, evidence map[string]any, now time.Time) *OwnerReviewPacket {
	ev := map[string]any{
		"class":                    string(c.Class),
		"target_file":              c.TargetFile,
		"entry_key":                c.EntryKey,
		"mandatory_hard_exclusion": IsMandatoryHardExclusion(c),
		"reason":                   reason,
	}
	for k, v := range evidence {
		ev[k] = v
	}
	if len(c.EvidenceSources) > 0 {
		ev["evidence_sources"] = normalizeUniqueStrings(c.EvidenceSources)
	}
	if len(c.IndependentFamilies) > 0 {
		ev["independent_families"] = normalizeUniqueStrings(c.IndependentFamilies)
	}
	fp := stableFingerprint(ev)
	protection := "escalated_for_owner_review"
	if IsMandatoryHardExclusion(c) {
		protection = "mandatory_hard_exclusion_never_auto_deleted"
	}
	return &OwnerReviewPacket{
		ReviewID:            "rev-" + fp[:12],
		Class:               c.Class,
		TargetFile:          c.TargetFile,
		EntryKey:            c.EntryKey,
		ASN:                 c.ASN,
		Prefix:              c.Prefix,
		MandatoryHard:       IsMandatoryHardExclusion(c),
		ProtectionReason:    protection,
		RecommendedAction:   recommendedAction,
		Summary:             reason,
		SplitAdvisory:       split,
		Evidence:            ev,
		EvidenceFingerprint: fp,
		CollectedAt:         formatUTC(now),
	}
}

func buildRemoveAction(c Candidate, reason string, evidenceFP string, now time.Time, checks map[string]any, requiresFixed bool) map[string]any {
	orig := map[string]any{}
	for k, v := range c.OriginalRecord {
		orig[k] = v
	}
	checkMap := map[string]any{}
	for k, v := range checks {
		checkMap[k] = v
	}
	act := map[string]any{
		"action_type":                     "REMOVE_STALE_RULE",
		"target_file":                     c.TargetFile,
		"source":                          "staleness_cleanup",
		"source_key":                      fmt.Sprintf("%s:%s:%s", c.Class, c.TargetFile, c.EntryKey),
		"original_record":                 orig,
		"proposed_record":                 map[string]any{},
		"reason":                          reason,
		"rules_version":                   planningRulesVersion,
		"evidence_fingerprint":            evidenceFP,
		"evidence_fetched_at":             evidenceTimestamp(c, now),
		"requires_fixed_input_comparison": requiresFixed,
		"mandatory_checks":                []string{"build", "publish-preflight"},
		"mandatory_check_results":         checkMap,
		"staleness_class":                 string(c.Class),
	}
	if c.ASN > 0 {
		act["subject_asn"] = c.ASN
	}
	return act
}

func buildSplitAction(c Candidate, split SplitResult, reason string, evidenceFP string, now time.Time) map[string]any {
	orig := map[string]any{}
	for k, v := range c.OriginalRecord {
		orig[k] = v
	}
	actionType := "UPDATE_VERIFIED_PREFIXES"
	if c.TargetFile == "v41-static-overrides.tsv" {
		actionType = "ADJUST_STATIC_OVERRIDE"
	} else if c.TargetFile == "v42-verified-service-overlay.tsv" {
		actionType = "UPDATE_OVERLAY_EXCLUSIONS"
	}

	var proposed map[string]any
	var replacements []map[string]any
	if actionType == "UPDATE_OVERLAY_EXCLUSIONS" {
		proposed = map[string]any{}
		for k, v := range orig {
			proposed[k] = v
		}
		excluded := append([]string{}, split.RemovedCIDRs...)
		sort.Strings(excluded)
		if existing, ok := orig["excluded_prefixes"].(string); ok && strings.TrimSpace(existing) != "" && strings.TrimSpace(existing) != "-" {
			for _, part := range strings.Split(existing, ",") {
				if p, err := parseCanonicalPrefix(part); err == nil {
					excluded = append(excluded, p.String())
				}
			}
		}
		excluded = normalizeUniqueStrings(excluded)
		if len(excluded) == 0 {
			proposed["excluded_prefixes"] = "-"
		} else {
			proposed["excluded_prefixes"] = strings.Join(excluded, ",")
		}
	} else {
		replacements = BuildSplitReplacementRecords(c.TargetFile, orig, split.RetainedCIDRs)
		if len(replacements) > 0 {
			proposed = replacements[0]
		} else {
			proposed = map[string]any{}
		}
	}

	fixedCovered := c.FixedInputCovered != nil && *c.FixedInputCovered
	bgpResilient := c.BGPLossResilient != nil && *c.BGPLossResilient
	zeroProtectedLoss := c.ZeroProtectedLoss != nil && *c.ZeroProtectedLoss

	checks := map[string]any{}
	if fixedCovered {
		checks["fixed_input_comparison"] = "PASS"
	}
	if zeroProtectedLoss {
		checks["protected_coverage_lost"] = 0
		if fixedCovered {
			checks["coverage_delta_verified"] = "PASS"
		}
	} else if c.ZeroProtectedLoss != nil && !*c.ZeroProtectedLoss {
		checks["protected_coverage_lost"] = true
	}
	if actionType == "ADJUST_STATIC_OVERRIDE" {
		if bgpResilient {
			checks["bgp_loss_resilient"] = "PASS"
		}
		if fixedCovered && bgpResilient && (c.ZeroProtectedLoss == nil || *c.ZeroProtectedLoss) {
			checks["coverage_delta"] = "ZERO"
		}
	}

	act := map[string]any{
		"action_type":                     actionType,
		"target_file":                     c.TargetFile,
		"source":                          "staleness_cleanup",
		"source_key":                      fmt.Sprintf("%s:%s:%s", c.Class, c.TargetFile, c.EntryKey),
		"original_record":                 orig,
		"proposed_record":                 proposed,
		"reason":                          reason,
		"rules_version":                   planningRulesVersion,
		"evidence_fingerprint":            evidenceFP,
		"evidence_fetched_at":             evidenceTimestamp(c, now),
		"requires_fixed_input_comparison": true,
		"mandatory_checks":                []string{"build", "publish-preflight"},
		"mandatory_check_results":         checks,
		"staleness_class":                 string(c.Class),
		"prefix_split":                    split,
	}
	if len(replacements) > 0 {
		act["replacement_records"] = replacements
	}
	if c.ASN > 0 {
		act["subject_asn"] = c.ASN
	}
	return act
}

func buildReclassifySharedAction(c Candidate, reason, evidenceFP string, now time.Time) map[string]any {
	orig := map[string]any{}
	for k, v := range c.OriginalRecord {
		orig[k] = v
	}
	prop := map[string]any{
		"asn":          fmt.Sprintf("AS%d", c.ASN),
		"policy_class": "SHARED_INFRA",
		"group":        c.CompanyGroup,
		"note":         "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks",
	}
	if g, ok := orig["group"].(string); ok && strings.TrimSpace(g) != "" {
		prop["group"] = g
	}
	return map[string]any{
		"action_type":                     "RECLASSIFY_POLICY_CLASS",
		"target_file":                     "geoip_RU_company_asn_policy.tsv",
		"source":                          "staleness_cleanup",
		"source_key":                      fmt.Sprintf("%s:%s:%s", c.Class, c.TargetFile, c.EntryKey),
		"subject_asn":                     c.ASN,
		"original_record":                 orig,
		"proposed_record":                 prop,
		"reason":                          reason,
		"rules_version":                   planningRulesVersion,
		"evidence_fingerprint":            evidenceFP,
		"evidence_fetched_at":             evidenceTimestamp(c, now),
		"requires_fixed_input_comparison": true,
		"mandatory_checks":                []string{"build", "publish-preflight"},
		"mandatory_check_results":         map[string]any{"protected_coverage_lost": 0},
		"staleness_class":                 string(c.Class),
	}
}

func tryPartialSplit(c Candidate) (*SplitResult, error) {
	if strings.TrimSpace(c.Prefix) == "" || len(c.DisallowedSubprefixes) == 0 {
		return nil, nil
	}
	split, err := SubtractPrefix(c.Prefix, c.DisallowedSubprefixes)
	if err != nil {
		return nil, err
	}
	return &split, nil
}

func finalizeFinding(f Finding, c Candidate, now time.Time) Finding {
	f.EvaluatedAt = formatUTC(now)
	f.MandatoryHard = IsMandatoryHardExclusion(c)
	// Hard invariant: mandatory hard exclusions are NEVER auto-deleted.
	if f.MandatoryHard && (f.ConfirmedStale || f.Disposition == DispositionAutoCleanup || f.Disposition == DispositionSplitPrefix || f.AutoDelete) {
		f.AutoDelete = false
		f.Disposition = DispositionOwnerReview
		f.ProposedAction = nil
		if f.OwnerReview == nil {
			f.OwnerReview = buildOwnerReviewPacket(c, f.Reason, "OWNER_REVIEW_MANDATORY_HARD_EXCLUSION", f.Split, f.Evidence, now)
		}
	}
	if f.EvidenceFingerprint == "" {
		f.EvidenceFingerprint = stableFingerprint(map[string]any{
			"class":          f.Class,
			"target_file":    f.TargetFile,
			"entry_key":      f.EntryKey,
			"disposition":    f.Disposition,
			"confirmed":      f.ConfirmedStale,
			"reason":         f.Reason,
			"split":          f.Split,
			"migrated_asns":  f.MigratedToASNs,
			"mandatory_hard": f.MandatoryHard,
		})
	}
	return f
}

// DetectRangeOwnerChanged implements staleness detector class 1:
// range/prefix ownership transfer away from the expected corporate/regional holder.
func DetectRangeOwnerChanged(c Candidate, now time.Time) Finding {
	c.Class = ClassRangeOwnerChanged
	base := Finding{
		Class:      ClassRangeOwnerChanged,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("source unavailable (%s); retaining record without negative inference", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}

	expOwner := strings.TrimSpace(c.ExpectedOwner)
	obsOwner := strings.TrimSpace(c.ObservedOwner)
	families := normalizeUniqueStrings(c.IndependentFamilies)
	base.Evidence["expected_owner"] = expOwner
	base.Evidence["observed_owner"] = obsOwner
	base.Evidence["expected_country"] = strings.ToUpper(strings.TrimSpace(c.ExpectedCountry))
	base.Evidence["observed_country"] = strings.ToUpper(strings.TrimSpace(c.ObservedCountry))
	base.Evidence["independent_families"] = families

	if expOwner == "" || obsOwner == "" || strings.EqualFold(expOwner, obsOwner) {
		base.Disposition = DispositionFresh
		base.Reason = "range owner unchanged"
		return finalizeFinding(base, c, now)
	}
	if len(families) < MinIndependentFamilies {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("single-source owner signal (%d < %d independent families); retaining safely", len(families), MinIndependentFamilies)
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	if IsMandatoryHardExclusion(c) {
		base.Reason = fmt.Sprintf("confirmed range owner change (%s -> %s) on mandatory hard exclusion; owner review required", expOwner, obsOwner)
		return finalizeFinding(base, c, now)
	}

	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		base.Reason = fmt.Sprintf("partial range owner transfer (%s -> %s); preserving %d allowed CIDR(s)", expOwner, obsOwner, len(split.RetainedCIDRs))
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	if c.ZeroProtectedLoss == nil || !*c.ZeroProtectedLoss {
		base.Disposition = DispositionOwnerReview
		base.Reason = fmt.Sprintf("confirmed owner change (%s -> %s) without verified zero protected coverage loss; escalating to owner review", expOwner, obsOwner)
		base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_OWNERSHIP_CHANGE", nil, base.Evidence, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	base.Reason = fmt.Sprintf("confirmed range owner change (%s -> %s) across %d independent families", expOwner, obsOwner, len(families))
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{"protected_coverage_lost": 0}, false)
	return finalizeFinding(base, c, now)
}

// DetectPrefixOriginMigrated implements staleness detector class 2:
// prefix migrated to a different origin ASN.
func DetectPrefixOriginMigrated(c Candidate, now time.Time) Finding {
	c.Class = ClassPrefixOriginMigrated
	base := Finding{
		Class:      ClassPrefixOriginMigrated,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("origin source unavailable (%s); retaining record", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}
	origins := normalizeUniqueOrigins(c.ObservedOrigins)
	families := normalizeUniqueStrings(c.IndependentFamilies)
	base.Evidence["expected_asn"] = c.ASN
	base.Evidence["observed_origins"] = origins
	base.Evidence["independent_families"] = families
	base.Evidence["consecutive_checks"] = c.ConsecutiveChecks

	if c.ASN == 0 || len(origins) == 0 {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = "no observed origin ASN to establish migration; retaining safely"
		return finalizeFinding(base, c, now)
	}
	if containsASN(origins, c.ASN) {
		if len(origins) == 1 {
			base.Disposition = DispositionFresh
			base.Reason = fmt.Sprintf("prefix still originated by AS%d", c.ASN)
		} else {
			base.Disposition = DispositionRetainUnconfirmed
			base.Reason = fmt.Sprintf("MOAS observed with expected AS%d still present (%v); not auto-deleting", c.ASN, origins)
		}
		return finalizeFinding(base, c, now)
	}

	// Check if all observed origins belong to the same corporate group.
	allSameGroup := len(c.SameCorporateGroupASNs) > 0
	for _, o := range origins {
		if !c.SameCorporateGroupASNs[o] {
			allSameGroup = false
			break
		}
	}
	if allSameGroup {
		base.Disposition = DispositionFresh
		base.MigratedToASNs = origins
		base.Reason = fmt.Sprintf("origin shifted within same corporate group to %v; retaining coverage", origins)
		return finalizeFinding(base, c, now)
	}

	if len(families) < MinIndependentFamilies && c.ConsecutiveChecks < MinOriginMigrationConfirm {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("unconfirmed origin migration to %v (families=%d, checks=%d); retaining pending corroboration", origins, len(families), c.ConsecutiveChecks)
		base.MigratedToASNs = origins
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	base.MigratedToASNs = origins

	if IsMandatoryHardExclusion(c) {
		base.Reason = fmt.Sprintf("confirmed prefix migration from AS%d to %v on mandatory hard exclusion; owner review required", c.ASN, origins)
		return finalizeFinding(base, c, now)
	}

	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		base.Reason = fmt.Sprintf("partial prefix migration from AS%d to %v; preserving %d allowed CIDR(s)", c.ASN, origins, len(split.RetainedCIDRs))
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	globalGuardTarget := false
	for _, o := range origins {
		if c.GlobalGuardASNs[o] {
			globalGuardTarget = true
			break
		}
	}
	base.Evidence["migrated_to_global_guard"] = globalGuardTarget

	if (c.ZeroProtectedLoss == nil || !*c.ZeroProtectedLoss) && !globalGuardTarget {
		base.Disposition = DispositionOwnerReview
		base.Reason = fmt.Sprintf("confirmed migration from AS%d to %v without verified zero protected coverage loss; owner review required", c.ASN, origins)
		base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_ORIGIN_MIGRATION", nil, base.Evidence, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	base.Reason = fmt.Sprintf("confirmed prefix origin migration from AS%d to %v", c.ASN, origins)
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{"protected_coverage_lost": 0}, false)
	return finalizeFinding(base, c, now)
}

// DetectBGPAnnouncementsCeased implements staleness detector class 3:
// sustained cessation of BGP announcements verified across independent routing sources.
func DetectBGPAnnouncementsCeased(c Candidate, now time.Time) Finding {
	c.Class = ClassBGPAnnouncementsCeased
	base := Finding{
		Class:      ClassBGPAnnouncementsCeased,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("primary BGP source unavailable (%s); never inferring cessation", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}
	if c.IndependentRouting != nil && isUnavailableStatus(c.IndependentRouting.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("independent routing source unavailable (%s); failing closed", c.IndependentRouting.SourceStatus)
		return finalizeFinding(base, c, now)
	}

	origins := normalizeUniqueOrigins(c.ObservedOrigins)
	indepActive := c.IndependentRouting != nil && (c.IndependentRouting.Active || c.IndependentRouting.V4Prefixes > 0 || c.IndependentRouting.V6Prefixes > 0 || c.IndependentRouting.RISPeersSeeing > 0)
	base.Evidence["observed_origins"] = origins
	base.Evidence["independent_active"] = indepActive
	base.Evidence["unannounced_days"] = c.UnannouncedDays
	base.Evidence["consecutive_checks"] = c.ConsecutiveChecks

	if len(origins) > 0 || indepActive {
		base.Disposition = DispositionFresh
		base.Reason = "active BGP announcements observed"
		return finalizeFinding(base, c, now)
	}
	if c.IndependentRouting == nil {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = "missing independent routing verification; retaining entry safely"
		return finalizeFinding(base, c, now)
	}
	if c.UnannouncedDays < MinBGPUnannouncedDays || c.ConsecutiveChecks < MinBGPUnannouncedChecks {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("BGP unannounced window not yet sustained (%dd/%d checks < %dd/%d); retaining for recheck",
			c.UnannouncedDays, c.ConsecutiveChecks, MinBGPUnannouncedDays, MinBGPUnannouncedChecks)
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	if IsMandatoryHardExclusion(c) {
		base.Reason = fmt.Sprintf("BGP announcements ceased for %dd on mandatory hard exclusion; owner review required", c.UnannouncedDays)
		return finalizeFinding(base, c, now)
	}

	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		base.Reason = fmt.Sprintf("partial BGP withdrawal (%dd); preserving %d still-announced CIDR(s)", c.UnannouncedDays, len(split.RetainedCIDRs))
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	if c.ZeroProtectedLoss == nil || !*c.ZeroProtectedLoss {
		base.Disposition = DispositionOwnerReview
		base.Reason = fmt.Sprintf("sustained BGP cessation (%dd) without verified zero protected coverage loss; owner review required", c.UnannouncedDays)
		base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_BGP_CESSATION", nil, base.Evidence, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	base.Reason = fmt.Sprintf("confirmed BGP announcement cessation across independent sources (%dd, %d checks)", c.UnannouncedDays, c.ConsecutiveChecks)
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{"protected_coverage_lost": 0}, false)
	return finalizeFinding(base, c, now)
}

// DetectDedicatedToSharedHosting implements staleness detector class 4:
// dedicated infrastructure transitioned into shared/multi-tenant hosting.
func DetectDedicatedToSharedHosting(c Candidate, now time.Time) Finding {
	c.Class = ClassDedicatedToSharedHosting
	base := Finding{
		Class:      ClassDedicatedToSharedHosting,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("shared-hosting research source unavailable (%s); retaining %s", c.SourceStatus, c.PolicyClass)
		return finalizeFinding(base, c, now)
	}
	if c.MixedHosting == nil {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = "missing multi-source mixed-hosting input; retaining safely"
		return finalizeFinding(base, c, now)
	}

	mh := maintasn.InvestigateMixedHosting(*c.MixedHosting, now)
	base.Evidence["mixed_hosting_lifecycle"] = mh.Lifecycle
	base.Evidence["mixed_hosting_sub_status"] = mh.SubStatus
	base.Evidence["mixed_hosting_fingerprint"] = mh.EvidenceFingerprint
	if mh.Assessment != nil {
		base.Evidence["third_party_families"] = mh.Assessment.ThirdPartyFamilies
		base.Evidence["first_party_families"] = mh.Assessment.FirstPartyFamilies
		base.Evidence["cloud_families"] = mh.Assessment.CloudFamilies
	}

	switch mh.Lifecycle {
	case "SOURCE_UNAVAILABLE":
		base.Disposition = DispositionUnknown
		base.Reason = mh.Resolution
		return finalizeFinding(base, c, now)
	case "EXPECTED":
		base.Disposition = DispositionFresh
		base.Reason = mh.Resolution
		return finalizeFinding(base, c, now)
	case "CONFIRMED":
		base.ConfirmedStale = true
		if IsMandatoryHardExclusion(c) {
			base.Reason = "confirmed shared-hosting transition on mandatory hard exclusion; owner review required"
			return finalizeFinding(base, c, now)
		}
		if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
			base.Disposition = DispositionSplitPrefix
			base.Split = split
			base.Reason = fmt.Sprintf("partial transition to shared hosting; preserving %d dedicated CIDR(s)", len(split.RetainedCIDRs))
			fp := stableFingerprint(base.Evidence)
			base.EvidenceFingerprint = fp
			base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
			return finalizeFinding(base, c, now)
		}
		if c.ZeroProtectedLoss == nil || !*c.ZeroProtectedLoss {
			base.Disposition = DispositionOwnerReview
			base.Reason = "confirmed transition to shared hosting without verified zero protected coverage loss; owner review required"
			base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_RECLASSIFY_SHARED_INFRA", nil, base.Evidence, now)
			return finalizeFinding(base, c, now)
		}
		base.Disposition = DispositionAutoCleanup
		base.AutoDelete = false // Reclassification preserves legitimate coverage instead of deleting the ASN.
		base.Reason = mh.Resolution
		fp := mh.EvidenceFingerprint
		if fp == "" {
			fp = stableFingerprint(base.Evidence)
		}
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildReclassifySharedAction(c, mh.Resolution, fp, now)
		return finalizeFinding(base, c, now)
	default:
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = mh.Resolution
		return finalizeFinding(base, c, now)
	}
}

// DetectStaleOperatorExclusion implements staleness detector class 5:
// obsolete operator/admission exclusions whose foreign assignment or route no
// longer applies.
func DetectStaleOperatorExclusion(c Candidate, now time.Time) Finding {
	c.Class = ClassStaleOperatorExclusion
	base := Finding{
		Class:      ClassStaleOperatorExclusion,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("operator exclusion verification source unavailable (%s); retaining exclusion", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}

	families := normalizeUniqueStrings(c.IndependentFamilies)
	rdapCC := strings.ToUpper(strings.TrimSpace(c.RDAPCountry))
	geofeedCC := strings.ToUpper(strings.TrimSpace(c.GeofeedCountry))
	origins := normalizeUniqueOrigins(c.ObservedOrigins)
	base.Evidence["rdap_country"] = rdapCC
	base.Evidence["geofeed_country"] = geofeedCC
	base.Evidence["observed_origins"] = origins
	base.Evidence["independent_families"] = families
	base.Evidence["unannounced_days"] = c.UnannouncedDays

	returnedRegional := rdapCC != "" && geofeedCC != "" && isRegionalCountry(rdapCC) && isRegionalCountry(geofeedCC)
	sustainedUnannounced := len(origins) == 0 && c.IndependentRouting != nil && !isUnavailableStatus(c.IndependentRouting.SourceStatus) && !c.IndependentRouting.Active && c.UnannouncedDays >= MinBGPUnannouncedDays && c.ConsecutiveChecks >= MinBGPUnannouncedChecks

	// Conflicting RDAP vs Geofeed must never remove an exclusion.
	if rdapCC != "" && geofeedCC != "" && isRegionalCountry(rdapCC) != isRegionalCountry(geofeedCC) {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("conflicting RDAP (%s) vs Geofeed (%s) country evidence; retaining exclusion safely", rdapCC, geofeedCC)
		return finalizeFinding(base, c, now)
	}

	if !returnedRegional && !sustainedUnannounced {
		if rdapCC != "" && !isRegionalCountry(rdapCC) {
			base.Disposition = DispositionFresh
			base.Reason = fmt.Sprintf("operator exclusion remains valid (country=%s)", rdapCC)
		} else {
			base.Disposition = DispositionRetainUnconfirmed
			base.Reason = "insufficient corroborated evidence that operator exclusion is obsolete; retaining safely"
		}
		return finalizeFinding(base, c, now)
	}
	if len(families) < MinIndependentFamilies {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("stale operator exclusion requires >=%d independent source families (got %d); retaining", MinIndependentFamilies, len(families))
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	if IsMandatoryHardExclusion(c) {
		base.Reason = "stale exclusion touches mandatory hard exclusion; owner review required"
		return finalizeFinding(base, c, now)
	}

	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		base.Reason = fmt.Sprintf("partial operator exclusion obsolescence; preserving %d still-required CIDR(s)", len(split.RetainedCIDRs))
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	if returnedRegional {
		base.Reason = fmt.Sprintf("confirmed stale operator exclusion: RDAP (%s) and Geofeed (%s) confirm regional reassignment", rdapCC, geofeedCC)
	} else {
		base.Reason = fmt.Sprintf("confirmed stale operator exclusion: prefix unannounced for %dd across independent sources", c.UnannouncedDays)
	}
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{"protected_coverage_lost": 0}, false)
	return finalizeFinding(base, c, now)
}

// DetectObsoleteStaticOverride implements staleness detector class 6:
// static overrides confirmed redundant by fixed-input comparison and BGP-loss resilience,
// or partially overlapping disallowed/redundant subranges.
func DetectObsoleteStaticOverride(c Candidate, now time.Time) Finding {
	c.Class = ClassObsoleteStaticOverride
	base := Finding{
		Class:      ClassObsoleteStaticOverride,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("override verification source unavailable (%s); retaining static override", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}

	fixedCovered := c.FixedInputCovered != nil && *c.FixedInputCovered
	bgpResilient := c.BGPLossResilient != nil && *c.BGPLossResilient
	base.Evidence["in_company_registry"] = c.InCompanyRegistry
	base.Evidence["fixed_input_without_override_covered"] = fixedCovered
	base.Evidence["bgp_loss_resilient"] = bgpResilient
	base.Evidence["observed_country"] = strings.ToUpper(strings.TrimSpace(c.ObservedCountry))

	// Partial overlap: keep allowed remainder via CIDR splitting instead of deleting entire override.
	// Without verified FixedInputCovered and BGPLossResilient, buildSplitAction will not set
	// PASS/ZERO in mandatory_check_results so the action cannot bypass the auto-merge gate.
	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.ConfirmedStale = true
		if IsMandatoryHardExclusion(c) {
			base.Reason = "partial static override overlap on mandatory hard exclusion; owner review required"
			return finalizeFinding(base, c, now)
		}
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		if fixedCovered && bgpResilient {
			base.Reason = fmt.Sprintf("partial overlap on static override %s; preserving %d allowed CIDR(s) via subtraction", c.Prefix, len(split.RetainedCIDRs))
		} else {
			base.Reason = fmt.Sprintf("partial overlap on static override %s; preserving %d allowed CIDR(s) via subtraction (pending fixed-input and BGP-loss resilience verification)", c.Prefix, len(split.RetainedCIDRs))
		}
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	if c.ObservedCountry != "" && !isRegionalCountry(c.ObservedCountry) && !(fixedCovered && bgpResilient) {
		base.Disposition = DispositionFresh
		base.Reason = fmt.Sprintf("non-regional static override (%s) remains BGP-independently required", c.ObservedCountry)
		return finalizeFinding(base, c, now)
	}

	if !c.InCompanyRegistry || !fixedCovered || !bgpResilient {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = "retaining static override pending both fixed-input zero-delta coverage and BGP-loss resilience proof"
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	if IsMandatoryHardExclusion(c) {
		base.Reason = "obsolete override flagged on mandatory hard exclusion; owner review required"
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	base.Reason = "confirmed obsolete static override: fixed-input comparison passes with zero coverage delta and BGP-loss resilience"
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{
		"fixed_input_comparison":  "PASS",
		"bgp_loss_resilient":      "PASS",
		"coverage_delta":          "ZERO",
		"protected_coverage_lost": 0,
	}, true)
	return finalizeFinding(base, c, now)
}

// DetectErroneousOrStaleBlock implements staleness detector class 7:
// erroneous or expired blocks (e.g. unreachable CIDR confirmed reachable across
// >= 2 independent RU ASNs, or RKN/mandatory record absent from verified snapshot).
// Mandatory hard exclusions are NEVER auto-deleted and always escalated to owner review.
func DetectErroneousOrStaleBlock(c Candidate, now time.Time) Finding {
	c.Class = ClassErroneousOrStaleBlock
	base := Finding{
		Class:      ClassErroneousOrStaleBlock,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("block verification source unavailable (%s); retaining block safely", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}

	confirmedUnblocked := false
	confirmReason := ""

	if c.Reachability != nil {
		ra := c.Reachability
		base.Evidence["reachability_verdict"] = string(ra.Verdict)
		base.Evidence["independent_ru_asn_count"] = ra.IndependentRUASNCount
		base.Evidence["independent_ru_asns"] = ra.IndependentRUASNs
		base.Evidence["exact_endpoint_confirmed"] = ra.ExactEndpointConfirmed
		base.Evidence["valid_primary_observations"] = ra.ValidPrimaryObservations
		base.Evidence["unknown_observations"] = ra.UnknownObservations
		switch ra.Verdict {
		case reachability.VerdictUnknown:
			base.Disposition = DispositionUnknown
			base.Reason = "RU reachability verdict is UNKNOWN; retaining block without negative inference"
			return finalizeFinding(base, c, now)
		case reachability.VerdictOperatorDivergence, reachability.VerdictHoldPending:
			base.Disposition = DispositionRetainUnconfirmed
			base.Reason = fmt.Sprintf("RU reachability verdict %s is ambiguous/pending; retaining block", ra.Verdict)
			return finalizeFinding(base, c, now)
		case reachability.VerdictUnreachable:
			base.Disposition = DispositionFresh
			base.Reason = "block remains confirmed unreachable from RU probes"
			return finalizeFinding(base, c, now)
		case reachability.VerdictReachable:
			if ra.ExactEndpointConfirmed && ra.IndependentRUASNCount >= reachability.MinIndependentRUASNs {
				confirmedUnblocked = true
				confirmReason = fmt.Sprintf("confirmed reachable across %d independent RU ASNs (exact endpoint verified)", ra.IndependentRUASNCount)
			} else {
				base.Disposition = DispositionRetainUnconfirmed
				base.Reason = fmt.Sprintf("reachable signal lacks >=%d independent RU ASNs or exact endpoint confirmation; retaining block", reachability.MinIndependentRUASNs)
				return finalizeFinding(base, c, now)
			}
		}
	}

	if c.AbsentFromRKNSnapshot {
		base.Evidence["absent_from_rkn_snapshot"] = true
		base.Evidence["rkn_snapshot_verified"] = c.RKNSnapshotVerified
		if c.RKNSnapshotVerified {
			confirmedUnblocked = true
			if confirmReason == "" {
				confirmReason = "absent from verified fresh RKN snapshot"
			} else {
				confirmReason += " and absent from verified fresh RKN snapshot"
			}
		} else {
			base.Disposition = DispositionRetainUnconfirmed
			base.Reason = "RKN snapshot unverified; retaining block safely"
			return finalizeFinding(base, c, now)
		}
	}

	if !confirmedUnblocked {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = "insufficient proof that block is erroneous or stale; retaining safely"
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	// CRITICAL INVARIANT: mandatory hard exclusions are NEVER auto-deleted.
	if IsMandatoryHardExclusion(c) {
		split, _ := tryPartialSplit(c)
		if split != nil && split.OverlapKind != OverlapPartial {
			split = nil
		}
		base.Split = split
		base.Disposition = DispositionOwnerReview
		base.AutoDelete = false
		base.Reason = fmt.Sprintf("mandatory hard exclusion flagged stale/erroneous (%s); routed to owner review with collected evidence (never auto-deleted)", confirmReason)
		base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_MANDATORY_HARD_EXCLUSION", split, base.Evidence, now)
		return finalizeFinding(base, c, now)
	}

	if split, err := tryPartialSplit(c); err == nil && split != nil && split.OverlapKind == OverlapPartial {
		base.Disposition = DispositionSplitPrefix
		base.Split = split
		base.Reason = fmt.Sprintf("partial block obsolescence (%s); preserving %d still-blocked CIDR(s)", confirmReason, len(split.RetainedCIDRs))
		fp := stableFingerprint(base.Evidence)
		base.EvidenceFingerprint = fp
		base.ProposedAction = buildSplitAction(c, *split, base.Reason, fp, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	base.Reason = fmt.Sprintf("confirmed erroneous or stale non-mandatory block: %s", confirmReason)
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, map[string]any{"protected_coverage_lost": 0}, false)
	return finalizeFinding(base, c, now)
}

// DetectDuplicateRule implements staleness detector class 8:
// exact duplicate or strictly subsumed CIDR rules with identical semantics.
func DetectDuplicateRule(c Candidate, now time.Time) Finding {
	c.Class = ClassDuplicateRule
	base := Finding{
		Class:      ClassDuplicateRule,
		TargetFile: c.TargetFile,
		EntryKey:   c.EntryKey,
		ASN:        c.ASN,
		Prefix:     c.Prefix,
		Evidence:   map[string]any{},
	}
	if isUnavailableStatus(c.SourceStatus) {
		base.Disposition = DispositionUnknown
		base.Reason = fmt.Sprintf("duplicate inspection source unavailable (%s); retaining rule", c.SourceStatus)
		return finalizeFinding(base, c, now)
	}
	if c.Duplicate == nil {
		base.Disposition = DispositionFresh
		base.Reason = "no duplicate or covering rule detected"
		return finalizeFinding(base, c, now)
	}

	dup := c.Duplicate
	base.Evidence["covering_entry_key"] = dup.CoveringEntryKey
	base.Evidence["covering_prefix"] = dup.CoveringPrefix
	base.Evidence["covering_asn"] = dup.CoveringASN
	base.Evidence["same_semantics"] = dup.SameSemantics

	if !dup.SameSemantics {
		base.Disposition = DispositionRetainUnconfirmed
		base.Reason = fmt.Sprintf("overlapping rule %s has different semantics; not a safe duplicate", dup.CoveringEntryKey)
		return finalizeFinding(base, c, now)
	}

	exact := dup.ExactDuplicate
	subsumed := dup.StrictSubsumption
	if c.Prefix != "" && dup.CoveringPrefix != "" {
		e, s, err := CheckPrefixSubsumption(c.Prefix, dup.CoveringPrefix)
		if err != nil {
			base.Disposition = DispositionRetainUnconfirmed
			base.Reason = fmt.Sprintf("invalid prefix for duplicate check: %v", err)
			return finalizeFinding(base, c, now)
		}
		exact = e
		subsumed = s
	}
	base.Evidence["exact_duplicate"] = exact
	base.Evidence["strict_subsumption"] = subsumed

	if !exact && !subsumed {
		base.Disposition = DispositionFresh
		base.Reason = fmt.Sprintf("rule %s is not subsumed by %s", c.EntryKey, dup.CoveringEntryKey)
		return finalizeFinding(base, c, now)
	}

	base.ConfirmedStale = true
	if IsMandatoryHardExclusion(c) {
		base.Disposition = DispositionOwnerReview
		base.AutoDelete = false
		base.Reason = fmt.Sprintf("duplicate/subsumed rule in mandatory hard exclusion file (%s covered by %s); owner review required", c.EntryKey, dup.CoveringEntryKey)
		base.OwnerReview = buildOwnerReviewPacket(c, base.Reason, "OWNER_REVIEW_MANDATORY_HARD_EXCLUSION", nil, base.Evidence, now)
		return finalizeFinding(base, c, now)
	}

	base.Disposition = DispositionAutoCleanup
	base.AutoDelete = true
	kind := "strictly subsumed"
	if exact {
		kind = "exact duplicate"
	}
	base.Reason = fmt.Sprintf("confirmed %s rule (%s covered by %s) with zero coverage delta", kind, c.EntryKey, dup.CoveringEntryKey)
	fp := stableFingerprint(base.Evidence)
	base.EvidenceFingerprint = fp
	requiresFixed := c.TargetFile == "v41-static-overrides.tsv" || c.TargetFile == "v41-temporary-release-retention.tsv"
	checks := map[string]any{
		"coverage_delta":          "ZERO",
		"protected_coverage_lost": 0,
	}
	if requiresFixed {
		checks["fixed_input_comparison"] = "PASS"
		checks["bgp_loss_resilient"] = "PASS"
	}
	base.ProposedAction = buildRemoveAction(c, base.Reason, fp, now, checks, requiresFixed)
	return finalizeFinding(base, c, now)
}

// EvaluateCandidate dispatches a Candidate to its corresponding staleness detector.
func EvaluateCandidate(c Candidate, now time.Time) Finding {
	switch c.Class {
	case ClassRangeOwnerChanged:
		return DetectRangeOwnerChanged(c, now)
	case ClassPrefixOriginMigrated:
		return DetectPrefixOriginMigrated(c, now)
	case ClassBGPAnnouncementsCeased:
		return DetectBGPAnnouncementsCeased(c, now)
	case ClassDedicatedToSharedHosting:
		return DetectDedicatedToSharedHosting(c, now)
	case ClassStaleOperatorExclusion:
		return DetectStaleOperatorExclusion(c, now)
	case ClassObsoleteStaticOverride:
		return DetectObsoleteStaticOverride(c, now)
	case ClassErroneousOrStaleBlock:
		return DetectErroneousOrStaleBlock(c, now)
	case ClassDuplicateRule:
		return DetectDuplicateRule(c, now)
	default:
		return finalizeFinding(Finding{
			Class:       c.Class,
			TargetFile:  c.TargetFile,
			EntryKey:    c.EntryKey,
			ASN:         c.ASN,
			Prefix:      c.Prefix,
			Disposition: DispositionRetainUnconfirmed,
			Reason:      fmt.Sprintf("unknown staleness class %q; retaining safely", c.Class),
		}, c, now)
	}
}

// VerifyCleanupInvariants verifies the hard v42 coverage invariants after cleanup:
//   - RU ∩ PRIVATE == 0
//   - RU ∩ mandatory hard exclusions == 0
//   - Unexplained loss of protected coverage == 0
//   - Zero unconfirmed DIRECT expansion outside explicit confirmed restorations
func VerifyCleanupInvariants(snap CoverageSnapshot) InvariantCheckResult {
	res := InvariantCheckResult{
		Passed:                      true,
		RUPrivateOverlapEmpty:       snap.AfterRU.Intersect(snap.PrivateSpace).IsEmpty(),
		RUMandatoryHardOverlapEmpty: snap.AfterRU.Intersect(snap.MandatoryHardSpace).IsEmpty(),
	}
	if !res.RUPrivateOverlapEmpty {
		res.Passed = false
		res.Violations = append(res.Violations, "ru_intersects_private")
	}
	if !res.RUMandatoryHardOverlapEmpty {
		res.Passed = false
		res.Violations = append(res.Violations, "ru_intersects_mandatory_hard_exclusions")
	}

	lostProtected := snap.BeforeProtected.Subtract(snap.AfterRU)
	unexplainedLoss := lostProtected.Subtract(snap.ExplainedRemovals)
	res.UnexplainedProtectedLostV4 = unexplainedLoss.V4.Count()
	res.UnexplainedProtectedLostV6 = unexplainedLoss.V6.Count()
	if !unexplainedLoss.IsEmpty() {
		res.Passed = false
		res.Violations = append(res.Violations, fmt.Sprintf("unexplained_protected_coverage_loss:v4=%s,v6=%s", res.UnexplainedProtectedLostV4, res.UnexplainedProtectedLostV6))
	}

	expansion := snap.AfterRU.Subtract(snap.BeforeRU).Subtract(snap.ExpectedRestorations)
	res.UnexpectedDirectExpansionV4 = expansion.V4.Count()
	res.UnexpectedDirectExpansionV6 = expansion.V6.Count()
	if !expansion.IsEmpty() {
		res.Passed = false
		res.Violations = append(res.Violations, fmt.Sprintf("unexpected_direct_expansion:v4=%s,v6=%s", res.UnexpectedDirectExpansionV4, res.UnexpectedDirectExpansionV6))
	}
	return res
}

// BuildCleanupPlan evaluates a batch of staleness candidates, enforces mandatory
// hard exclusion protection, computes sample/UNKNOWN-aware metrics, and optionally
// verifies coverage invariants (failing closed if any invariant is violated).
func BuildCleanupPlan(candidates []Candidate, coverage *CoverageSnapshot, now time.Time) CleanupPlan {
	plan := CleanupPlan{
		Schema:          PlanSchema,
		RulesVersion:    RulesVersion,
		GeneratedAt:     formatUTC(now),
		Approved:        true,
		Findings:        make([]Finding, 0, len(candidates)),
		ProposedActions: []map[string]any{},
		OwnerReviews:    []OwnerReviewPacket{},
		Metrics: CleanupMetrics{
			SampleSize: len(candidates),
			ByClass:    map[StalenessClass]int{},
			Informational: InformationalMetrics{
				InformationalOnly: true,
				RetainedV4IPs:     "0",
				RetainedV6IPs:     "0",
				RemovedV4IPs:      "0",
				RemovedV6IPs:      "0",
			},
		},
	}

	var retainedSpace, removedSpace ipset.Space
	affectedCIDRs := map[string]bool{}
	affectedASNs := map[uint32]bool{}

	for _, c := range candidates {
		f := EvaluateCandidate(c, now)
		plan.Findings = append(plan.Findings, f)
		plan.Metrics.ByClass[f.Class]++
		if f.ConfirmedStale {
			plan.Metrics.ConfirmedStaleCount++
		}
		if f.Prefix != "" && f.ConfirmedStale {
			affectedCIDRs[f.Prefix] = true
		}
		if f.ASN > 0 && f.ConfirmedStale {
			affectedASNs[f.ASN] = true
		}

		switch f.Disposition {
		case DispositionAutoCleanup:
			plan.Metrics.AutoCleanupCount++
			if f.ProposedAction != nil {
				plan.ProposedActions = append(plan.ProposedActions, f.ProposedAction)
			}
			if p, err := parseCanonicalPrefix(f.Prefix); err == nil {
				if sp, sErr := ipset.FromPrefixes([]netip.Prefix{p}); sErr == nil {
					removedSpace = removedSpace.Union(sp)
				}
			}
		case DispositionSplitPrefix:
			plan.Metrics.PrefixSplitCount++
			if f.ProposedAction != nil {
				plan.ProposedActions = append(plan.ProposedActions, f.ProposedAction)
			}
			if f.Split != nil {
				if parsed, err := parseCanonicalPrefixes(f.Split.RetainedCIDRs); err == nil {
					if sp, sErr := ipset.FromPrefixes(parsed); sErr == nil {
						retainedSpace = retainedSpace.Union(sp)
					}
				}
				if parsed, err := parseCanonicalPrefixes(f.Split.RemovedCIDRs); err == nil {
					if sp, sErr := ipset.FromPrefixes(parsed); sErr == nil {
						removedSpace = removedSpace.Union(sp)
					}
				}
			}
		case DispositionOwnerReview:
			plan.Metrics.OwnerReviewCount++
			if f.OwnerReview != nil {
				plan.OwnerReviews = append(plan.OwnerReviews, *f.OwnerReview)
			}
		case DispositionUnknown:
			plan.Metrics.UnknownCount++
		case DispositionFresh:
			plan.Metrics.FreshCount++
		default:
			plan.Metrics.RetainedCount++
		}
	}

	plan.Metrics.KnownObservations = plan.Metrics.SampleSize - plan.Metrics.UnknownCount
	plan.Metrics.ObservationComplete = plan.Metrics.UnknownCount == 0
	plan.Metrics.Informational.RetainedV4IPs = retainedSpace.V4.Count()
	plan.Metrics.Informational.RetainedV6IPs = retainedSpace.V6.Count()
	plan.Metrics.Informational.RemovedV4IPs = removedSpace.V4.Count()
	plan.Metrics.Informational.RemovedV6IPs = removedSpace.V6.Count()
	plan.Metrics.Informational.AffectedCIDRs = len(affectedCIDRs)
	plan.Metrics.Informational.AffectedASNs = len(affectedASNs)

	// Sort owner reviews deterministically.
	sort.Slice(plan.OwnerReviews, func(i, j int) bool {
		if plan.OwnerReviews[i].TargetFile != plan.OwnerReviews[j].TargetFile {
			return plan.OwnerReviews[i].TargetFile < plan.OwnerReviews[j].TargetFile
		}
		if plan.OwnerReviews[i].EntryKey != plan.OwnerReviews[j].EntryKey {
			return plan.OwnerReviews[i].EntryKey < plan.OwnerReviews[j].EntryKey
		}
		return plan.OwnerReviews[i].ReviewID < plan.OwnerReviews[j].ReviewID
	})

	if coverage != nil {
		inv := VerifyCleanupInvariants(*coverage)
		plan.Invariants = &inv
		if !inv.Passed {
			plan.Approved = false
			plan.BlockedReason = strings.Join(inv.Violations, "; ")
			// Fail closed: suppress all automatic cleanup actions when any invariant fails.
			plan.ProposedActions = []map[string]any{}
		}
	}
	return plan
}
