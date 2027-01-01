package cleanup

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

type registryScanSpec struct {
	file         string
	prefixCol    string
	asnCol       string
	semanticCols []string
	mandatory    bool
}

var duplicateScanSpecs = []registryScanSpec{
	{file: "v41-static-overrides.tsv", prefixCol: "cidr", asnCol: "asn", semanticCols: []string{"asn"}},
	{file: "v41-reviewed-operator-prefixes.tsv", prefixCol: "prefix", asnCol: "origin_asn", semanticCols: []string{"country", "origin_asn"}},
	{file: "v41-reviewed-corporate-byoip.tsv", prefixCol: "prefix", semanticCols: []string{"company"}},
	{file: "v41-regional-admission-exclusions.tsv", prefixCol: "prefix", asnCol: "origin_asn", semanticCols: []string{"delegated_country", "assignment_country", "origin_asn"}},
	{file: "v41-reviewed-ipv6-admission-exclusions.tsv", prefixCol: "prefix", asnCol: "origin_asn", semanticCols: []string{"assignment_country", "origin_asn", "basis"}},
	{file: "v41-reviewed-unreachable.tsv", prefixCol: "cidr", semanticCols: []string{"kind"}},
	{file: "v41-reviewed-rkn-ip-records.tsv", prefixCol: "CIDR", semanticCols: []string{"KIND"}, mandatory: true},
}

type parsedRegistryRow struct {
	rowNum      int
	prefix      netip.Prefix
	asn         uint32
	semanticKey string
	record      map[string]any
}

func parseASNLoose(raw string) uint32 {
	s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS")
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// ScanRegistryDuplicates inspects local TSV registries in dataDir (offline, no
// network I/O) and emits DUPLICATE_RULE candidates for exact duplicate or
// strictly subsumed CIDR rows with identical semantics. Mandatory hard exclusion
// files are scanned with MandatoryHardExclusion=true so they route to owner review.
func ScanRegistryDuplicates(dataDir string, now time.Time) ([]Candidate, error) {
	if dataDir == "" {
		return nil, nil
	}
	out := []Candidate{}
	fetchedAt := formatUTC(now)

	for _, spec := range duplicateScanSpecs {
		path := filepath.Join(dataDir, spec.file)
		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", spec.file, err)
		}
		lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\r\n", "\n"), "\n")
		if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
			continue
		}
		header := strings.Split(lines[0], "\t")
		colIdx := map[string]int{}
		for i, h := range header {
			colIdx[strings.TrimSpace(h)] = i
		}
		pIdx, hasPrefix := colIdx[spec.prefixCol]
		if !hasPrefix {
			continue
		}
		rows := []parsedRegistryRow{}
		for i, line := range lines[1:] {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			fields := strings.Split(line, "\t")
			if pIdx >= len(fields) {
				continue
			}
			p, pErr := parseCanonicalPrefix(fields[pIdx])
			if pErr != nil {
				continue
			}
			rec := map[string]any{}
			for j, h := range header {
				val := ""
				if j < len(fields) {
					val = strings.TrimSpace(fields[j])
				}
				rec[strings.TrimSpace(h)] = val
			}
			var asn uint32
			if spec.asnCol != "" {
				if aIdx, ok := colIdx[spec.asnCol]; ok && aIdx < len(fields) {
					asn = parseASNLoose(fields[aIdx])
				}
			}
			semParts := make([]string, 0, len(spec.semanticCols))
			for _, col := range spec.semanticCols {
				val := ""
				if idx, ok := colIdx[col]; ok && idx < len(fields) {
					val = strings.ToUpper(strings.TrimSpace(fields[idx]))
				}
				semParts = append(semParts, col+"="+val)
			}
			rows = append(rows, parsedRegistryRow{
				rowNum:      i + 2,
				prefix:      p,
				asn:         asn,
				semanticKey: strings.Join(semParts, "|"),
				record:      rec,
			})
		}

		// Sort broader prefixes first (smaller mask length), then canonical prefix, then row number.
		sorted := append([]parsedRegistryRow{}, rows...)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].prefix.Addr().Is4() != sorted[j].prefix.Addr().Is4() {
				return sorted[i].prefix.Addr().Is4()
			}
			if sorted[i].prefix.Bits() != sorted[j].prefix.Bits() {
				return sorted[i].prefix.Bits() < sorted[j].prefix.Bits()
			}
			if sorted[i].prefix.String() != sorted[j].prefix.String() {
				return sorted[i].prefix.String() < sorted[j].prefix.String()
			}
			return sorted[i].rowNum < sorted[j].rowNum
		})

		for i := 0; i < len(sorted); i++ {
			cand := sorted[i]
			for j := 0; j < i; j++ {
				cover := sorted[j]
				if cand.prefix.Addr().Is4() != cover.prefix.Addr().Is4() {
					continue
				}
				if !cover.prefix.Contains(cand.prefix.Addr()) || cand.prefix.Bits() < cover.prefix.Bits() {
					continue
				}
				if cand.semanticKey != cover.semanticKey {
					continue
				}
				exact := cand.prefix == cover.prefix
				entryKey := cand.prefix.String()
				coverKey := cover.prefix.String()
				if cand.asn > 0 {
					entryKey = fmt.Sprintf("%s|AS%d", cand.prefix.String(), cand.asn)
				}
				if cover.asn > 0 {
					coverKey = fmt.Sprintf("%s|AS%d", cover.prefix.String(), cover.asn)
				}
				out = append(out, Candidate{
					Class:                  ClassDuplicateRule,
					TargetFile:             spec.file,
					EntryKey:               entryKey,
					MandatoryHardExclusion: spec.mandatory,
					ASN:                    cand.asn,
					Prefix:                 cand.prefix.String(),
					OriginalRecord:         cand.record,
					SourceStatus:           "AVAILABLE",
					EvidenceSources:        []string{"local_registry_scan:" + spec.file},
					EvidenceFetchedAt:      fetchedAt,
					Duplicate: &DuplicateRuleEvidence{
						CoveringEntryKey:  coverKey,
						CoveringPrefix:    cover.prefix.String(),
						CoveringASN:       cover.asn,
						SameSemantics:     true,
						ExactDuplicate:    exact,
						StrictSubsumption: !exact,
					},
				})
				break
			}
		}
	}

	return out, nil
}

// CandidatesFromRKNFreshness converts verified unblocked RKN snapshot candidates
// into ERRONEOUS_OR_STALE_BLOCK candidates marked MandatoryHardExclusion=true.
// Because v41-reviewed-rkn-ip-records.tsv is a mandatory hard exclusion file,
// EvaluateCandidate / BuildCleanupPlan will ALWAYS route them to owner review
// with collected evidence and NEVER auto-delete them.
func CandidatesFromRKNFreshness(rknFreshness map[string]any, now time.Time) []Candidate {
	if len(rknFreshness) == 0 {
		return nil
	}
	checked, _ := rknFreshness["snapshot_checked"].(bool)
	snapErr, _ := rknFreshness["snapshot_error"].(string)
	rawList, ok := rknFreshness["unblocked_candidates"].([]any)
	if !ok || len(rawList) == 0 {
		return nil
	}
	sourceStatus := "AVAILABLE"
	if !checked || strings.TrimSpace(snapErr) != "" {
		sourceStatus = "SOURCE_UNAVAILABLE"
	}
	fetchedAt := formatUTC(now)
	out := make([]Candidate, 0, len(rawList))
	for _, raw := range rawList {
		cidr, ok := raw.(string)
		if !ok {
			continue
		}
		p, err := parseCanonicalPrefix(cidr)
		if err != nil {
			continue
		}
		out = append(out, Candidate{
			Class:                  ClassErroneousOrStaleBlock,
			TargetFile:             "v41-reviewed-rkn-ip-records.tsv",
			EntryKey:               p.String(),
			Category:               "MANDATORY_HARD",
			MandatoryHardExclusion: true,
			Prefix:                 p.String(),
			OriginalRecord:         map[string]any{"CIDR": p.String()},
			SourceStatus:           sourceStatus,
			AbsentFromRKNSnapshot:  true,
			RKNSnapshotVerified:    checked && strings.TrimSpace(snapErr) == "",
			EvidenceSources:        []string{"rkn_snapshot_freshness"},
			EvidenceFetchedAt:      fetchedAt,
		})
	}
	return out
}

// CandidatesFromFindingsState translates confirmed or policy-relevant findings
// from v42-findings-state.json into staleness candidates for evaluation.
func CandidatesFromFindingsState(findingsState map[string]any, policyRows map[string]map[string]any, now time.Time) []Candidate {
	return CandidatesFromFindingsStateWithContext(findingsState, policyRows, nil, nil, now)
}

// CandidatesFromFindingsStateWithContext translates live findings from
// v42-findings-state.json across classes 1 (OWNER_CHANGED), 2 (MOAS_OR_ORIGIN_CHANGE),
// 3 (BGP_ANNOUNCEMENTS_DISAPPEARED), and 4 (POSSIBLE_MIXED_HOSTING) using
// company/policy registries and Global Guard ASNs.
func CandidatesFromFindingsStateWithContext(
	findingsState map[string]any,
	companyRows map[string]map[string]any,
	policyRows map[string]map[string]any,
	globalGuards map[uint32]bool,
	now time.Time,
) []Candidate {
	if len(findingsState) == 0 {
		return nil
	}
	findings, _ := findingsState["findings"].(map[string]any)
	if len(findings) == 0 {
		return nil
	}
	groupASNs := map[string]map[uint32]bool{}
	for _, table := range []map[string]map[string]any{companyRows, policyRows} {
		for asnKey, row := range table {
			a := parseASNLoose(asnKey)
			g := strings.ToUpper(strings.TrimSpace(stringFromAny(row["group"])))
			if a == 0 || g == "" {
				continue
			}
			if groupASNs[g] == nil {
				groupASNs[g] = map[uint32]bool{}
			}
			groupASNs[g][a] = true
		}
	}

	keys := make([]string, 0, len(findings))
	for k := range findings {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := []Candidate{}
	for _, k := range keys {
		f, ok := findings[k].(map[string]any)
		if !ok {
			continue
		}
		status, _ := f["status"].(string)
		ftype, _ := f["type"].(string)
		asn := parseASNLoose(fmt.Sprint(f["asn"]))
		if asn == 0 {
			continue
		}
		asnID := fmt.Sprintf("AS%d", asn)
		fetchedAt, _ := f["last_researched"].(string)
		if strings.TrimSpace(fetchedAt) == "" {
			fetchedAt = formatUTC(now)
		}
		sourceStatus := "AVAILABLE"
		if status == "SOURCE_UNAVAILABLE" {
			sourceStatus = "SOURCE_UNAVAILABLE"
		}
		evSnap, _ := f["evidence_snapshot"].(map[string]any)
		var companyOrig, policyOrig map[string]any
		if companyRows != nil {
			companyOrig = companyRows[asnID]
		}
		if policyRows != nil {
			policyOrig = policyRows[asnID]
		}

		switch ftype {
		case "OWNER_CHANGED":
			if status != "CONFIRMED" && status != "POLICY_VIOLATION" && status != "SOURCE_UNAVAILABLE" {
				continue
			}
			prevHolder := stringFromAny(evSnap["prev_holder"])
			curHolder := stringFromAny(evSnap["cur_holder"])
			if prevHolder == "" || curHolder == "" {
				if before, after, hasArrow := strings.Cut(stringFromAny(f["evidence"]), " -> "); hasArrow {
					if prevHolder == "" {
						prevHolder = strings.TrimSpace(before)
					}
					if curHolder == "" {
						curHolder = strings.TrimSpace(after)
					}
				}
			}
			out = append(out, Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "geoip_RU_company_asns.tsv",
				EntryKey:            asnID,
				ASN:                 asn,
				OriginalRecord:      companyOrig,
				ExpectedOwner:       prevHolder,
				ObservedOwner:       curHolder,
				SourceStatus:        sourceStatus,
				IndependentFamilies: stringSliceFromAny(evSnap["independent_families"]),
				ZeroProtectedLoss:   boolPtr(false), // Company ASN owner change escalates to owner review.
				EvidenceSources:     []string{"v42-findings-state:" + k},
				EvidenceFetchedAt:   fetchedAt,
			})

		case "MOAS_OR_ORIGIN_CHANGE":
			if status != "CONFIRMED" && status != "POLICY_VIOLATION" && status != "SOURCE_UNAVAILABLE" {
				continue
			}
			attempts := intFromAny(f["attempts"])
			families := stringSliceFromAny(evSnap["independent_families"])
			groupName := strings.ToUpper(strings.TrimSpace(firstNonEmptyStr(stringFromAny(companyOrig["group"]), stringFromAny(policyOrig["group"]))))
			var sameGroup map[uint32]bool
			if groupName != "" {
				sameGroup = groupASNs[groupName]
			}
			addMOASCand := func(prefix string, origins []uint32) {
				entryKey := asnID
				if prefix != "" {
					entryKey = fmt.Sprintf("%s|AS%d", prefix, asn)
				}
				out = append(out, Candidate{
					Class:                  ClassPrefixOriginMigrated,
					TargetFile:             "geoip_RU_company_asns.tsv",
					EntryKey:               entryKey,
					ASN:                    asn,
					Prefix:                 prefix,
					OriginalRecord:         companyOrig,
					SourceStatus:           sourceStatus,
					ObservedOrigins:        origins,
					SameCorporateGroupASNs: sameGroup,
					GlobalGuardASNs:        globalGuards,
					ConsecutiveChecks:      attempts,
					IndependentFamilies:    families,
					ZeroProtectedLoss:      boolPtr(false), // Company ASN prefix migration escalates unless Global Guard.
					EvidenceSources:        []string{"v42-findings-state:" + k},
					EvidenceFetchedAt:      fetchedAt,
				})
			}
			if perPrefix, ok := evSnap["prefix_evidence"].(map[string]any); ok && len(perPrefix) > 0 {
				pKeys := make([]string, 0, len(perPrefix))
				for pk := range perPrefix {
					pKeys = append(pKeys, pk)
				}
				sort.Strings(pKeys)
				for _, pk := range pKeys {
					sub, _ := perPrefix[pk].(map[string]any)
					addMOASCand(pk, uint32SliceFromAny(sub["observed_origins"]))
				}
				continue
			}
			prefix := stringFromAny(evSnap["prefix"])
			if prefix == "" {
				if ps := stringSliceFromAny(evSnap["prefixes"]); len(ps) > 0 {
					prefix = ps[0]
				}
			}
			if prefix == "" {
				prefix = extractFirstPrefixFromText(stringFromAny(f["evidence"]))
			}
			addMOASCand(prefix, uint32SliceFromAny(evSnap["observed_origins"]))

		case "BGP_ANNOUNCEMENTS_DISAPPEARED":
			if status != "CONFIRMED" && status != "POLICY_VIOLATION" && status != "SOURCE_UNAVAILABLE" && status != "RECHECK_PENDING" {
				continue
			}
			days := intFromAny(evSnap["unannounced_days"])
			if days <= 0 {
				days = daysSinceISO(stringFromAny(f["first_seen"]), now)
			}
			attempts := intFromAny(f["attempts"])
			indep := parseIndependentRoutingMap(evSnap["independent_routing"])
			out = append(out, Candidate{
				Class:              ClassBGPAnnouncementsCeased,
				TargetFile:         "geoip_RU_company_asns.tsv",
				EntryKey:           asnID,
				ASN:                asn,
				OriginalRecord:     companyOrig,
				SourceStatus:       sourceStatus,
				UnannouncedDays:    days,
				ConsecutiveChecks:  attempts,
				IndependentRouting: indep,
				ZeroProtectedLoss:  boolPtr(false), // Company ASN BGP cessation requires zero-loss confirmation.
				EvidenceSources:    []string{"v42-findings-state:" + k},
				EvidenceFetchedAt:  fetchedAt,
			})

		case "POSSIBLE_MIXED_HOSTING":
			if status != "CONFIRMED" && status != "POLICY_VIOLATION" && status != "SOURCE_UNAVAILABLE" && status != "EVIDENCE_INSUFFICIENT" {
				continue
			}
			orig := policyOrig
			if orig == nil {
				orig = companyOrig
			}
			mhMap, _ := evSnap["mixed_hosting"].(map[string]any)
			lookupStr := func(key string) string {
				if v := stringFromAny(mhMap[key]); v != "" {
					return v
				}
				return stringFromAny(evSnap[key])
			}
			lookupSlice := func(key string) []string {
				if v := stringSliceFromAny(mhMap[key]); len(v) > 0 {
					return v
				}
				return stringSliceFromAny(evSnap[key])
			}
			groupName := firstNonEmptyStr(lookupStr("group_name"), stringFromAny(orig["group"]), stringFromAny(companyOrig["group"]))
			policyClass := firstNonEmptyStr(lookupStr("policy_class"), stringFromAny(orig["policy_class"]))
			holder := firstNonEmptyStr(lookupStr("holder"), stringFromAny(f["evidence"]))
			mhSource := firstNonEmptyStr(lookupStr("source_status"), sourceStatus)
			mh := &maintasn.MixedHostingInput{
				ASN:                 asn,
				GroupName:           groupName,
				PolicyClass:         policyClass,
				SourceStatus:        mhSource,
				IndependentFamilies: lookupSlice("independent_families"),
				PeeringDBType:       lookupStr("peeringdb_type"),
				PeeringDBName:       lookupStr("peeringdb_name"),
				PeeringDBWebsite:    lookupStr("peeringdb_website"),
				Holder:              holder,
				OrgName:             lookupStr("org_name"),
				ASName:              lookupStr("as_name"),
				Descr:               lookupSlice("descr"),
			}
			zeroLoss := boolPtr(false)
			if v, ok := evSnap["zero_protected_loss"].(bool); ok {
				zeroLoss = boolPtr(v)
			}
			out = append(out, Candidate{
				Class:             ClassDedicatedToSharedHosting,
				TargetFile:        "geoip_RU_company_asn_policy.tsv",
				EntryKey:          asnID,
				ASN:               asn,
				PolicyClass:       policyClass,
				CompanyGroup:      groupName,
				OriginalRecord:    orig,
				SourceStatus:      sourceStatus,
				MixedHosting:      mh,
				ZeroProtectedLoss: zeroLoss,
				EvidenceSources:   []string{"v42-findings-state:" + k},
				EvidenceFetchedAt: fetchedAt,
			})
		}
	}
	return out
}

// CandidatesFromReviewSchedule translates offline investigation records and RU
// reachability assessments from review_schedule.json into staleness candidates
// for Class 5 (STALE_OPERATOR_EXCLUSION), Class 6 (OBSOLETE_STATIC_OVERRIDE),
// and Class 7 non-mandatory (v41-reviewed-unreachable.tsv).
func CandidatesFromReviewSchedule(
	reviewReport map[string]any,
	registries map[string]map[string]map[string]any,
	companyASNs map[uint32]bool,
	globalGuards map[uint32]bool,
	now time.Time,
) []Candidate {
	if len(reviewReport) == 0 {
		return nil
	}
	out := []Candidate{}
	defaultFetched := formatUTC(now)

	if rawInvs, ok := reviewReport["investigations"].([]any); ok {
		for _, raw := range rawInvs {
			inv, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			file := stringFromAny(inv["file"])
			entry := stringFromAny(inv["entry"])
			if file == "" || entry == "" {
				continue
			}
			fetchedAt := firstNonEmptyStr(stringFromAny(inv["checked_at"]), defaultFetched)
			sourceStatus := firstNonEmptyStr(stringFromAny(inv["source_status"]), "AVAILABLE")
			if stringFromAny(inv["status"]) == "SOURCE_UNAVAILABLE" {
				sourceStatus = "SOURCE_UNAVAILABLE"
			}
			var orig map[string]any
			if registries != nil && registries[file] != nil {
				orig = registries[file][entry]
			}
			prefix := firstNonEmptyStr(stringFromAny(inv["prefix"]), stringFromAny(orig["prefix"]), stringFromAny(orig["cidr"]))
			asn := parseASNLoose(firstNonEmptyStr(stringFromAny(orig["asn"]), stringFromAny(orig["origin_asn"])))
			if asn == 0 {
				if parts := strings.Split(entry, "|"); len(parts) > 1 {
					asn = parseASNLoose(parts[1])
				}
			}

			switch file {
			case "v41-regional-admission-exclusions.tsv", "v41-reviewed-ipv6-admission-exclusions.tsv":
				origins := uint32SliceFromAny(inv["observed_origins"])
				if len(origins) == 0 {
					origins = uint32SliceFromAny(inv["new_origin_asns"])
				}
				out = append(out, Candidate{
					Class:                 ClassStaleOperatorExclusion,
					TargetFile:            file,
					EntryKey:              entry,
					ASN:                   asn,
					Prefix:                prefix,
					OriginalRecord:        orig,
					SourceStatus:          sourceStatus,
					RDAPCountry:           firstNonEmptyStr(stringFromAny(inv["rdap_country"]), stringFromAny(inv["registration_country"])),
					GeofeedCountry:        stringFromAny(inv["geofeed_country"]),
					ObservedOrigins:       origins,
					IndependentFamilies:   stringSliceFromAny(inv["independent_families"]),
					UnannouncedDays:       intFromAny(inv["unannounced_days"]),
					ConsecutiveChecks:     intFromAny(inv["consecutive_checks"]),
					IndependentRouting:    parseIndependentRoutingMap(inv["independent_routing"]),
					DisallowedSubprefixes: stringSliceFromAny(inv["disallowed_subprefixes"]),
					GlobalGuardASNs:       globalGuards,
					EvidenceSources:       []string{"review_schedule:" + file + ":" + entry},
					EvidenceFetchedAt:     fetchedAt,
				})

			case "v41-static-overrides.tsv":
				inCompany := companyASNs[asn]
				if b, ok := inv["in_company_registry"].(bool); ok {
					inCompany = b
				}
				var fixedCovered, bgpResilient *bool
				if b, ok := inv["fixed_input_without_override_covered"].(bool); ok {
					fixedCovered = boolPtr(b)
				}
				if b, ok := inv["bgp_loss_resilient"].(bool); ok {
					bgpResilient = boolPtr(b)
				}
				out = append(out, Candidate{
					Class:                 ClassObsoleteStaticOverride,
					TargetFile:            file,
					EntryKey:              entry,
					ASN:                   asn,
					Prefix:                prefix,
					OriginalRecord:        orig,
					ObservedCountry:       stringFromAny(inv["registration_country"]),
					SourceStatus:          sourceStatus,
					InCompanyRegistry:     inCompany,
					FixedInputCovered:     fixedCovered,
					BGPLossResilient:      bgpResilient,
					DisallowedSubprefixes: stringSliceFromAny(inv["disallowed_subprefixes"]),
					EvidenceSources:       []string{"review_schedule:" + file + ":" + entry},
					EvidenceFetchedAt:     fetchedAt,
				})
			}
		}
	}

	// Class 7 (non-mandatory): v41-reviewed-unreachable.tsv reachability assessments.
	if rawReach, ok := reviewReport["ru_reachability"]; ok && rawReach != nil {
		out = append(out, candidatesFromReachabilityReport(rawReach, registries, "ru_reachability", defaultFetched)...)
	}
	return out
}

// CandidatesFromReviewDates translates verify-review-dates JSON reports into:
//   - Class 7 mandatory hard exclusion owner-review candidates (RKN freshness)
//   - Class 6 fallback candidates for v41-static-overrides.tsv needing review
func CandidatesFromReviewDates(
	reviewDatesReport map[string]any,
	registries map[string]map[string]map[string]any,
	companyASNs map[uint32]bool,
	now time.Time,
) []Candidate {
	if len(reviewDatesReport) == 0 {
		return nil
	}
	out := []Candidate{}
	if rkn, ok := reviewDatesReport["rkn_freshness"].(map[string]any); ok {
		out = append(out, CandidatesFromRKNFreshness(rkn, now)...)
	}
	fetchedAt := firstNonEmptyStr(stringFromAny(reviewDatesReport["as_of"]), formatUTC(now))
	if rawEntries, ok := reviewDatesReport["entries"].([]any); ok {
		for _, raw := range rawEntries {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			file := stringFromAny(entry["file"])
			if file != "v41-static-overrides.tsv" || stringFromAny(entry["status"]) == "RENEWABLE" {
				continue
			}
			prefix := stringFromAny(entry["prefix"])
			asn := parseASNLoose(stringFromAny(entry["origin_asn"]))
			if prefix == "" {
				continue
			}
			entryKey := prefix
			if asn > 0 {
				entryKey = fmt.Sprintf("%s|AS%d", prefix, asn)
			}
			var orig map[string]any
			if registries != nil && registries[file] != nil {
				orig = registries[file][entryKey]
			}
			out = append(out, Candidate{
				Class:             ClassObsoleteStaticOverride,
				TargetFile:        file,
				EntryKey:          entryKey,
				ASN:               asn,
				Prefix:            prefix,
				OriginalRecord:    orig,
				SourceStatus:      "AVAILABLE",
				InCompanyRegistry: companyASNs[asn],
				EvidenceSources:   []string{"verify_review_dates:" + file + ":" + entryKey},
				EvidenceFetchedAt: fetchedAt,
			})
		}
	}
	return out
}

// CandidatesFromRUBlockedFP translates optional ru_blocked_fp_audit.json data
// into Class 7 non-mandatory candidates for v41-reviewed-unreachable.tsv.
func CandidatesFromRUBlockedFP(
	ruBlockedReport map[string]any,
	registries map[string]map[string]map[string]any,
	now time.Time,
) []Candidate {
	if len(ruBlockedReport) == 0 {
		return nil
	}
	out := []Candidate{}
	fetchedAt := formatUTC(now)
	if rawReach, ok := ruBlockedReport["ru_reachability"]; ok && rawReach != nil {
		out = append(out, candidatesFromReachabilityReport(rawReach, registries, "ru_blocked_fp", fetchedAt)...)
	}
	unreachRows := map[string]map[string]any{}
	if registries != nil && registries["v41-reviewed-unreachable.tsv"] != nil {
		unreachRows = registries["v41-reviewed-unreachable.tsv"]
	}
	if len(unreachRows) == 0 {
		return out
	}
	status := stringFromAny(ruBlockedReport["status"])
	if status == "SOURCE_UNAVAILABLE" {
		keys := make([]string, 0, len(unreachRows))
		for k := range unreachRows {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			orig := unreachRows[k]
			out = append(out, Candidate{
				Class:             ClassErroneousOrStaleBlock,
				TargetFile:        "v41-reviewed-unreachable.tsv",
				EntryKey:          k,
				Prefix:            stringFromAny(orig["cidr"]),
				OriginalRecord:    orig,
				SourceStatus:      "SOURCE_UNAVAILABLE",
				EvidenceSources:   []string{"ru_blocked_fp_audit"},
				EvidenceFetchedAt: fetchedAt,
			})
		}
	}
	return out
}

func candidatesFromReachabilityReport(rawReach any, registries map[string]map[string]map[string]any, sourceLabel, defaultFetched string) []Candidate {
	b, err := json.Marshal(rawReach)
	if err != nil {
		return nil
	}
	var report reachability.BatchReport
	if err := json.Unmarshal(b, &report); err != nil || len(report.Assessments) == 0 {
		return nil
	}
	const unreachPrefix = "v41-reviewed-unreachable.tsv:"
	out := []Candidate{}
	for _, a := range report.Assessments {
		if !strings.HasPrefix(a.Target.ID, unreachPrefix) {
			continue
		}
		entryKey := strings.TrimPrefix(a.Target.ID, unreachPrefix)
		if entryKey == "" {
			continue
		}
		var orig map[string]any
		if registries != nil && registries["v41-reviewed-unreachable.tsv"] != nil {
			orig = registries["v41-reviewed-unreachable.tsv"][entryKey]
		}
		prefix := firstNonEmptyStr(stringFromAny(orig["cidr"]), a.Target.Prefix)
		fetchedAt := firstNonEmptyStr(a.EvaluatedAt, report.GeneratedAt, defaultFetched)
		copyA := a
		out = append(out, Candidate{
			Class:             ClassErroneousOrStaleBlock,
			TargetFile:        "v41-reviewed-unreachable.tsv",
			EntryKey:          entryKey,
			Prefix:            prefix,
			OriginalRecord:    orig,
			SourceStatus:      "AVAILABLE",
			Reachability:      &copyA,
			EvidenceSources:   []string{sourceLabel + ":" + a.Target.ID},
			EvidenceFetchedAt: fetchedAt,
		})
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func stringFromAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func stringSliceFromAny(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string{}, x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func uint32SliceFromAny(v any) []uint32 {
	switch x := v.(type) {
	case []uint32:
		return append([]uint32{}, x...)
	case []int:
		out := make([]uint32, 0, len(x))
		for _, n := range x {
			if n > 0 {
				out = append(out, uint32(n))
			}
		}
		return out
	case []any:
		out := make([]uint32, 0, len(x))
		for _, item := range x {
			if n := parseASNLoose(fmt.Sprint(item)); n > 0 {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func parseIndependentRoutingMap(raw any) *maintasn.IndependentRoutingStatus {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	return &maintasn.IndependentRoutingStatus{
		SourceStatus:   stringFromAny(m["source_status"]),
		Active:         m["active"] == true,
		V4Prefixes:     intFromAny(m["v4_prefixes"]),
		V6Prefixes:     intFromAny(m["v6_prefixes"]),
		RISPeersSeeing: intFromAny(m["ris_peers_seeing"]),
	}
}

func daysSinceISO(raw string, now time.Time) int {
	if strings.TrimSpace(raw) == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	if err != nil {
		t, err = time.Parse(time.RFC3339, strings.TrimSpace(raw))
		if err != nil {
			return 0
		}
	}
	if now.IsZero() || now.Before(t) {
		return 0
	}
	return int(now.Sub(t).Hours() / 24)
}

func extractFirstPrefixFromText(text string) string {
	for _, word := range strings.Fields(text) {
		cleaned := strings.Trim(word, ",;()[]")
		if p, err := parseCanonicalPrefix(cleaned); err == nil {
			return p.String()
		}
	}
	return ""
}
