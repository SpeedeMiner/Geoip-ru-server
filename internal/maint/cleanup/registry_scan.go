package cleanup

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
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
				sameSem := cand.semanticKey == cover.semanticKey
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
						SameSemantics:     sameSem,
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
	if len(findingsState) == 0 {
		return nil
	}
	findings, _ := findingsState["findings"].(map[string]any)
	if len(findings) == 0 {
		return nil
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
		if status != "CONFIRMED" && status != "POLICY_VIOLATION" && status != "SOURCE_UNAVAILABLE" {
			continue
		}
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

		switch ftype {
		case "OWNER_CHANGED":
			var orig map[string]any
			if policyRows != nil {
				orig = policyRows[asnID]
			}
			out = append(out, Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "geoip_RU_company_asns.tsv",
				EntryKey:            asnID,
				ASN:                 asn,
				OriginalRecord:      orig,
				ExpectedOwner:       stringFromAny(evSnap["prev_holder"]),
				ObservedOwner:       stringFromAny(evSnap["cur_holder"]),
				SourceStatus:        sourceStatus,
				IndependentFamilies: stringSliceFromAny(evSnap["independent_families"]),
				ZeroProtectedLoss:   boolPtr(false), // Company ASN owner change escalates to owner review.
				EvidenceSources:     []string{"v42-findings-state:" + k},
				EvidenceFetchedAt:   fetchedAt,
			})
		case "BGP_ANNOUNCEMENTS_DISAPPEARED":
			var orig map[string]any
			if policyRows != nil {
				orig = policyRows[asnID]
			}
			days := intFromAny(evSnap["unannounced_days"])
			attempts := intFromAny(f["attempts"])
			var indep *maintasn.IndependentRoutingStatus
			if rawIndep, ok := evSnap["independent_routing"].(map[string]any); ok {
				indep = &maintasn.IndependentRoutingStatus{
					SourceStatus:   stringFromAny(rawIndep["source_status"]),
					Active:         rawIndep["active"] == true,
					V4Prefixes:     intFromAny(rawIndep["v4_prefixes"]),
					V6Prefixes:     intFromAny(rawIndep["v6_prefixes"]),
					RISPeersSeeing: intFromAny(rawIndep["ris_peers_seeing"]),
				}
			}
			out = append(out, Candidate{
				Class:              ClassBGPAnnouncementsCeased,
				TargetFile:         "geoip_RU_company_asns.tsv",
				EntryKey:           asnID,
				ASN:                asn,
				OriginalRecord:     orig,
				SourceStatus:       sourceStatus,
				UnannouncedDays:    days,
				ConsecutiveChecks:  attempts,
				IndependentRouting: indep,
				ZeroProtectedLoss:  boolPtr(false), // Company ASN BGP cessation requires zero-loss confirmation.
				EvidenceSources:    []string{"v42-findings-state:" + k},
				EvidenceFetchedAt:  fetchedAt,
			})
		}
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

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

func intFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
