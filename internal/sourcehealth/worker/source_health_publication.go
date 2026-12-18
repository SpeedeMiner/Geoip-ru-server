package worker

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const healthHostSource = "antifilter-ip.lst"

var (
	healthReleaseRef  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	healthSHA256      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	healthSnapshotTag = regexp.MustCompile(`^(geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(0|[1-9][0-9]{0,5}))$`)
)

type healthSourcePolicy struct {
	RoutingRole     string `json:"routing_role"`
	IntegrityPolicy string `json:"integrity_policy"`
}

var healthPublicationPolicies = map[string]healthSourcePolicy{
	healthHostSource:                               {"ADVISORY", "FAIL_CLOSED"},
	"antifilter-subnet.lst":                        {"ROUTING_CRITICAL", "FAIL_CLOSED"},
	"geoip_RU_v38_approved_blocked_baseline.txt":   {"HISTORICAL_EVIDENCE", "FAIL_CLOSED"},
	"geoip_RU_v38_pinned_antifilter-ip.lst":        {"HISTORICAL_EVIDENCE", "FAIL_CLOSED"},
	"geoip_RU_v38_pinned_antifilter-ipresolve.lst": {"HISTORICAL_EVIDENCE", "FAIL_CLOSED"},
	"geoip_RU_v38_pinned_antifilter-subnet.lst":    {"HISTORICAL_EVIDENCE", "FAIL_CLOSED"},
	"runetfreedom-static-telegram":                 {"ROUTING_CRITICAL", "FAIL_CLOSED"},
	"telegram-official-cidrs.txt":                  {"ROUTING_CRITICAL", "FAIL_CLOSED"},
}

func healthRoutingRole(name string) (string, error) {
	base, _, _ := strings.Cut(name, ":")
	if policy, present := healthPublicationPolicies[base]; present {
		return policy.RoutingRole, nil
	}
	switch base {
	case "davoyan-geoip.dat", "grimbird-geoip.dat", "hydra-geoip.dat",
		"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "loyalsoldier-by.dat",
		"loyalsoldier-private.dat", "loyalsoldier-ru.dat", "escapingworm-operator-cidr.txt",
		"w1zardz-ru-ipv4.txt", "kyoresuas-ru-standard-ipv4.txt", "kyoresuas-ru-standard-ipv6.txt",
		"kyoresuas-services.json", "delegated-afrinic-latest", "delegated-apnic-latest",
		"delegated-arin-extended-latest", "delegated-lacnic-latest", "delegated-ripencc-latest",
		"iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv", healthIPverseName,
		"Telegram", "selected-origins", "selected-origin-labels", "RIS", "RIR", "W1ZARDZ", "Loyalsoldier", "routing-outcome":
		return "ROUTING_CRITICAL", nil
	default:
		return "", &healthWorkerError{"UNKNOWN_SOURCE_CLASS", name}
	}
}

type healthPublicationRow struct {
	Source            string          `json:"source"`
	Family            json.RawMessage `json:"family"`
	PreviousAddresses string          `json:"previous_addresses"`
	Removed           string          `json:"removed"`
	Reasons           []string        `json:"reasons"`
	NeedsReview       bool            `json:"needs_review"`

	fields map[string]json.RawMessage
}

// Preserve the exact deviation fields without converting interval counts to floats.
func (row *healthPublicationRow) UnmarshalJSON(data []byte) error {
	type plain healthPublicationRow
	if err := json.Unmarshal(data, (*plain)(row)); err != nil {
		return err
	}
	return json.Unmarshal(data, &row.fields)
}

func canonicalHealthDeviation(row healthPublicationRow) map[string]any {
	item := map[string]any{
		"source": row.Source, "family": row.Family,
		"reasons": slices.Compact(slices.Sorted(slices.Values(row.Reasons))),
	}
	for _, key := range []string{"check", "baseline", "affected_intervals_digest"} {
		if value := row.fields[key]; len(value) != 0 && string(value) != "\"\"" && string(value) != "null" {
			item[key] = value
		}
	}
	keys := []string{"added", "removed", "unconfirmed_added", "hard_exclusion_overlap",
		"unconfirmed_replaced_records", "replaced_records", "lost_controls",
		"lost_direct_sentinels", "lost_private_sentinels", "leaked_proxy_sentinels"}
	if string(row.Family) == `"record"` {
		keys = []string{"previous_records", "current_records", "added_records", "removed_records"}
	}
	for _, key := range keys {
		if value, present := row.fields[key]; present {
			item[key] = value
		}
	}
	return item
}

func semanticHealthReviewDigest(predecessor string, rows []healthPublicationRow) (string, string, error) {
	if !healthReleaseRef.MatchString(predecessor) || len(rows) == 0 {
		return "", "", errors.New("missing reviewed semantic drift identity")
	}
	rows = slices.Clone(rows)
	slices.SortStableFunc(rows, func(a, b healthPublicationRow) int {
		for _, pair := range [][2]string{
			{a.Source, b.Source}, {strings.Trim(string(a.Family), `"`), strings.Trim(string(b.Family), `"`)},
			{string(a.fields["check"]), string(b.fields["check"])}, {string(a.fields["baseline"]), string(b.fields["baseline"])},
		} {
			if cmp := strings.Compare(pair[0], pair[1]); cmp != 0 {
				return cmp
			}
		}
		return 0
	})
	canonical := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		canonical = append(canonical, canonicalHealthDeviation(row))
	}
	data, err := json.Marshal(canonical)
	if err != nil {
		return "", "", err
	}
	rowsDigest := fmt.Sprintf("%x", sha256.Sum256(data))
	return healthReviewDigest(predecessor, rowsDigest), rowsDigest, nil
}

func healthReviewDigest(predecessor, rowsDigest string) string {
	// All values are fixed ASCII strings; JSON map keys are sorted by encoding/json.
	data, _ := json.Marshal(map[string]string{
		"contract": "F-043-v2-reviewed-recovery", "predecessor_release_sha": predecessor,
		"blocking_rows_digest": rowsDigest,
	})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func nonRecoverableHealthReason(reason string) bool {
	switch reason {
	case "RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "NEW_OVERBROAD_PREFIX",
		"PROTECTED_SEGMENT_LOST", "PROTECTED_SENTINEL_LOST", "PINNED_SEGMENT_CHANGED",
		"PROTECTED_SEGMENT_CHANGED", "MANDATORY_HARD_EXCLUSION_VIOLATED", "PROTECTED_COVERAGE_LOST":
		return true
	}
	return false
}

type healthPublicationRequest struct {
	Rows         []healthPublicationRow `json:"semantic_sources"`
	CoreBlocks   bool                   `json:"core_blocks,omitempty"`
	Predecessor  string                 `json:"predecessor_release_sha"`
	HealthySHA   string                 `json:"-"`
	ObservedSHA  string                 `json:"observed_sha256"`
	HealthyTag   string                 `json:"-"`
	CandidateTag string                 `json:"candidate_snapshot"`
	IntegrityOK  bool                   `json:"integrity_ok"`
	Baseline     healthBaselineSpec     `json:"baseline"`

	ProvenanceSHA  string `json:"input_provenance_sha256"`
	CandidateSHA   string `json:"candidate_sha256"`
	ReviewedDigest string `json:"reviewed_semantic_drift_sha256"`
}

type healthAdvisoryBaseline struct {
	ObservedSHA string `json:"last_observed_sha256"`
	HealthySHA  string `json:"last_healthy_sha256"`
	HealthyTag  string `json:"last_healthy_snapshot"`
}

type healthAdvisoryLoss struct {
	Source                  string      `json:"source"`
	Class                   string      `json:"class"`
	Family                  int         `json:"family"`
	Reason                  string      `json:"reason"`
	Percent                 json.Number `json:"removed_percent"`
	Status                  string      `json:"status"`
	NegativeEvidenceAllowed bool        `json:"negative_evidence_allowed"`
	Blocking                bool        `json:"blocking"`
}

type healthReviewedRecovery struct {
	Status          string   `json:"status"`
	ReviewDigest    string   `json:"review_digest"`
	Predecessor     string   `json:"predecessor_release_sha"`
	ProvenanceSHA   string   `json:"input_provenance_sha256"`
	CandidateSHA    string   `json:"candidate_sha256"`
	RowsDigest      string   `json:"blocking_rows_digest"`
	BlockingSources []string `json:"blocking_sources"`
	BlockingCount   int      `json:"blocking_row_count"`
}

type healthPublicationReport struct {
	Contract           string                            `json:"contract"`
	Profile            string                            `json:"pipeline_profile"`
	Predecessor        string                            `json:"predecessor_release_sha"`
	PublicationAllowed bool                              `json:"publication_allowed"`
	Integrity          string                            `json:"integrity_status"`
	RoutingCritical    string                            `json:"routing_critical_status"`
	Advisory           string                            `json:"advisory_status"`
	Policies           map[string]healthSourcePolicy     `json:"source_policies"`
	Losses             []healthAdvisoryLoss              `json:"degraded_sources"`
	Baselines          map[string]healthAdvisoryBaseline `json:"advisory_baselines"`

	ReviewedRecovery *healthReviewedRecovery `json:"reviewed_recovery,omitempty"`
	ReviewDigest     string                  `json:"-"`
}

func assessHealthPublication(req healthPublicationRequest) (healthPublicationReport, error) {
	if !healthReleaseRef.MatchString(req.Predecessor) || !healthSnapshotTag.MatchString(req.CandidateTag) || len(req.Rows) == 0 ||
		(!req.CoreBlocks && (!healthSHA256.MatchString(req.HealthySHA) ||
			!healthSHA256.MatchString(req.ObservedSHA) || !healthSnapshotTag.MatchString(req.HealthyTag))) {
		return healthPublicationReport{}, errors.New("missing source health publication evidence")
	}
	report := healthPublicationReport{
		Contract: "F-043-v2", Profile: "v42", Predecessor: req.Predecessor,
		Integrity: "PASS", RoutingCritical: "PASS", Advisory: "PASS",
		Policies: healthPublicationPolicies, Losses: []healthAdvisoryLoss{},
	}
	if req.CoreBlocks {
		report.Advisory = "UNAVAILABLE"
		report.Policies = make(map[string]healthSourcePolicy)
		for name, source := range healthPublicationPolicies {
			if source.RoutingRole == "ROUTING_CRITICAL" {
				report.Policies[name] = source
			}
		}
		report.Baselines = map[string]healthAdvisoryBaseline{}
	}
	if !req.IntegrityOK {
		report.Integrity = "FAIL"
	}
	if req.ReviewedDigest != "" && (os.Getenv("GITHUB_EVENT_NAME") == "pull_request" || !healthSHA256.MatchString(req.ReviewedDigest)) {
		return healthPublicationReport{}, &healthWorkerError{"REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison"}
	}
	var worst float64
	var blocking []healthPublicationRow
	recoverable := true
	for _, row := range req.Rows {
		role, err := healthRoutingRole(row.Source)
		if err != nil {
			return healthPublicationReport{}, err
		}
		// Block advisories belong to the separate diagnostic evaluation.
		// They must not become routing evidence, even if supplied by mistake.
		if req.CoreBlocks && (role == "ADVISORY" || role == "HISTORICAL_EVIDENCE") {
			continue
		}
		if !row.NeedsReview {
			continue
		}
		if role == "ADVISORY" && string(row.Family) == "4" && slices.Equal(row.Reasons, []string{"EXCESSIVE_LOSS"}) {
			removed, validRemoved := new(big.Int).SetString(row.Removed, 10)
			previous, validPrevious := new(big.Int).SetString(row.PreviousAddresses, 10)
			if !validRemoved || !validPrevious {
				return healthPublicationReport{}, errors.New("invalid source health loss counts")
			}
			if previous.Sign() > 0 && scaledHealthCountAbove(row.Removed, 10, row.PreviousAddresses) {
				numerator := removed.Mul(removed, big.NewInt(100))
				percent, _ := new(big.Rat).SetFrac(numerator, previous).Float64()
				worst = max(worst, percent)
				continue
			}
		}
		blocking = append(blocking, row)
		if role == "ROUTING_CRITICAL" {
			report.RoutingCritical = "FAIL"
		}
		if role != "ROUTING_CRITICAL" || len(row.Reasons) == 0 || slices.ContainsFunc(row.Reasons, nonRecoverableHealthReason) {
			recoverable = false
		}
		if role != "ROUTING_CRITICAL" || slices.ContainsFunc(row.Reasons, func(reason string) bool {
			return reason == "RECORD_COUNT_COLLAPSE" || reason == "ADDRESS_FAMILY_CHANGED" || reason == "NEW_OVERBROAD_PREFIX" ||
				reason == "MANDATORY_HARD_EXCLUSION_VIOLATED" || reason == "PROTECTED_COVERAGE_LOST"
		}) {
			report.Integrity = "FAIL"
		}
	}
	if report.Integrity == "PASS" && report.RoutingCritical == "FAIL" && recoverable &&
		healthSHA256.MatchString(req.ProvenanceSHA) && healthSHA256.MatchString(req.CandidateSHA) {
		digest, rowsDigest, err := semanticHealthReviewDigest(req.Predecessor, blocking)
		if err != nil {
			return healthPublicationReport{}, err
		}
		if req.ReviewedDigest == digest {
			sources := make([]string, 0, len(blocking))
			for _, row := range blocking {
				sources = append(sources, row.Source)
			}
			slices.Sort(sources)
			report.ReviewedRecovery = &healthReviewedRecovery{
				Status: "REVIEWED_SEMANTIC_DRIFT", ReviewDigest: digest, Predecessor: req.Predecessor,
				ProvenanceSHA: req.ProvenanceSHA, CandidateSHA: req.CandidateSHA, RowsDigest: rowsDigest,
				BlockingSources: slices.Compact(sources), BlockingCount: len(blocking),
			}
			report.RoutingCritical = "REVIEWED_RECOVERY"
		} else {
			report.ReviewDigest = digest
		}
	}
	if req.ReviewedDigest != "" && report.Integrity == "PASS" && report.RoutingCritical == "PASS" {
		return healthPublicationReport{}, &healthWorkerError{"REVIEWED_SEMANTIC_DRIFT_MISMATCH", "comparison"}
	}
	report.PublicationAllowed = report.Integrity == "PASS" && (report.RoutingCritical == "PASS" || report.ReviewedRecovery != nil)
	if req.CoreBlocks {
		return report, nil
	}
	baseline := healthAdvisoryBaseline{req.ObservedSHA, req.HealthySHA, req.HealthyTag}
	if worst > 0 && report.PublicationAllowed {
		report.Advisory = "DEGRADED"
		report.Losses = append(report.Losses, healthAdvisoryLoss{
			Source: healthHostSource, Class: "ADVISORY", Family: 4, Reason: "EXCESSIVE_LOSS",
			Percent: json.Number(strconv.FormatFloat(worst, 'f', 6, 64)), Status: "ADVISORY_SEMANTIC_DRIFT",
		})
	} else if report.PublicationAllowed {
		baseline.HealthySHA, baseline.HealthyTag = req.ObservedSHA, req.CandidateTag
	}
	report.Baselines = map[string]healthAdvisoryBaseline{healthHostSource: baseline}
	return report, nil
}

func runHealthPublicationCLI(args []string) error {
	if len(args) != 2 {
		return errors.New("source-health-publication requires a request file and an output directory")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var req healthPublicationRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	var result struct {
		Report       *healthPublicationReport  `json:"report,omitempty"`
		Baseline     *healthBaselineComparison `json:"baseline,omitempty"`
		Error        *healthWorkerError        `json:"error,omitempty"`
		ReviewDigest string                    `json:"semantic_review_digest,omitempty"`
	}
	var comparison healthBaselineComparison
	if !req.CoreBlocks {
		comparison, err = applyHealthBaseline(&req, req.Baseline)
	} else {
		comparison = healthBaselineComparison{Recovered: []int{}, Rows: []healthyComparisonRow{}}
	}
	if err == nil {
		var report healthPublicationReport
		report, err = assessHealthPublication(req)
		if err == nil {
			result.Report, result.Baseline, result.ReviewDigest = &report, &comparison, report.ReviewDigest
		}
	}
	if err != nil {
		if !errors.As(err, &result.Error) {
			result.Error = &healthWorkerError{"MANDATORY_SOURCE_INVALID", "input"}
		}
	}
	output, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[1], "health-publication.json"), output, 0600)
}
