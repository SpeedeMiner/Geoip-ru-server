package main

import (
	"encoding/json"
	"errors"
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
}

type healthPublicationRequest struct {
	Rows         []healthPublicationRow `json:"semantic_sources"`
	Predecessor  string                 `json:"predecessor_release_sha"`
	HealthySHA   string                 `json:"-"`
	ObservedSHA  string                 `json:"observed_sha256"`
	HealthyTag   string                 `json:"-"`
	CandidateTag string                 `json:"candidate_snapshot"`
	IntegrityOK  bool                   `json:"integrity_ok"`
	Baseline     healthBaselineSpec     `json:"baseline"`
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
}

func assessHealthPublication(req healthPublicationRequest) (healthPublicationReport, error) {
	if !healthReleaseRef.MatchString(req.Predecessor) || !healthSHA256.MatchString(req.HealthySHA) ||
		!healthSHA256.MatchString(req.ObservedSHA) || !healthSnapshotTag.MatchString(req.HealthyTag) ||
		!healthSnapshotTag.MatchString(req.CandidateTag) || len(req.Rows) == 0 {
		return healthPublicationReport{}, errors.New("missing source health publication evidence")
	}
	report := healthPublicationReport{
		Contract: "F-043-v2", Profile: "v42", Predecessor: req.Predecessor,
		Integrity: "PASS", RoutingCritical: "PASS", Advisory: "PASS",
		Policies: healthPublicationPolicies, Losses: []healthAdvisoryLoss{},
	}
	if !req.IntegrityOK {
		report.Integrity = "FAIL"
	}
	var worst float64
	for _, row := range req.Rows {
		role, err := healthRoutingRole(row.Source)
		if err != nil {
			return healthPublicationReport{}, err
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
		if role == "ROUTING_CRITICAL" {
			report.RoutingCritical = "FAIL"
		}
		if role != "ROUTING_CRITICAL" || slices.ContainsFunc(row.Reasons, func(reason string) bool {
			return reason == "RECORD_COUNT_COLLAPSE" || reason == "ADDRESS_FAMILY_CHANGED" || reason == "NEW_OVERBROAD_PREFIX" ||
				reason == "MANDATORY_HARD_EXCLUSION_VIOLATED" || reason == "PROTECTED_COVERAGE_LOST"
		}) {
			report.Integrity = "FAIL"
		}
	}
	report.PublicationAllowed = report.Integrity == "PASS" && report.RoutingCritical == "PASS"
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
		Report   *healthPublicationReport  `json:"report,omitempty"`
		Baseline *healthBaselineComparison `json:"baseline,omitempty"`
		Error    *healthWorkerError        `json:"error,omitempty"`
	}
	comparison, err := applyHealthBaseline(&req, req.Baseline)
	if err == nil {
		var report healthPublicationReport
		report, err = assessHealthPublication(req)
		if err == nil {
			result.Report, result.Baseline = &report, &comparison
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
