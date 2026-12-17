package maint

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	reviewFindingsFixtureSchema   = "v42-review-findings-fixture-v1"
	productionHealthFixtureSchema = "v42-production-health-fixture-v1"
)

type reviewFindingsFixtureSpec struct {
	Schema                  string                        `json:"schema"`
	AsOf                    string                        `json:"as_of"`
	Budget                  int                           `json:"budget,omitempty"`
	ReviewItems             []ReviewInvestigationRequest  `json:"review_items,omitempty"`
	BGPOriginInvestigations []BGPOriginInvestigationInput `json:"bgp_origin_investigations,omitempty"`
	MixedHostingCases       []MixedHostingInput           `json:"mixed_hosting_cases,omitempty"`
}

// RunReviewFindingsFixture executes an isolated, stdout-only 4I.5 dated-registry
// correlation and deep findings (BGP origin migration + mixed-hosting) evaluation
// over a local fixture JSON file. It performs zero network calls and zero writes.
func RunReviewFindingsFixture(fixturePath string, stdout io.Writer) error {
	if fixturePath == "" {
		return fmt.Errorf("fixture path is required")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	if _, err := DecodeStateJSONStrict(raw); err != nil {
		return fmt.Errorf("invalid fixture JSON: %w", err)
	}
	var spec reviewFindingsFixtureSpec
	if err := decodeFixtureJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid fixture schema: %w", err)
	}
	if spec.Schema != reviewFindingsFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, reviewFindingsFixtureSchema)
	}
	asOf, err := time.Parse(time.RFC3339, spec.AsOf)
	if err != nil {
		return fmt.Errorf("fixture requires valid RFC3339 UTC as_of timestamp: %w", err)
	}

	reviewReport, err := CorrelateReviewSchedule(spec.ReviewItems, asOf, spec.Budget)
	if err != nil {
		return err
	}

	bgpResults := make([]BGPOriginInvestigationResult, 0, len(spec.BGPOriginInvestigations))
	for _, in := range spec.BGPOriginInvestigations {
		bgpResults = append(bgpResults, InvestigateBGPOriginMigration(in, asOf))
	}

	mixedResults := make([]MixedHostingResult, 0, len(spec.MixedHostingCases))
	for _, in := range spec.MixedHostingCases {
		mixedResults = append(mixedResults, InvestigateMixedHosting(in, asOf))
	}

	out := map[string]any{
		"schema":                    "v42-review-findings-dry-run-result-v1",
		"as_of":                     asOf.UTC().Format(time.RFC3339),
		"dry_run":                   true,
		"automatic_admission":       false,
		"decision":                  "MANUAL_REVIEW",
		"review_correlation":        reviewReport,
		"bgp_origin_investigations": bgpResults,
		"mixed_hosting_cases":       mixedResults,
	}
	return writeCanonicalFixtureOutput(out, stdout)
}

type productionHealthFixtureSpec struct {
	Schema     string                `json:"schema"`
	AsOf       string                `json:"as_of"`
	Input      ProductionHealthInput `json:"input"`
	PrevState  ProductionHealthState `json:"prev_state"`
	OpenIssues []HealthOpenIssue     `json:"open_issues,omitempty"`
}

// RunProductionHealthFixture executes an isolated, stdout-only 4I.5 production
// health evaluation and incident/recovery lifecycle reconciliation over a local
// fixture JSON file, including built-in idempotency verification.
func RunProductionHealthFixture(fixturePath string, stdout io.Writer) error {
	if fixturePath == "" {
		return fmt.Errorf("fixture path is required")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	if _, err := DecodeStateJSONStrict(raw); err != nil {
		return fmt.Errorf("invalid fixture JSON: %w", err)
	}
	var spec productionHealthFixtureSpec
	if err := decodeFixtureJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid fixture schema: %w", err)
	}
	if spec.Schema != productionHealthFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, productionHealthFixtureSchema)
	}
	asOf, err := time.Parse(time.RFC3339, spec.AsOf)
	if err != nil {
		return fmt.Errorf("fixture requires valid RFC3339 UTC as_of timestamp: %w", err)
	}

	report := EvaluateProductionHealth(spec.Input, asOf)
	nextState, plan := ReconcileHealthIncident(spec.PrevState, report, spec.OpenIssues, asOf)

	// Verify strict state idempotency on second reconciliation pass.
	secondState, _ := ReconcileHealthIncident(nextState, report, spec.OpenIssues, asOf)
	b1, err := json.Marshal(nextState)
	if err != nil {
		return err
	}
	b2, err := json.Marshal(secondState)
	if err != nil {
		return err
	}
	idempotent := string(b1) == string(b2)

	out := map[string]any{
		"schema":           "v42-production-health-dry-run-result-v1",
		"as_of":            asOf.UTC().Format(time.RFC3339),
		"dry_run":          true,
		"report":           report,
		"next_state":       nextState,
		"issue_plan":       plan,
		"state_idempotent": idempotent,
	}
	return writeCanonicalFixtureOutput(out, stdout)
}

func writeCanonicalFixtureOutput(doc map[string]any, stdout io.Writer) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	parsed, err := DecodeStateJSONStrict(raw)
	if err != nil {
		return err
	}
	canonical, err := CanonicalStateBytes(parsed)
	if err != nil {
		return err
	}
	_, err = stdout.Write(canonical)
	return err
}
