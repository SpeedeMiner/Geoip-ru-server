package maint

import (
	"fmt"
	"io"
	"os"
	"time"
)

const prLifecycleFixtureSchema = "v42-pr-lifecycle-fixture-v1"

type prLifecycleFixtureSyncOp struct {
	BatchID              string `json:"batch_id"`
	Repo                 string `json:"repo"`
	Branch               string `json:"branch,omitempty"`
	HeadSHA              string `json:"head_sha"`
	BaseSHA              string `json:"base_sha"`
	ExpectedPrevHeadSHA  string `json:"expected_prev_head_sha,omitempty"`
	Title                string `json:"title,omitempty"`
	Body                 string `json:"body,omitempty"`
	EvidenceFingerprint  string `json:"evidence_fingerprint,omitempty"`
	AutoMergeEnabled     bool   `json:"auto_merge_enabled,omitempty"`
	MaxRetries           int    `json:"max_retries,omitempty"`
	TransientCreateFails int    `json:"transient_create_fails,omitempty"`
	TransientUpdateFails int    `json:"transient_update_fails,omitempty"`
	TokenOK              *bool  `json:"token_ok,omitempty"`
	TokenReason          string `json:"token_reason,omitempty"`
}

type prLifecycleFixtureSpec struct {
	Schema                    string                    `json:"schema"`
	Mode                      string                    `json:"mode"` // "reconcile" or "reconcile-maintenance"
	AsOf                      string                    `json:"as_of"`
	State                     map[string]any            `json:"state"`
	GitHubPRs                 []ManagedPR               `json:"github_prs"`
	CurrentMainSHA            string                    `json:"current_main_sha"`
	KnownMainASNs             []int                     `json:"known_main_asns,omitempty"`
	PublishedManifest         map[string]any            `json:"published_manifest,omitempty"`
	PublishedReleaseConfirmed bool                      `json:"published_release_confirmed,omitempty"`
	PublishedSnapshotTag      string                    `json:"published_snapshot_tag,omitempty"`
	AncestorPairs             [][2]string               `json:"ancestor_pairs,omitempty"`
	HasValidToken             *bool                     `json:"has_valid_token,omitempty"`
	TokenError                string                    `json:"token_error,omitempty"`
	MaxEvidenceAgeDays        int                       `json:"max_evidence_age_days,omitempty"`
	ClosedPRCooldownHours     int                       `json:"closed_pr_cooldown_hours,omitempty"`
	SyncOp                    *prLifecycleFixtureSyncOp `json:"sync_op,omitempty"`
}

// RunPRLifecycleFixture executes an isolated, stdout-only PR lifecycle
// reconciliation (and optional in-memory sync_op simulation) over a local
// fixture JSON file without mutating input files or calling external GitHub APIs.
func RunPRLifecycleFixture(cliMode, fixturePath string, stdout io.Writer) error {
	if fixturePath == "" {
		return fmt.Errorf("fixture path is required")
	}
	if cliMode != "reconcile" && cliMode != "reconcile-maintenance" {
		return fmt.Errorf("unsupported PR lifecycle fixture mode %q", cliMode)
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	if _, err := DecodeStateJSONStrict(raw); err != nil {
		return fmt.Errorf("invalid fixture JSON: %w", err)
	}
	var spec prLifecycleFixtureSpec
	if err := decodeFixtureJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid fixture schema: %w", err)
	}
	if spec.Schema != prLifecycleFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, prLifecycleFixtureSchema)
	}
	if spec.Mode != "" && spec.Mode != cliMode {
		return fmt.Errorf("fixture mode %q does not match CLI mode %q", spec.Mode, cliMode)
	}
	asOf, err := time.Parse(time.RFC3339, spec.AsOf)
	if err != nil {
		return fmt.Errorf("fixture requires valid RFC3339 UTC as_of timestamp: %w", err)
	}
	if spec.State == nil {
		return fmt.Errorf("fixture requires state object")
	}

	hasValidToken := true
	if spec.HasValidToken != nil {
		hasValidToken = *spec.HasValidToken
	}
	cooldown := DefaultClosedPRCooldown
	if spec.ClosedPRCooldownHours > 0 {
		cooldown = time.Duration(spec.ClosedPRCooldownHours) * time.Hour
	}

	ancestorSet := map[[2]string]bool{}
	for _, pair := range spec.AncestorPairs {
		ancestorSet[pair] = true
	}
	isAncestor := func(a, b string) bool {
		return ancestorSet[[2]string{a, b}]
	}

	stateCopy := clonePRMap(spec.State)
	beforeFP, err := StateFingerprint(stateCopy)
	if err != nil {
		return err
	}

	var reconcileRes any
	var idempotent bool
	var afterFP string

	if cliMode == "reconcile" {
		knownMain := map[int]bool{}
		for _, asn := range spec.KnownMainASNs {
			if asn > 0 {
				knownMain[asn] = true
			}
		}
		in := AdmissionReconcileInput{
			GitHubPRs:                 spec.GitHubPRs,
			CurrentMainSHA:            spec.CurrentMainSHA,
			KnownMainASNs:             knownMain,
			PublishedManifest:         spec.PublishedManifest,
			PublishedReleaseConfirmed: spec.PublishedReleaseConfirmed,
			PublishedSnapshotTag:      spec.PublishedSnapshotTag,
			IsAncestor:                isAncestor,
			HasValidToken:             hasValidToken,
			TokenError:                spec.TokenError,
			MaxEvidenceAgeDays:        spec.MaxEvidenceAgeDays,
			ClosedPRCooldown:          cooldown,
			Now:                       asOf,
		}
		res1 := ReconcileAdmissionState(stateCopy, in)
		afterFP, err = StateFingerprint(stateCopy)
		if err != nil {
			return err
		}
		// Verify strict idempotency on a second pass over a copy of reconciled state.
		secondCopy := clonePRMap(stateCopy)
		res2 := ReconcileAdmissionState(secondCopy, in)
		secondFP, err := StateFingerprint(secondCopy)
		if err != nil {
			return err
		}
		idempotent = (afterFP == secondFP) && !res2.Mutated
		reconcileRes = res1
	} else {
		in := MaintenanceReconcileInput{
			GitHubPRs:                 spec.GitHubPRs,
			CurrentMainSHA:            spec.CurrentMainSHA,
			PublishedManifest:         spec.PublishedManifest,
			PublishedReleaseConfirmed: spec.PublishedReleaseConfirmed,
			IsAncestor:                isAncestor,
			HasValidToken:             hasValidToken,
			TokenError:                spec.TokenError,
			ClosedPRCooldown:          cooldown,
			Now:                       asOf,
		}
		res1 := ReconcileMaintenanceState(stateCopy, in)
		afterFP, err = StateFingerprint(stateCopy)
		if err != nil {
			return err
		}
		secondCopy := clonePRMap(stateCopy)
		res2 := ReconcileMaintenanceState(secondCopy, in)
		secondFP, err := StateFingerprint(secondCopy)
		if err != nil {
			return err
		}
		idempotent = (afterFP == secondFP) && !res2.Mutated
		reconcileRes = res1
	}

	var syncReport any
	if spec.SyncOp != nil {
		op := spec.SyncOp
		transport := NewInMemoryPRTransport(spec.GitHubPRs)
		if op.TokenOK != nil {
			transport.Preflight = TokenPreflightResult{
				TokenOK: *op.TokenOK,
				Reason:  op.TokenReason,
			}
		}
		for i := 0; i < op.TransientCreateFails; i++ {
			transport.FailQueue["create"] = append(transport.FailQueue["create"], &PRAPIError{StatusCode: 503, Message: "transient 503"})
		}
		for i := 0; i < op.TransientUpdateFails; i++ {
			transport.FailQueue["update"] = append(transport.FailQueue["update"], &PRAPIError{StatusCode: 502, Message: "transient 502"})
		}
		kind := "admission"
		if cliMode == "reconcile-maintenance" {
			kind = "maintenance"
		}
		syncOpts := SyncManagedPROptions{
			Kind:                kind,
			Repo:                op.Repo,
			Branch:              op.Branch,
			BatchID:             op.BatchID,
			HeadSHA:             op.HeadSHA,
			BaseSHA:             op.BaseSHA,
			ExpectedPrevHeadSHA: op.ExpectedPrevHeadSHA,
			Title:               op.Title,
			Body:                op.Body,
			EvidenceFingerprint: op.EvidenceFingerprint,
			AutoMergeEnabled:    op.AutoMergeEnabled,
			MaxRetries:          op.MaxRetries,
			MaxEvidenceAgeDays:  spec.MaxEvidenceAgeDays,
			Now:                 asOf,
		}
		r1 := SyncManagedPR(stateCopy, transport, syncOpts)
		// Run a second sync immediately to verify idempotency (no duplicate PR created).
		r2 := SyncManagedPR(stateCopy, transport, syncOpts)
		syncReport = map[string]any{
			"first":        r1,
			"second":       r2,
			"create_calls": transport.CreateCalls,
			"update_calls": transport.UpdateCalls,
		}
		afterFP, err = StateFingerprint(stateCopy)
		if err != nil {
			return err
		}
	}

	report := map[string]any{
		"schema":         prLifecycleFixtureSchema,
		"mode":           cliMode,
		"dry_run":        true,
		"has_writes":     false,
		"as_of":          spec.AsOf,
		"before_sha256":  beforeFP,
		"after_sha256":   afterFP,
		"idempotent":     idempotent,
		"reconcile":      reconcileRes,
		"sync_op_result": syncReport,
		"state":          stateCopy,
	}
	outBytes, err := CanonicalStateBytes(report)
	if err != nil {
		return err
	}
	_, err = stdout.Write(outBytes)
	return err
}
