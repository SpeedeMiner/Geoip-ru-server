package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const stateMergeFixtureSchema = "v42-state-merge-fixture-v1"

type stateMergeHoldCheck struct {
	Scope            string         `json:"scope"`
	Previous         map[string]any `json:"previous"`
	ConfirmedFailure bool           `json:"confirmed_failure"`
	Recovery         map[string]any `json:"recovery"`
}

type stateMergeFixtureSpec struct {
	Schema                 string                `json:"schema"`
	AsOf                   string                `json:"as_of"`
	RemoteDir              string                `json:"remote_dir"`
	LocalDir               string                `json:"local_dir"`
	Files                  []string              `json:"files"`
	ExpectedRemoteVersions map[string]int        `json:"expected_remote_versions"`
	HoldChecks             []stateMergeHoldCheck `json:"hold_checks"`
}

func resolveFixtureSubdir(baseDir, rel string) (string, error) {
	if rel == "" {
		return "", nil
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("fixture directory %q must be relative", rel)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	joined := filepath.Clean(filepath.Join(absBase, rel))
	relCheck, err := filepath.Rel(absBase, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("fixture directory %q escapes fixture root", rel)
	}
	return joined, nil
}

// RunStateMergeFixture executes an isolated, stdout-only deterministic merge
// and HOLD/recovery-epoch verification over local fixture files without
// mutating any input files, git refs, or production state.
func RunStateMergeFixture(fixturePath string, stdout io.Writer) error {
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
	var spec stateMergeFixtureSpec
	if err := decodeFixtureJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid fixture schema: %w", err)
	}
	if spec.Schema != stateMergeFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, stateMergeFixtureSchema)
	}
	baseDir := filepath.Dir(fixturePath)
	remoteDir, err := resolveFixtureSubdir(baseDir, spec.RemoteDir)
	if err != nil {
		return err
	}
	localDir, err := resolveFixtureSubdir(baseDir, spec.LocalDir)
	if err != nil {
		return err
	}
	files := spec.Files
	if len(files) == 0 {
		files = append([]string{}, StateFiles...)
	} else {
		files = append([]string{}, files...)
		sort.Strings(files)
	}
	for _, name := range files {
		if !IsManagedStateFile(name) {
			return fmt.Errorf("unexpected managed state file %q", name)
		}
	}

	results := map[string]any{}
	for _, name := range files {
		var remoteState, localState map[string]any
		if remoteDir != "" {
			if b, err := os.ReadFile(filepath.Join(remoteDir, name)); err == nil {
				remoteState, err = DecodeStateJSONStrict(b)
				if err != nil {
					return fmt.Errorf("remote %s: %w", name, err)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if localDir != "" {
			if b, err := os.ReadFile(filepath.Join(localDir, name)); err == nil {
				localState, err = DecodeStateJSONStrict(b)
				if err != nil {
					return fmt.Errorf("local %s: %w", name, err)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if remoteState == nil && localState == nil {
			continue
		}
		if expectedVer, hasExpected := spec.ExpectedRemoteVersions[name]; hasExpected {
			actualVer := stateInt(remoteState["state_version"])
			if actualVer != expectedVer {
				return fmt.Errorf("%w: %s expected remote state_version=%d, got %d", ErrCASConflict, name, expectedVer, actualVer)
			}
		}
		merged, err := MergeStateFile(name, remoteState, localState)
		if err != nil {
			return err
		}
		mergedFP, err := StateFingerprint(merged)
		if err != nil {
			return err
		}
		// Verify strict idempotency: merging merged with itself yields identical fingerprint.
		reMerged, err := MergeStateFile(name, merged, merged)
		if err != nil {
			return err
		}
		reMergedFP, err := StateFingerprint(reMerged)
		if err != nil {
			return err
		}
		remoteFP := ""
		if remoteState != nil {
			remoteFP, err = StateFingerprint(remoteState)
			if err != nil {
				return err
			}
		}
		localFP := ""
		if localState != nil {
			localFP, err = StateFingerprint(localState)
			if err != nil {
				return err
			}
		}
		results[name] = map[string]any{
			"remote_sha256":  remoteFP,
			"local_sha256":   localFP,
			"merged_sha256":  mergedFP,
			"remote_version": stateInt(remoteState["state_version"]),
			"local_version":  stateInt(localState["state_version"]),
			"merged_version": stateInt(merged["state_version"]),
			"changed":        remoteFP != mergedFP,
			"idempotent":     mergedFP == reMergedFP,
			"merged":         merged,
		}
	}

	holdResults := []any{}
	if len(spec.HoldChecks) > 0 {
		asOf, ok := parseHoldUTC(spec.AsOf)
		if !ok {
			return fmt.Errorf("hold_checks require explicit UTC as_of timestamp")
		}
		for _, chk := range spec.HoldChecks {
			diag, err := RetentionFailureDiagnostics(chk.Previous, asOf, chk.ConfirmedFailure, chk.Recovery, chk.Scope)
			if err != nil {
				return err
			}
			holdResults = append(holdResults, map[string]any{
				"scope":       chk.Scope,
				"diagnostics": diag,
			})
		}
	}

	report := map[string]any{
		"schema":      stateMergeFixtureSchema,
		"dry_run":     true,
		"has_writes":  false,
		"as_of":       spec.AsOf,
		"files":       results,
		"hold_checks": holdResults,
	}
	outBytes, err := CanonicalStateBytes(report)
	if err != nil {
		return err
	}
	_, err = stdout.Write(outBytes)
	return err
}

func decodeFixtureJSON(raw []byte, dst any) error {
	m, err := DecodeStateJSONStrict(raw)
	if err != nil {
		return err
	}
	b, err := CanonicalStateBytes(m)
	if err != nil {
		return err
	}
	return strictFixtureDecode(b, dst)
}

// DecodeFixtureJSON strictly decodes one fixture object.
func DecodeFixtureJSON(raw []byte, dst any) error { return decodeFixtureJSON(raw, dst) }

func strictFixtureDecode(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
