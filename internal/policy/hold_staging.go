package policy

import (
	"errors"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"os"
	"path/filepath"
	"reflect"
)

// VerifyStagingHOLD restores the original generation context, never the live
// failure clock, and repeats the same HOLD evaluator against pinned inputs.
// The caller has already verified the candidate policy and predecessor assets.
func VerifyStagingHOLD(opts HoldPrepareOptions, retention, predecessor, predecessorManifest, predecessorDAT string) error {
	raw, err := readHoldBounded(opts.ReplayPolicyManifest, holdMaxBytes)
	if err != nil {
		return err
	}
	var doc struct {
		AsOf      string      `json:"review_as_of"`
		Hold      *HoldReport `json:"temporary_hold"`
		Retention struct {
			SHA string `json:"input_sha256"`
		} `json:"temporary_release_retention"`
	}
	if err := policyUniqueJSON(raw, &doc); err != nil {
		return err
	}
	if doc.Hold == nil {
		return nil
	}
	if !holdRef.MatchString(predecessor) {
		return errors.New("invalid HOLD staging predecessor")
	}
	snapshot := Snapshot{AsOf: doc.AsOf, Files: map[string]InputFile{}}
	for key, path := range map[string]string{"hold-policy": opts.PolicyPath, "retention": retention} {
		digest, err := replay.SHA256FileHex(path)
		if err != nil {
			return err
		}
		snapshot.Files[key] = InputFile{Path: path, SHA256: digest}
	}
	if snapshot.Files["hold-policy"].SHA256 != doc.Hold.PolicySHA256 || snapshot.Files["retention"].SHA256 != doc.Retention.SHA {
		return errors.New("HOLD staging policy or retention digest mismatch")
	}
	if ctx := doc.Hold.Context; ctx != nil {
		manifestSHA, err := replay.SHA256FileHex(predecessorManifest)
		if err != nil || ctx.PreviousRelease != predecessor || ctx.ReleaseManifests[predecessor] != manifestSHA {
			return errors.New("HOLD staging predecessor manifest mismatch")
		}
		// PrepareHoldInputs checks each manifest and DAT, the state digest and
		// effective UTC against the original candidate's context.
		dir, err := os.MkdirTemp("", "geoip-hold-staging-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		opts.OutputDir = filepath.Join(dir, "restored")
		restored, err := PrepareHoldInputs(opts)
		if err != nil {
			return err
		}
		if restored == nil || !holdContextEqual(*restored, *ctx) {
			return errors.New("missing or changed restored HOLD context")
		}
		if err := bindHoldInputs(&snapshot, opts.OutputDir); err != nil {
			return err
		}
		datSHA, err := replay.SHA256FileHex(predecessorDAT)
		if err != nil || snapshot.Files["hold-dat-"+predecessor].SHA256 != datSHA {
			return errors.New("HOLD staging predecessor DAT mismatch")
		}
	} else if len(doc.Hold.Authorized) != 0 {
		return errors.New("authorized HOLD lacks a verified context")
	}
	_, report, err := evaluatePolicyHOLD(snapshot)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(report, doc.Hold) {
		return errors.New("HOLD staging decision differs from original generation")
	}
	return nil
}
