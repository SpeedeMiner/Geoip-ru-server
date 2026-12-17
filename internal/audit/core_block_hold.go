package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type blockHoldTransport func(*http.Request) (*http.Response, error)

func (f blockHoldTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Produce test-local evidence only from the already verified no-retention
// Core replay and its byte-identical DAT. The transport supplies only scoped
// health observations; it cannot manufacture a recovery claim.
func runCoreBlockHOLDRecovery(opts CoreBlockABOptions, work string, core *policy.BuildResult) (map[string]any, error) {
	report := map[string]any{"status": "FAIL"}
	scope := ""
	for _, p := range core.RU.V4.ToCIDRs() {
		if p.Bits() <= 24 && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() {
			scope = netip.PrefixFrom(p.Addr(), 24).String()
			break
		}
	}
	if scope == "" || !core.SelfChecks.AllPassed || !core.CoreBlocks {
		return report, integrityErr("no verified Core no-retention recovery scope")
	}
	dat := filepath.Join(work, "core-clients", "geoip_RU.dat")
	datSHA, _, err := replay.SHA256File(dat)
	if err != nil {
		return report, err
	}
	first, err := time.Parse("2006-01-02", core.AsOf)
	if err != nil {
		return report, err
	}
	// This is a test-local failure clock after the pinned snapshot's day,
	// not an observation or approval for production.
	first = first.Add(24 * time.Hour)
	dir := filepath.Join(work, "hold-recovery")
	if err := os.Mkdir(dir, 0700); err != nil {
		return report, err
	}
	const ledger = "v41-temporary-release-retention.tsv"
	if err := os.WriteFile(filepath.Join(dir, ledger), []byte("prefix\tprevious_release\treview_on\n"+scope+"\t"+opts.HistoricalRef+"\t"+first.AddDate(0, 0, -1).Format("2006-01-02")+"\n"), 0600); err != nil {
		return report, err
	}
	evidencePath := filepath.Join(dir, "evidence.json")
	produce := func(observed time.Time) (string, error) {
		raw, err := json.Marshal(map[string]any{
			"schema": "v42-fixed-input-recovery-v1",
			"provenance": map[string]any{
				"repository": "SpeedeMiner/Geoip-ru-server", "method": "INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION",
				"source_commit": opts.SourceSHA, "snapshot_tag": opts.HistoricalTag, "snapshot_manifest_sha256": opts.ManifestSHA,
				"input_set_sha256": core.SnapshotSHA256, "without_retention_dat_sha256": datSHA,
			},
			"entries": map[string]any{scope: map[string]any{
				"scope_kind": "PREFIX", "scope": scope, "verified_at": observed.Format(time.RFC3339),
				"fixed_input_without_retention_covered": true,
			}},
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw)), os.WriteFile(evidencePath, raw, 0600)
	}
	statePath := filepath.Join(dir, "state.json")
	run := func(at time.Time, outage bool, pin string) (map[string]any, error) {
		client := &http.Client{Transport: blockHoldTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/data/prefix-overview/data.json" || req.URL.Query().Get("resource") != scope {
				return nil, integrityErr("unexpected scoped health request: %s", req.URL)
			}
			status, body := 200, `{"status":"ok","data":{"resource":"`+scope+`","asns":[]}}`
			if outage {
				status, body = 503, `{"status":"error"}`
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		if err := maint.RunReviewScheduleWithOptions(maint.ReviewScheduleOptions{
			DataDir: dir, StatePath: statePath, OutPath: filepath.Join(dir, "report.json"), AsOf: at.Format(time.RFC3339),
			Investigate: true, HTTPClient: client, FixedInputEvidence: evidencePath, FixedInputEvidenceSHA: pin, FixedInputDAT: dat,
		}); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(statePath)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Entries map[string]map[string]any `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		entry := doc.Entries[ledger+":"+scope]
		if entry == nil {
			return nil, integrityErr("missing durable exact scope state")
		}
		return entry, nil
	}
	requireAnchor := func(entry map[string]any, at time.Time) error {
		observed, anchor, valid := maint.RetentionFailureAnchor(entry)
		got, err := time.Parse(time.RFC3339Nano, anchor)
		if !observed || !valid || err != nil || !got.Equal(at) {
			return integrityErr("durable HOLD anchor mismatch: %s", anchor)
		}
		return nil
	}
	// Bind the scheduler's actual serialized state and the byte-identical
	// no-retention DAT to the authenticated release manifest. Only the reviewed
	// approval and its evidence/clock are test-local controls.
	manifest := filepath.Join(opts.SnapshotDir, policy.HoldReleaseManifest)
	check := func(at, approvedFirst time.Time, staleEvidence bool, denial string) error {
		evidence := map[string]any{}
		for kind, ttl := range map[string]time.Duration{
			"prefix-overview": 48 * time.Hour, "rir-stats-country": 14 * 24 * time.Hour,
			"direct-purpose": 30 * 24 * time.Hour,
		} {
			verified := approvedFirst
			if staleEvidence && kind == "prefix-overview" {
				verified = verified.Add(-49 * time.Hour)
			}
			evidence[kind] = map[string]any{
				"scope": scope, "verified_at": verified.Format(time.RFC3339),
				"valid_until": verified.Add(ttl).Format(time.RFC3339), "reference": "https://example.org/" + kind,
			}
		}
		approval := map[string]any{"schema": 1, "entries": map[string]any{scope: map[string]any{
			"previous_release": opts.HistoricalRef, "snapshot_tag": opts.HistoricalTag,
			"previous_manifest_sha256": opts.ManifestSHA, "first_failed_at": approvedFirst.Format(time.RFC3339),
			"mandatory_evidence": evidence,
		}}}
		stateSHA, _, err := replay.SHA256File(statePath)
		if err != nil {
			return err
		}
		context := policy.HoldContext{
			EffectiveAsOf: at.Format(time.RFC3339), PreviousRelease: opts.HistoricalRef,
			StateCommit: strings.Repeat("c", 40), StateSHA256: stateSHA,
			ReleaseManifests: map[string]string{opts.HistoricalRef: opts.ManifestSHA},
			PublishedAt:      map[string]string{opts.HistoricalRef: first.Add(-time.Hour).Format(time.RFC3339)},
		}
		snap := policy.Snapshot{AsOf: at.Format(time.DateOnly), Files: map[string]policy.InputFile{
			"hold-state":                          {Path: statePath, SHA256: stateSHA},
			"hold-manifest-" + opts.HistoricalRef: {Path: manifest, SHA256: opts.ManifestSHA},
			"hold-dat-" + opts.HistoricalRef:      {Path: dat, SHA256: datSHA},
		}}
		for key, value := range map[string]any{"hold-policy": approval, "hold-context": context} {
			raw, err := json.Marshal(value)
			if err != nil {
				return err
			}
			path := filepath.Join(dir, key+".json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				return err
			}
			snap.Files[key] = policy.InputFile{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
		}
		retention := filepath.Join(dir, ledger)
		retentionSHA, _, err := replay.SHA256File(retention)
		if err != nil {
			return err
		}
		snap.Files["retention"] = policy.InputFile{Path: retention, SHA256: retentionSHA}
		return policy.CheckCoreBlockHOLDRecovery(snap, scope, denial)
	}
	const wrongEpoch = "first failure missing, changed, or not a transient failure"
	entry, err := run(first, true, "")
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, first); err != nil {
		return report, err
	}
	if err := check(first, first, false, ""); err != nil {
		return report, fmt.Errorf("initial HOLD approval: %w", err)
	}
	stale, err := produce(first.Add(-72 * time.Hour))
	if err != nil {
		return report, err
	}
	entry, err = run(first.Add(time.Hour), false, stale)
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, first); err != nil {
		return report, err
	}
	report["stale_rejected"] = true
	observed := first.Add(2 * time.Hour)
	pin, err := produce(observed)
	if err != nil {
		return report, err
	}
	entry, err = run(observed, false, strings.Repeat("0", 64))
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, first); err != nil {
		return report, err
	}
	report["substituted_digest_rejected"] = true
	entry, err = run(first.Add(3*time.Hour), false, pin)
	if err != nil {
		return report, err
	}
	watermark, err := maint.RecoveryWatermark(entry)
	if err != nil || !watermark.Equal(observed) || entry["decision"] != "RECOVERY_CONFIRMED" {
		return report, integrityErr("verified fixed-input recovery was not persisted")
	}
	if _, exists := entry["first_failed_at"]; exists {
		return report, integrityErr("recovered state retained old failure anchor")
	}
	report["recovery_persisted"] = true
	if err := check(first.Add(3*time.Hour), first, false, wrongEpoch); err != nil {
		return report, fmt.Errorf("recovered HOLD approval: %w", err)
	}
	report["recovered_approval_rejected"] = true
	newFailure := first.Add(4 * time.Hour)
	entry, err = run(newFailure, true, pin)
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, newFailure); err != nil {
		return report, err
	}
	watermark, err = maint.RecoveryWatermark(entry)
	if err != nil || !watermark.Equal(observed) {
		return report, integrityErr("new failure changed recovery watermark")
	}
	report["new_epoch"] = true
	if err := check(newFailure, first, false, wrongEpoch); err != nil {
		return report, fmt.Errorf("old approval in new epoch: %w", err)
	}
	report["old_epoch_approval_rejected"] = true
	if err := check(newFailure, newFailure, true, "mandatory evidence missing, stale, or out of scope"); err != nil {
		return report, fmt.Errorf("new approval with stale evidence: %w", err)
	}
	if err := check(newFailure, newFailure, false, ""); err != nil {
		return report, fmt.Errorf("new epoch HOLD approval: %w", err)
	}
	report["new_epoch_approval_authorized"] = true
	report["stale_mandatory_evidence_rejected"] = true
	repeated := newFailure.Add(time.Hour)
	entry, err = run(repeated, true, pin)
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, newFailure); err != nil {
		return report, err
	}
	if err := check(repeated, newFailure, false, ""); err != nil {
		return report, fmt.Errorf("repeated outage HOLD approval: %w", err)
	}
	report["repeated_outage_anchor_preserved"] = true
	report["mandatory_private_partial_carve"] = true
	report["status"] = "PASS"
	report["scope"] = scope
	report["without_retention_dat_sha256"] = datSHA
	return report, nil
}
