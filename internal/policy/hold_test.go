package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeHoldDAT(t *testing.T, ruCIDR, privCIDR string) []byte {
	t.Helper()
	// Build minimal valid GeoIPList protobuf using existing marshal helper.
	var ru, priv policySpace
	if ruCIDR != "" {
		p, err := policyCIDR(ruCIDR)
		if err != nil {
			t.Fatal(err)
		}
		ru = addPolicyPrefix(ru, p)
	}
	if privCIDR != "" {
		p, err := policyCIDR(privCIDR)
		if err != nil {
			t.Fatal(err)
		}
		priv = addPolicyPrefix(priv, p)
	}
	b, err := marshalGeoIPProto(priv.toIPSetSpace(), ru.toIPSetSpace())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestHoldPrepareEmptyPolicyNoOp(t *testing.T) {
	tmp := t.TempDir()
	pol := filepath.Join(tmp, "policy.json")
	_ = os.WriteFile(pol, []byte(`{"schema":1,"entries":{}}`), 0o644)
	out := filepath.Join(tmp, "hold-out")
	called := false
	ctx, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir:  out,
		Repository: HoldCanonicalRepo,
		PolicyPath: pol,
		Fetch: func(string, int64) ([]byte, error) {
			called = true
			return nil, fmt.Errorf("should not fetch")
		},
	})
	if err != nil || ctx != nil || called {
		t.Fatalf("expected no-op for empty policy: ctx=%v err=%v called=%v", ctx, err, called)
	}
	if _, serr := os.Lstat(out); serr == nil {
		t.Fatal("output directory should not be created for empty policy")
	}
}

func TestHoldPrepareLiveAndReplayAndNegative(t *testing.T) {
	tmp := t.TempDir()
	priorRef := strings.Repeat("a", 40)
	stateRef := strings.Repeat("b", 40)
	tag := "geoip-v41-snapshot-123.1"
	datBytes := makeHoldDAT(t, "156.224.80.0/24", "10.0.0.0/8")
	datSHA := shaHex(datBytes)
	manBytes, _ := json.Marshal(map[string]any{
		"workflow_run": "https://github.com/" + HoldCanonicalRepo + "/actions/runs/123",
		"run_attempt":  1,
		"assets": map[string]any{
			HoldDATName: map[string]any{"bytes": len(datBytes), "sha256": datSHA},
		},
	})
	manSHA := shaHex(manBytes)
	stateBytes := []byte(`{"schema":"v42-review-state-v1","entries":{}}`)
	publishedAt := "2026-12-10T00:00:00Z"
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	polPath := filepath.Join(tmp, "policy.json")
	pol := map[string]any{
		"schema": 1,
		"entries": map[string]any{
			"156.224.80.0/24": map[string]any{
				"previous_release":         priorRef,
				"snapshot_tag":             tag,
				"previous_manifest_sha256": manSHA,
				"first_failed_at":          "2026-12-11T00:00:00Z",
				"mandatory_evidence":       map[string]any{},
			},
		},
	}
	polBytes, _ := json.Marshal(pol)
	_ = os.WriteFile(polPath, polBytes, 0o644)

	responses := map[string][]byte{
		"https://api.github.com/repos/" + HoldCanonicalRepo + "/git/ref/heads/release":                              []byte(fmt.Sprintf(`{"object":{"type":"commit","sha":%q}}`, priorRef)),
		"https://api.github.com/repos/" + HoldCanonicalRepo + "/git/ref/heads/" + HoldStateRef:                      []byte(fmt.Sprintf(`{"object":{"type":"commit","sha":%q}}`, stateRef)),
		"https://api.github.com/repos/" + HoldCanonicalRepo + "/git/ref/tags/" + tag:                                []byte(fmt.Sprintf(`{"object":{"type":"tag","sha":%q}}`, strings.Repeat("c", 40))),
		"https://api.github.com/repos/" + HoldCanonicalRepo + "/git/tags/" + strings.Repeat("c", 40):                []byte(fmt.Sprintf(`{"object":{"type":"commit","sha":%q}}`, priorRef)),
		"https://api.github.com/repos/" + HoldCanonicalRepo + "/releases/tags/" + tag:                               []byte(fmt.Sprintf(`{"draft":false,"tag_name":%q,"published_at":%q}`, tag, publishedAt)),
		fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", HoldCanonicalRepo, priorRef, HoldReleaseManifest): manBytes,
		fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", HoldCanonicalRepo, priorRef, HoldDATName):         datBytes,
		fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", HoldCanonicalRepo, stateRef, HoldStateFile):       stateBytes,
	}
	fetch := func(u string, cap int64) ([]byte, error) {
		b, ok := responses[u]
		if !ok {
			return nil, fmt.Errorf("unexpected fetch %s", u)
		}
		if int64(len(b)) > cap {
			return nil, fmt.Errorf("oversized %s", u)
		}
		return b, nil
	}

	// 1. Live mode succeeds (including peeling annotated tag).
	outLive := filepath.Join(tmp, "live")
	ctx, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir:  outLive,
		Repository: HoldCanonicalRepo,
		PolicyPath: polPath,
		Fetch:      fetch,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("PrepareHoldInputs live: %v", err)
	}
	if ctx.PreviousRelease != priorRef || ctx.StateCommit != stateRef || ctx.ReleaseManifests[priorRef] != manSHA {
		t.Fatalf("unexpected context: %+v", ctx)
	}

	// 2. Existing output directory fails closed.
	if _, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir: outLive, Repository: HoldCanonicalRepo, PolicyPath: polPath, Fetch: fetch,
	}); err == nil {
		t.Fatal("expected existing output dir failure")
	}

	// 3. Wrong repository fails closed.
	if _, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir: filepath.Join(tmp, "wrong-repo"), Repository: "evil/repo", PolicyPath: polPath, Fetch: fetch,
	}); err == nil {
		t.Fatal("expected wrong repository failure")
	}

	// 4. Replay mode matches immutable context.
	replayMan := filepath.Join(tmp, "replay-policy.json")
	rmBytes, _ := json.Marshal(map[string]any{"temporary_hold": map[string]any{"context": ctx}})
	_ = os.WriteFile(replayMan, rmBytes, 0o644)
	outReplay := filepath.Join(tmp, "replay")
	if _, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir:            outReplay,
		Repository:           HoldCanonicalRepo,
		PolicyPath:           polPath,
		ReplayPolicyManifest: replayMan,
		Fetch:                fetch,
	}); err != nil {
		t.Fatalf("PrepareHoldInputs replay: %v", err)
	}

	// 5. Draft snapshot fails closed and removes output dir.
	responses["https://api.github.com/repos/"+HoldCanonicalRepo+"/releases/tags/"+tag] =
		[]byte(fmt.Sprintf(`{"draft":true,"tag_name":%q,"published_at":%q}`, tag, publishedAt))
	badOut := filepath.Join(tmp, "draft-fail")
	if _, err := PrepareHoldInputs(HoldPrepareOptions{
		OutputDir: badOut, Repository: HoldCanonicalRepo, PolicyPath: polPath, Fetch: fetch,
	}); err == nil {
		t.Fatal("expected draft release rejection")
	}
	if _, serr := os.Lstat(badOut); serr == nil {
		t.Fatal("failed PrepareHoldInputs must clean up output dir")
	}
}

func TestHoldEpochAndEvidenceBoundaries(t *testing.T) {
	scope := "156.224.80.0/24"
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	entry := policyHoldEntry{
		Prefix:   scope,
		First:    first.Format(time.RFC3339),
		Checked:  first.Add(1 * time.Hour).Format(time.RFC3339),
		Decision: "SOURCE_UNAVAILABLE",
		Status:   "SOURCE_UNAVAILABLE",
	}
	// Inclusive 48h boundary passes; +1s fails.
	if !policyHoldEpoch(entry, scope, first, first.Add(48*time.Hour)) {
		t.Fatal("expected 48h inclusive boundary to pass")
	}
	if policyHoldEpoch(entry, scope, first, first.Add(48*time.Hour+time.Second)) {
		t.Fatal("expected 48h+1s expiry to fail")
	}
	// Future checked_at rejected.
	if policyHoldEpoch(entry, scope, first, first.Add(30*time.Minute)) {
		t.Fatal("expected checked_at > now to fail")
	}
	// Recovered epoch after first_failed_at rejects approval.
	entryWithRecovery := entry
	entryWithRecovery.Recovery = json.RawMessage(fmt.Sprintf(
		`{"scope_kind":"PREFIX","scope":%q,"verified_at":%q,"confirmed_at":%q,"basis":"FIXED_INPUT_WITHOUT_RETENTION"}`,
		scope, first.Format(time.RFC3339), first.Add(10*time.Minute).Format(time.RFC3339),
	))
	if policyHoldEpoch(entryWithRecovery, scope, first, first.Add(2*time.Hour)) {
		t.Fatal("expected recovery at/after first_failed_at to reject epoch")
	}
	// Mandatory evidence TTL check.
	now := first.Add(1 * time.Hour)
	makeEvidence := func(poExp time.Time, ref string) policyHoldApproval {
		return policyHoldApproval{
			Evidence: map[string]json.RawMessage{
				"prefix-overview":   json.RawMessage(fmt.Sprintf(`{"scope":%q,"verified_at":%q,"valid_until":%q,"reference":%q}`, scope, first.Format(time.RFC3339), poExp.Format(time.RFC3339), ref)),
				"rir-stats-country": json.RawMessage(fmt.Sprintf(`{"scope":%q,"verified_at":%q,"valid_until":%q,"reference":"https://example.org/rir"}`, scope, first.Format(time.RFC3339), first.Add(14*24*time.Hour).Format(time.RFC3339))),
				"direct-purpose":    json.RawMessage(fmt.Sprintf(`{"scope":%q,"verified_at":%q,"valid_until":%q,"reference":"https://example.org/doc"}`, scope, first.Format(time.RFC3339), first.Add(30*24*time.Hour).Format(time.RFC3339))),
			},
		}
	}
	if !policyHoldEvidence(makeEvidence(first.Add(48*time.Hour), "https://example.org/po"), scope, first, now) {
		t.Fatal("expected valid mandatory evidence to pass")
	}
	if policyHoldEvidence(makeEvidence(first.Add(48*time.Hour+time.Second), "https://example.org/po"), scope, first, now) {
		t.Fatal("expected over-TTL prefix-overview evidence to fail")
	}
	if policyHoldEvidence(makeEvidence(first.Add(48*time.Hour), "http://example.org/po"), scope, first, now) {
		t.Fatal("expected non-HTTPS reference to fail")
	}
}

func TestEvaluateHoldReportEmptyAndDenied(t *testing.T) {
	tmp := t.TempDir()
	retPath := filepath.Join(tmp, "retention.tsv")
	_ = os.WriteFile(retPath, []byte("prefix\tprevious_release\treview_on\n"), 0o644)
	polPath := filepath.Join(tmp, "hold-policy.json")
	_ = os.WriteFile(polPath, []byte(`{"schema":1,"entries":{}}`), 0o644)
	snap := policySnapshot{
		AsOf: "2026-12-12",
		Files: map[string]policyInputFile{
			"retention":   {Path: retPath, SHA256: shaHex([]byte("prefix\tprevious_release\treview_on\n"))},
			"hold-policy": {Path: polPath, SHA256: shaHex([]byte(`{"schema":1,"entries":{}}`))},
		},
	}
	sp, rep, err := evaluatePolicyHOLD(snap)
	if err != nil || !sp.empty() || rep != nil {
		t.Fatalf("expected nil report for empty policy: rep=%v err=%v", rep, err)
	}
	nonEmpty := []byte(`{"schema":1,"entries":{"156.224.80.0/24":{}}}`)
	_ = os.WriteFile(polPath, nonEmpty, 0o644)
	snap.Files["hold-policy"] = policyInputFile{Path: polPath, SHA256: shaHex(nonEmpty)}
	_, rep, err = evaluatePolicyHOLD(snap)
	if err != nil || rep == nil || rep.Denied["156.224.80.0/24"] != "verified inputs unavailable" {
		t.Fatalf("expected denied report without context: rep=%+v err=%v", rep, err)
	}
}
