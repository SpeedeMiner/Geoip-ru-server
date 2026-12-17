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
	entry, err := run(first, true, "")
	if err != nil {
		return report, err
	}
	if err := requireAnchor(entry, first); err != nil {
		return report, err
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
	report["status"] = "PASS"
	report["scope"] = scope
	report["without_retention_dat_sha256"] = datSHA
	return report, nil
}
