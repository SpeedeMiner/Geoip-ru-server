package maint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func parseAsOfTime(raw string, nowFn func() time.Time) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if nowFn != nil {
			return nowFn().UTC(), nil
		}
		return time.Now().UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid --as-of timestamp %q (expected YYYY-MM-DD or RFC3339)", raw)
}

func appendSummaryMarkdown(path, md string) error {
	if path == "" || md == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(md)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func enqueueMigratedOrigins(research map[string]any, origins []uint32, known, guards map[uint32]bool, source string, now time.Time) bool {
	if research == nil || len(origins) == 0 {
		return false
	}
	cands, ok := research["candidates"].(map[string]any)
	if !ok {
		cands = map[string]any{}
		research["candidates"] = cands
	}
	changed := false
	nowISO := findingISO(now)
	for _, asn := range origins {
		if asn == 0 || known[asn] || guards[asn] {
			continue
		}
		key := strconv.FormatUint(uint64(asn), 10)
		if _, exists := cands[key]; exists {
			continue
		}
		cands[key] = map[string]any{
			"asn":                 asn,
			"lifecycle_status":    "RESEARCH_PENDING",
			"discovered_at":       nowISO,
			"updated_at":          nowISO,
			"source":              source,
			"automatic_admission": false,
			"decision":            "MANUAL_REVIEW",
		}
		changed = true
	}
	return changed
}

func persistStateIfChanged(path string, state map[string]any, before []byte, now time.Time) (bool, error) {
	if path == "" || state == nil {
		return false, nil
	}
	after, err := json.Marshal(state)
	if err != nil {
		return false, err
	}
	if bytes.Equal(before, after) {
		return false, nil
	}
	version, _ := researchCounter(state["state_version"])
	state["state_version"] = version + 1
	state["updated_at"] = findingISO(now)
	var writeErr error
	if filepath.Base(path) == "v42-asn-research-state.json" {
		writeErr = writeResearchState(path, state)
	} else {
		writeErr = writeJSON(path, state)
	}
	if writeErr != nil {
		return false, writeErr
	}
	return true, nil
}

// =========================================================================
// 1. Bounded Due Findings Recheck (geoip-ctl maint asn-audit --due-recheck)
// =========================================================================

func fetchIndependentRoutingStatus(fetch auditJSONFetcher, asn uint32) *IndependentRoutingStatus {
	doc, err := fetch(fmt.Sprintf("https://stat.ripe.net/data/routing-status/data.json?resource=AS%d", asn))
	if err != nil || doc["status"] != "ok" {
		return &IndependentRoutingStatus{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		return &IndependentRoutingStatus{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	out := &IndependentRoutingStatus{SourceStatus: "AVAILABLE"}
	if ann, ok := data["announced_space"].(map[string]any); ok {
		if v4, ok := ann["v4"].(map[string]any); ok {
			if n, ok := auditInt(v4["prefixes"]); ok {
				out.V4Prefixes = int(n)
			}
		}
		if v6, ok := ann["v6"].(map[string]any); ok {
			if n, ok := auditInt(v6["prefixes"]); ok {
				out.V6Prefixes = int(n)
			}
		}
	}
	if vis, ok := data["visibility"].(map[string]any); ok {
		if v4, ok := vis["v4"].(map[string]any); ok {
			if n, ok := auditInt(v4["ris_peers_seeing"]); ok {
				out.RISPeersSeeing = int(n)
			}
		}
	}
	out.Active = out.V4Prefixes > 0 || out.V6Prefixes > 0 || out.RISPeersSeeing > 0
	return out
}

func fetchPrefixOriginObservation(fetch auditJSONFetcher, prefix string) PrefixOriginObservation {
	doc, err := fetch("https://stat.ripe.net/data/prefix-overview/data.json?" + url.Values{"resource": {prefix}}.Encode())
	if err != nil || doc["status"] != "ok" {
		return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	rawASNs, _ := data["asns"].([]any)
	origins := make([]uint32, 0, len(rawASNs))
	for _, raw := range rawASNs {
		entry, _ := raw.(map[string]any)
		n, ok := auditInt(entry["asn"])
		if ok && n > 0 && n <= 4294967295 {
			origins = append(origins, uint32(n))
		}
	}
	return PrefixOriginObservation{
		SourceStatus: "AVAILABLE",
		Origins:      normalizeSortedOrigins(origins),
	}
}

func runASNDueRecheck(opts ASNAuditOptions) error {
	findingPath := opts.FindingsStatePath
	if findingPath == "" {
		findingPath = opts.FindingsProgress
	}
	if findingPath == "" {
		return fmt.Errorf("--findings-state is required with --due-recheck")
	}
	if opts.FindingsStatePath != "" && opts.FindingsProgress != "" {
		return fmt.Errorf("cannot combine --findings-state and --findings-progress")
	}
	maxDue := opts.MaxDueItems
	if !opts.SetMaxDueItems && maxDue <= 0 {
		maxDue = 20
	}
	if maxDue < 0 {
		return fmt.Errorf("invalid max-due-items")
	}
	now, err := parseAsOfTime(opts.AsOf, opts.Now)
	if err != nil {
		return err
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	targetByASN := map[uint32]asnMonitorTarget{}
	known := map[uint32]bool{}
	for _, t := range targets {
		known[t.asn] = true
		if _, exists := targetByASN[t.asn]; !exists || t.layer == "CORPORATE" {
			targetByASN[t.asn] = t
		}
	}

	findings, err := loadFindingsProgress(findingPath)
	if err != nil {
		return err
	}
	findingsBefore, err := json.Marshal(findings)
	if err != nil {
		return err
	}

	var research map[string]any
	var researchBefore []byte
	researchPath := opts.ResearchProgress
	if researchPath == "" {
		researchPath = opts.StatePath
	}
	if researchPath != "" {
		research, err = loadResearchProgress(researchPath)
		if err != nil {
			return err
		}
		researchBefore, err = json.Marshal(research)
		if err != nil {
			return err
		}
	}

	prevPath := opts.PreviousReportPath
	if prevPath == "" && researchPath != "" {
		prevPath = filepath.Join(filepath.Dir(researchPath), "asn_audit_prev.json")
	}
	previous := map[uint32]*asnSnapshot{}
	if prevPath != "" {
		if raw, err := os.ReadFile(prevPath); err == nil {
			var doc struct {
				Monitoring struct {
					Rows []asnMonitorRow `json:"monitored_asns"`
				} `json:"monitoring"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || doc.Monitoring.Rows == nil {
				return fmt.Errorf("invalid previous ASN monitoring report")
			}
			for _, row := range doc.Monitoring.Rows {
				if row.Snapshot != nil {
					previous[row.ASN] = row.Snapshot
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	var hard ipset.Space
	hardLoaded := false
	if opts.ReleaseDir != "" {
		hard, err = discoveryinput.ReadDiscoveryBlockFeed(opts.ReleaseDir, dataDir, filepath.Join(opts.ReleaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
		if err != nil {
			return fmt.Errorf("load discovery block feed: %w", err)
		}
		hardLoaded = true
	}
	var effective *ipset.Space
	if hardLoaded {
		effective = &hard
	}
	masks := loadResearchCoverageFrom(opts.ReleaseDir, dataDir, effective)
	layers, err := loadFindingLayers(opts.ReleaseDir, dataDir, masks)
	if err != nil && opts.ReleaseDir != "" {
		return fmt.Errorf("load finding layers: %w", err)
	}
	var findingInputError string
	if err != nil {
		findingInputError = err.Error()
	}

	budgetSec := opts.BudgetSeconds
	if budgetSec <= 0 {
		budgetSec = 10 * 60
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetSec)*time.Second)
	defer cancel()
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	fetch := auditFetcher(ctx, client)

	store := findings["findings"].(map[string]any)
	dueKeys := []string{}
	for key, raw := range store {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if dueFinding(entry, now) {
			dueKeys = append(dueKeys, key)
		}
	}
	sort.Slice(dueKeys, func(i, j int) bool {
		a, b := store[dueKeys[i]].(map[string]any), store[dueKeys[j]].(map[string]any)
		ta, tb := researchTime(a["next_recheck"]), researchTime(b["next_recheck"])
		if !ta.Equal(tb) {
			return ta.Before(tb)
		}
		return dueKeys[i] < dueKeys[j]
	})
	dueTotal := len(dueKeys)
	if len(dueKeys) > maxDue {
		dueKeys = dueKeys[:maxDue]
	}

	rechecked, resolved := 0, 0
	recheckedKeys := []string{}
	for _, key := range dueKeys {
		entry := store[key].(map[string]any)
		if ctx.Err() != nil {
			entry["status"] = "RECHECK_PENDING"
			entry["next_recheck"] = findingISO(now)
			entry["recommended_action"] = "RETRY_AFTER_BUDGET_TIMEOUT"
			break
		}
		ftype := researchText(entry["type"])
		asn, ok := planningASN(entry["asn"])
		if !ok {
			continue
		}
		target := targetByASN[asn]
		if target.asn == 0 {
			target = asnMonitorTarget{asn: asn, layer: "CORPORATE", group: fmt.Sprintf("AS%d", asn), class: "UNKNOWN"}
		}

		var result findingResult
		switch ftype {
		case "GLOBAL_GUARD_OVERLAP":
			if !guards[asn] {
				result = findingResult{
					status:     "RESOLVED",
					sub:        "GLOBAL_GUARD_CLEARED",
					severity:   "INFO",
					action:     "NONE",
					resolution: "ASN is no longer present in Global Guard",
					evidence:   map[string]any{"asn": asn, "type": ftype, "is_global_guard": false},
				}
			} else {
				result = findingResult{
					status:     "POLICY_VIOLATION",
					sub:        "GLOBAL_GUARD_VIOLATION",
					severity:   "HIGH",
					action:     "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
					resolution: "ASN is present in Global Guard",
					days:       1,
					evidence:   map[string]any{"asn": asn, "type": ftype, "is_global_guard": true},
				}
			}
		case "BGP_ANNOUNCEMENTS_DISAPPEARED":
			snap, snapErr := fetchASNSnapshot(fetch, asn)
			prev := previous[asn]
			attempts, _ := researchCounter(entry["attempts"])
			in := BGPOriginInvestigationInput{
				ASN:      asn,
				Attempts: attempts,
			}
			if prev != nil {
				in.PrevHolder = prev.Holder
				in.PrevIPv4 = prev.IPv4
				in.PrevIPv6 = prev.IPv6
			}
			if snapErr != nil || snap == nil {
				in.PrimarySourceStatus = "SOURCE_UNAVAILABLE"
			} else {
				in.PrimarySourceStatus = "AVAILABLE"
				in.CurHolder = snap.Holder
				in.RegistrationCountry = snap.Country
				in.CurIPv4 = snap.IPv4
				in.CurIPv6 = snap.IPv6
				if len(snap.IPv4) == 0 && len(snap.IPv6) == 0 {
					in.RoutingStatus = fetchIndependentRoutingStatus(fetch, asn)
					if prev != nil {
						prevPrefixes := append(append([]string{}, prev.IPv4...), prev.IPv6...)
						if len(prevPrefixes) > 3 {
							prevPrefixes = prevPrefixes[:3]
						}
						if len(prevPrefixes) > 0 {
							in.PrefixOrigins = map[string]PrefixOriginObservation{}
							for _, p := range prevPrefixes {
								in.PrefixOrigins[p] = fetchPrefixOriginObservation(fetch, p)
							}
						}
					}
				}
			}
			inv := InvestigateBGPOriginMigration(in, now)
			if len(inv.NewOriginASNs) > 0 {
				enqueueMigratedOrigins(research, inv.NewOriginASNs, known, guards, fmt.Sprintf("due_recheck:AS%d", asn), now)
			}
			days := 1
			if inv.NextRecheck != "" {
				if nextT := researchTime(inv.NextRecheck); !nextT.IsZero() && nextT.After(now) {
					days = int(nextT.Sub(now).Hours() / 24)
					if days <= 0 {
						days = 1
					}
				}
			}
			ev := map[string]any{
				"asn":                  asn,
				"type":                 ftype,
				"sub_status":           inv.SubStatus,
				"evidence_fingerprint": inv.EvidenceFingerprint,
			}
			if len(inv.MigratedTo) > 0 {
				ev["migrated_to"] = inv.MigratedTo
			}
			if len(inv.NewOriginASNs) > 0 {
				ev["new_origin_asns"] = inv.NewOriginASNs
			}
			result = findingResult{
				status:     inv.Lifecycle,
				sub:        inv.SubStatus,
				severity:   inv.Severity,
				action:     inv.RecommendedAction,
				resolution: inv.Resolution,
				days:       days,
				evidence:   ev,
			}
		default:
			snap, snapErr := fetchASNSnapshot(fetch, asn)
			row := asnMonitorRow{
				ASN:         asn,
				Layer:       target.layer,
				Group:       target.group,
				PolicyClass: target.class,
				Status:      "PASS",
				Snapshot:    snap,
			}
			if snapErr != nil || snap == nil {
				row.Status = "SOURCE_UNAVAILABLE"
				row.Snapshot = nil
			}
			obs := findingObservation{
				row:      row,
				evidence: researchText(entry["evidence"]),
				risk:     researchText(entry["severity"]),
				note:     target.note,
				guard:    guards[asn],
			}
			if obs.risk == "" {
				obs.risk = "MEDIUM"
			}
			result = investigateObservedFinding(ftype, obs, entry, masks, layers)
		}

		applyFindingResult(findings, entry, result, now)
		rechecked++
		recheckedKeys = append(recheckedKeys, key)
		if entry["status"] == "RESOLVED" {
			resolved++
		}
	}

	findingsPersisted, researchPersisted := false, false
	if !opts.DryRun {
		findingsPersisted, err = persistStateIfChanged(findingPath, findings, findingsBefore, now)
		if err != nil {
			return err
		}
		if research != nil {
			researchPersisted, err = persistStateIfChanged(researchPath, research, researchBefore, now)
			if err != nil {
				return err
			}
		}
	}

	report := map[string]any{
		"schema":                       "v42-due-recheck-v1",
		"mode":                         "due_recheck",
		"as_of":                        now.Format(time.DateOnly),
		"generated_at":                 now.Format(time.RFC3339),
		"dry_run":                      opts.DryRun,
		"max_due_items":                maxDue,
		"due_total":                    dueTotal,
		"rechecked":                    rechecked,
		"resolved":                     resolved,
		"rechecked_keys":               recheckedKeys,
		"findings_persisted":           findingsPersisted,
		"research_persisted":           researchPersisted,
		"automatic_admission":          false,
		"production_registry_mutation": false,
		"decision":                     "MANUAL_REVIEW",
	}
	report["corporate_policy_drift"] = corporatePolicyDrift(targets, guards, dataDir, opts.ReleaseDir, research)
	if findingInputError != "" {
		report["findings_input_error"] = findingInputError
	}
	if opts.OutPath != "" {
		if err := writeJSON(opts.OutPath, report); err != nil {
			return err
		}
	}
	if opts.SummaryPath != "" {
		md := fmt.Sprintf("## Daily Due Findings Recheck\n\n- As of: `%s`\n- Dry run: `%t`\n- Due total: `%d`\n- Rechecked: `%d`\n- Resolved: `%d`\n",
			report["as_of"], opts.DryRun, dueTotal, rechecked, resolved)
		if err := appendSummaryMarkdown(opts.SummaryPath, md); err != nil {
			return err
		}
	}
	return nil
}

// =========================================================================
// 2. Review Schedule with Bounded Investigation (geoip-ctl maint review-schedule)
// =========================================================================

// ReviewScheduleOptions configures geoip-ctl maint review-schedule.
type ReviewScheduleOptions struct {
	FixedInputEvidence    string
	FixedInputEvidenceSHA string
	FixedInputDAT         string
	DataDir               string
	StatePath             string
	ResearchStatePath     string
	ReleaseDir            string
	OutPath               string
	SummaryPath           string
	ActionsOutPath        string
	AsOf                  string
	MaxItems              int
	SetMaxItems           bool
	Investigate           bool
	DueOnly               bool
	DryRun                bool
	BudgetSeconds         int
	HTTPClient            *http.Client
	Now                   func() time.Time
}

func loadReviewStateDoc(path string) (map[string]any, error) {
	if path == "" {
		return map[string]any{
			"schema":        "v42-review-state-v1",
			"state_version": 0,
			"entries":       map[string]any{},
		}, nil
	}
	state, err := readJSONMap(path)
	if os.IsNotExist(err) {
		return map[string]any{
			"schema":        "v42-review-state-v1",
			"state_version": 0,
			"entries":       map[string]any{},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	if _, ok := state["entries"].(map[string]any); !ok {
		return nil, fmt.Errorf("review state has no valid entries object")
	}
	if researchText(state["schema"]) == "" {
		state["schema"] = "v42-review-state-v1"
	}
	if state["state_version"] == nil {
		state["state_version"] = 0
	}
	return state, nil
}

func selectDueReviewItemsBounded(items []reviewItem, now time.Time, maxItems int) ([]reviewItem, []map[string]any) {
	selected, deferred := []reviewItem{}, []map[string]any{}
	for _, item := range items {
		prev, _ := item.Investigation.(map[string]any)
		reason := ""
		if item.Status == "UNDATED" {
			reason = "manual_metadata_required"
		} else if item.Status != "OVERDUE" && researchTime(prev["next_recheck_at"]).After(now) {
			reason = "recheck_backoff"
		} else if len(selected) >= maxItems {
			reason = "investigation_budget_reached"
		}
		if reason != "" {
			deferred = append(deferred, map[string]any{"file": item.File, "entry": item.Entry, "reason": reason})
		} else {
			selected = append(selected, item)
		}
	}
	return selected, deferred
}

func checkAddressMatchesDAT(address, expected string, datSpace *ipset.Space) *bool {
	if datSpace == nil || strings.TrimSpace(address) == "" {
		return nil
	}
	raw := strings.TrimSpace(address)
	var p netip.Prefix
	if strings.Contains(raw, "/") {
		parsed, err := bgpindex.ParseStrictPrefix(raw)
		if err != nil {
			return nil
		}
		p = parsed
	} else {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	space, err := ipset.FromPrefixes([]netip.Prefix{p})
	if err != nil {
		return nil
	}
	covered := !space.Intersect(*datSpace).IsEmpty()
	wantDirect := strings.EqualFold(strings.TrimSpace(expected), "DIRECT")
	matches := covered == wantDirect
	return &matches
}

// scopedRetentionHealth distinguishes a transient failure from malformed or
// substituted evidence. Only the former can start an approved HOLD epoch.
func scopedRetentionHealth(ctx context.Context, client *http.Client, scope string) (string, bool) {
	ctxReq, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	endpoint := "https://stat.ripe.net/data/prefix-overview/data.json?" + url.Values{"resource": {scope}}.Encode()
	req, err := http.NewRequestWithContext(ctxReq, http.MethodGet, endpoint, nil)
	if err != nil {
		return "INVALID_EVIDENCE", false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-audit/1.0")
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		var netErr net.Error
		if ctx.Err() == nil && errors.As(err, &netErr) && netErr.Timeout() {
			return "SOURCE_UNAVAILABLE", true
		}
		return "INVALID_EVIDENCE", false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout {
		return "SOURCE_UNAVAILABLE", true
	}
	if resp.StatusCode != http.StatusOK {
		return "INVALID_EVIDENCE", false
	}
	const limit = 4 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return "INVALID_EVIDENCE", false
	}
	doc, err := DecodeStateJSONStrict(raw)
	data, ok := doc["data"].(map[string]any)
	if err != nil || doc["status"] != "ok" || !ok || data["resource"] != scope {
		return "INVALID_EVIDENCE", false
	}
	if _, ok := data["asns"].([]any); !ok {
		return "INVALID_EVIDENCE", false
	}
	return "AVAILABLE", false
}

func gatherReviewProbe(ctx context.Context, client *http.Client, item reviewItem, prev map[string]any, fetch auditJSONFetcher, guards, companyASNs map[uint32]bool, datSpace *ipset.Space) ReviewInvestigationRequest {
	row := item.Row
	req := ReviewInvestigationRequest{
		File:         item.File,
		Entry:        item.Entry,
		DateField:    item.DateField,
		Date:         item.Date,
		AdvisoryOnly: item.AdvisoryOnly,
		Prefix:       firstNonEmpty(row["prefix"], row["cidr"], row["address"]),
		Expected:     row["expected"],
		Probe: ReviewProbeEvidence{
			SourceStatus: "AVAILABLE",
		},
	}
	if asn, ok := planningASN(firstNonEmpty(row["asn"], row["origin_asn"], row["ru_asn"])); ok {
		req.ExpectedASN = asn
		req.Probe.InCompanyRegistry = companyASNs[asn]
		req.Probe.GlobalGuardOverlap = guards[asn]
	}

	switch item.File {
	case "v41-legacy-retention.tsv":
		if prev != nil && prev["status"] == "HISTORICAL_REVIEW_COMPLETED" {
			req.Probe.HistoricalReviewCompleted = true
		}
	case "v41-temporary-release-retention.tsv":
		req.Probe.PreviousHoldState = prev
		// Only a failed lookup made for this exact, canonical /24 is a
		// qualifying transient failure. Publication-wide or advisory health
		// never supplies an individual retention failure.
		req.Probe.SourceStatus = "INVALID_EVIDENCE"
		if p, err := netip.ParsePrefix(req.Prefix); err == nil && p == p.Masked() && p.Addr().Is4() && p.Bits() == 24 && !item.AdvisoryOnly && client != nil {
			req.Probe.SourceStatus, req.Probe.ConfirmedRetentionFailure = scopedRetentionHealth(ctx, client, req.Prefix)
		}
	case "v41-routing-fixtures.tsv":
		req.Probe.RoutingFixtureMatchesDAT = checkAddressMatchesDAT(row["address"], row["expected"], datSpace)
		if req.Probe.RoutingFixtureMatchesDAT == nil {
			req.Probe.SourceStatus = "SOURCE_UNAVAILABLE"
		}
	case "v41-static-overrides.tsv", "v41-reviewed-corporate-byoip.tsv", "v41-regional-admission-exclusions.tsv", "v41-reviewed-ipv6-admission-exclusions.tsv":
		if req.Prefix != "" && fetch != nil {
			obs := fetchPrefixOriginObservation(fetch, req.Prefix)
			req.Probe.SourceStatus = obs.SourceStatus
			req.Probe.ObservedOrigins = obs.Origins
			if len(obs.Origins) > 0 {
				req.Probe.BGPState = "ANNOUNCED"
				for _, o := range obs.Origins {
					if guards[o] {
						req.Probe.GlobalGuardOverlap = true
					}
				}
			}
		}
	case "v41-reviewed-reachable-cdn.tsv", "v41-reviewed-unreachable.tsv":
		if req.Prefix != "" && fetch != nil {
			obs := fetchPrefixOriginObservation(fetch, req.Prefix)
			req.Probe.SourceStatus = obs.SourceStatus
			req.Probe.ObservedOrigins = obs.Origins
			if obs.SourceStatus == "AVAILABLE" {
				if len(obs.Origins) > 0 {
					req.Probe.BGPState = "ANNOUNCED"
				} else {
					req.Probe.BGPState = "NOT_ANNOUNCED"
				}
			}
		}
	case "v42-verified-service-overlay.tsv":
		if req.ExpectedASN > 0 && fetch != nil {
			snap, err := fetchASNSnapshot(fetch, req.ExpectedASN)
			if err != nil || snap == nil {
				req.Probe.SourceStatus = "SOURCE_UNAVAILABLE"
			} else {
				req.Probe.Holder = snap.Holder
				req.Probe.RegistrationCountry = snap.Country
				if snap.Announced {
					req.Probe.BGPState = "ANNOUNCED"
				}
			}
		}
	}
	return req
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func buildReviewProposedAction(item reviewItem, res ReviewInvestigationResult) map[string]any {
	if item.File == "v41-legacy-retention.tsv" {
		return nil
	}
	switch res.Decision {
	case "", "INCONCLUSIVE", "DEFERRED", "HISTORICAL_REVIEW_COMPLETED", "HOLD_ACTIVE":
		return nil
	}
	if res.Status == "SOURCE_UNAVAILABLE" || res.Status == "EVIDENCE_INSUFFICIENT" || res.Status == "REGIONAL_PROBE_REQUIRED" {
		return nil
	}

	orig := map[string]any{}
	prop := map[string]any{}
	for k, v := range item.Row {
		orig[k] = v
		prop[k] = v
	}

	actionType := ""
	switch res.Decision {
	case "RETAIN_AND_RENEW":
		if res.RecommendedNextReview == "" {
			return nil
		}
		if (item.File == "v41-reviewed-reachable-cdn.tsv" || item.File == "v41-reviewed-unreachable.tsv") && res.SafeAction != "RENEW_REVIEW_DATE" {
			return nil
		}
		actionType = "RENEW_REVIEW_DATE"
		prop[item.DateField] = res.RecommendedNextReview
	case "REDUNDANT_OVERRIDE", "REDUNDANT_RETENTION", "REMOVE_STALE":
		actionType = "REMOVE_STALE_RULE"
		prop = map[string]any{}
	default:
		return nil
	}

	var subjectASN any
	if asn, ok := planningASN(firstNonEmpty(item.Row["asn"], item.Row["origin_asn"], item.Row["ru_asn"])); ok {
		subjectASN = asn
	}
	return map[string]any{
		"action_type":                     actionType,
		"source":                          "review_schedule",
		"source_key":                      item.File + ":" + item.Entry,
		"subject_asn":                     subjectASN,
		"target_file":                     item.File,
		"original_record":                 orig,
		"proposed_record":                 prop,
		"evidence_fingerprint":            res.EvidenceFingerprint,
		"evidence_fetched_at":             res.CheckedAt,
		"rules_version":                   planningRules,
		"reason":                          res.Note,
		"requires_fixed_input_comparison": actionType == "REMOVE_STALE_RULE",
		"mandatory_checks":                []string{"build", "publish-preflight"},
		"mandatory_check_results":         map[string]any{},
	}
}

// RunReviewScheduleWithOptions reads the ten dated registries, optionally
// performs bounded due investigations, updates managed review state (unless
// DryRun), and emits structured proposed maintenance actions.
func RunReviewScheduleWithOptions(opts ReviewScheduleOptions) error {
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	now, err := parseAsOfTime(opts.AsOf, opts.Now)
	if err != nil {
		return err
	}
	maxItems := opts.MaxItems
	if !opts.SetMaxItems && maxItems <= 0 {
		maxItems = 25
	}
	if maxItems < 0 {
		return fmt.Errorf("invalid max-items")
	}

	rep, err := buildReviewSchedule(dataDir, opts.StatePath, now)
	if err != nil {
		return err
	}
	rep["due_only"] = opts.DueOnly
	rep["dry_run"] = opts.DryRun
	rep["max_items"] = maxItems

	if opts.Investigate {
		recovery := loadFixedInputRecovery(opts.FixedInputEvidence, opts.FixedInputEvidenceSHA, opts.FixedInputDAT)
		reviewState, err := loadReviewStateDoc(opts.StatePath)
		if err != nil {
			return err
		}
		reviewBefore, err := json.Marshal(reviewState)
		if err != nil {
			return err
		}
		stateEntries := reviewState["entries"].(map[string]any)

		var research map[string]any
		var researchBefore []byte
		if opts.ResearchStatePath != "" {
			research, err = loadResearchProgress(opts.ResearchStatePath)
			if err != nil {
				return err
			}
			researchBefore, err = json.Marshal(research)
			if err != nil {
				return err
			}
		}

		guards := map[uint32]bool{}
		companyASNs := map[uint32]bool{}
		if targets, g, targetErr := readASNMonitorTargets(dataDir); targetErr == nil {
			guards = g
			for _, t := range targets {
				companyASNs[t.asn] = true
			}
		}

		var datSpace *ipset.Space
		if opts.ReleaseDir != "" {
			masks := loadResearchCoverageFrom(opts.ReleaseDir, dataDir, nil)
			datSpace = masks.ru
		}

		budgetSec := opts.BudgetSeconds
		if budgetSec <= 0 {
			budgetSec = 9 * 60
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetSec)*time.Second)
		defer cancel()
		client := opts.HTTPClient
		if client == nil {
			client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
		fetch := auditFetcher(ctx, client)

		dueItems, _ := rep["due_items"].([]reviewItem)
		selected, deferred := selectDueReviewItemsBounded(dueItems, now, maxItems)
		investigations := []map[string]any{}
		proposedActions := []map[string]any{}
		deferredBudget := 0
		for _, d := range deferred {
			if d["reason"] == "investigation_budget_reached" {
				deferredBudget++
			}
		}

		for _, item := range selected {
			if ctx.Err() != nil {
				deferred = append(deferred, map[string]any{"file": item.File, "entry": item.Entry, "reason": "investigation_budget_reached"})
				deferredBudget++
				continue
			}
			entryKey := item.File + ":" + item.Entry
			prev, _ := stateEntries[entryKey].(map[string]any)
			req := gatherReviewProbe(ctx, client, item, prev, fetch, guards, companyASNs, datSpace)
			if item.File == "v41-temporary-release-retention.tsv" && !item.AdvisoryOnly {
				req.Probe.RecoveryEvidence = recovery[req.Prefix]
			}
			res, err := InvestigateReviewEntry(req, now)
			if err != nil {
				return err
			}

			nextRecheckAt := ""
			if res.RecommendedNextReview != "" {
				if t, parseErr := time.Parse(time.DateOnly, res.RecommendedNextReview); parseErr == nil {
					nextRecheckAt = t.UTC().Format(time.RFC3339)
				}
			}
			if nextRecheckAt == "" && (res.Decision == "INCONCLUSIVE" || res.Status == "SOURCE_UNAVAILABLE" || res.Status == "DEFERRED" || res.Status == "REGIONAL_PROBE_REQUIRED") {
				nextRecheckAt = now.Add(24 * time.Hour).Format(time.RFC3339)
			}

			recorded := map[string]any{
				"file":                    res.File,
				"entry":                   res.Entry,
				"date_status":             res.DateStatus,
				"decision":                res.Decision,
				"status":                  res.Status,
				"safe_action":             res.SafeAction,
				"auto_delete":             res.AutoDelete,
				"manual_review":           res.ManualReview,
				"recommended_next_review": res.RecommendedNextReview,
				"next_recheck_at":         nextRecheckAt,
				"note":                    res.Note,
				"checked_at":              res.CheckedAt,
				"rules_version":           res.RulesVersion,
				"evidence_fingerprint":    res.EvidenceFingerprint,
			}
			if len(res.NewOriginASNs) > 0 {
				recorded["new_origin_asns"] = res.NewOriginASNs
				enqueueMigratedOrigins(research, res.NewOriginASNs, companyASNs, guards, "review_schedule:"+entryKey, now)
			}
			if len(res.HoldDiagnostics) > 0 {
				if item.File == "v41-temporary-release-retention.tsv" {
					recorded["prefix"] = req.Prefix
				}
				recorded["hold_diagnostics"] = res.HoldDiagnostics
				for _, hk := range []string{"first_failed_at", "hold_deadline", "hold_failure_state", "hold_recovery", "effective_as_of"} {
					if v, ok := res.HoldDiagnostics[hk]; ok {
						recorded[hk] = v
					}
				}
			}
			history, _ := prev["history"].([]any)
			history = append(history, map[string]any{
				"checked_at":           res.CheckedAt,
				"decision":             res.Decision,
				"status":               res.Status,
				"evidence_fingerprint": res.EvidenceFingerprint,
			})
			if len(history) > 25 {
				history = history[len(history)-25:]
			}
			recorded["history"] = history
			stateEntries[entryKey] = recorded
			investigations = append(investigations, recorded)

			if action := buildReviewProposedAction(item, res); action != nil {
				proposedActions = append(proposedActions, action)
			}
		}

		if counts, ok := rep["counts"].(map[string]int); ok {
			counts["DEFERRED_BUDGET"] = deferredBudget
		}
		rep["investigations"] = investigations
		rep["deferred_queue"] = deferred
		rep["proposed_maintenance_actions"] = proposedActions
		if deferredBudget > 0 {
			rep["investigation_status"] = "PARTIAL_BUDGET"
		} else {
			rep["investigation_status"] = "COMPLETED"
		}

		if !opts.DryRun {
			if _, err := persistStateIfChanged(opts.StatePath, reviewState, reviewBefore, now); err != nil {
				return err
			}
			if research != nil {
				if _, err := persistStateIfChanged(opts.ResearchStatePath, research, researchBefore, now); err != nil {
					return err
				}
			}
		}
		if opts.ActionsOutPath != "" {
			if err := writeJSON(opts.ActionsOutPath, map[string]any{
				"schema":                       "v42-review-proposed-actions-v1",
				"as_of":                        rep["as_of"],
				"generated_at":                 now.Format(time.RFC3339),
				"proposed_maintenance_actions": proposedActions,
			}); err != nil {
				return err
			}
		}
	}

	if opts.OutPath != "" {
		if err := writeJSON(opts.OutPath, rep); err != nil {
			return err
		}
	}
	if opts.SummaryPath != "" {
		invCount := 0
		if inv, ok := rep["investigations"].([]map[string]any); ok {
			invCount = len(inv)
		}
		actCount := 0
		if acts, ok := rep["proposed_maintenance_actions"].([]map[string]any); ok {
			actCount = len(acts)
		}
		md := fmt.Sprintf("## v42 Review Schedule\n\n- As of: `%s`\n- Due items: `%d`\n- Investigated: `%d`\n- Proposed actions: `%d`\n- Status: `%s` (`%s`)\n",
			rep["as_of"], rep["due_count"], invCount, actCount, rep["status"], rep["investigation_status"])
		if err := appendSummaryMarkdown(opts.SummaryPath, md); err != nil {
			return err
		}
	}
	return nil
}

// =========================================================================
// 3. Maintenance Actions Planning (geoip-ctl maint actions from-reports)
// =========================================================================

// MaintenanceActionsOptions configures geoip-ctl maint actions from-reports.
type MaintenanceActionsOptions struct {
	StatePath         string
	FindingsStatePath string
	ASNAuditPath      string
	TelegramCIDRPath  string
	ReviewPath        string
	DataDir           string
	CompanyTXTPath    string
	BaseSHA           string
	MaxActions        int
	SetMaxActions     bool
	AsOf              string
	DryRun            bool
	OutPath           string
	Now               func() time.Time
}

func loadMaintenanceActionsState(path string) (map[string]any, error) {
	defaultState := func() map[string]any {
		return map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"rules_version": planningRules,
			"state_version": 0,
			"batches":       map[string]any{},
			"actions":       map[string]any{},
		}
	}
	if path == "" {
		return defaultState(), nil
	}
	state, err := readJSONMap(path)
	if os.IsNotExist(err) {
		return defaultState(), nil
	}
	if err != nil {
		return nil, err
	}
	if state["schema"] != "v42-maintenance-actions-v1" {
		return nil, fmt.Errorf("invalid maintenance actions state schema %v", state["schema"])
	}
	if _, ok := state["batches"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid maintenance actions state: missing batches object")
	}
	if _, ok := state["actions"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid maintenance actions state: missing actions object")
	}
	if state["state_version"] == nil {
		state["state_version"] = 0
	}
	return state, nil
}

// RunMaintenanceActionsFromReportsWithOptions collects candidate actions from
// findings state and review/audit reports, validates policy & invariants
// (strictly forbidding ADD_ASN), resolves conflicts, computes in-memory diffs
// without mutating production registries, updates managed maintenance state
// (unless DryRun), and writes maintenance_plan.json.
func RunMaintenanceActionsFromReportsWithOptions(opts MaintenanceActionsOptions) error {
	now, err := parseAsOfTime(opts.AsOf, opts.Now)
	if err != nil {
		return err
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	companyTXTPath := opts.CompanyTXTPath
	if companyTXTPath == "" {
		companyTXTPath = companyTXTPlanFile
	}
	maxActions := opts.MaxActions
	if !opts.SetMaxActions && maxActions <= 0 {
		maxActions = 25
	}
	if maxActions < 0 {
		return fmt.Errorf("invalid max-actions")
	}
	if maxActions > 25 {
		maxActions = 25
	}

	mState, err := loadMaintenanceActionsState(opts.StatePath)
	if err != nil {
		return err
	}
	mStateBefore, err := json.Marshal(mState)
	if err != nil {
		return err
	}

	_, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}

	rawActions := []map[string]any{}
	if opts.ReviewPath != "" {
		if rep, err := readJSONMap(opts.ReviewPath); err == nil {
			if rawList, ok := rep["proposed_maintenance_actions"]; ok && rawList != nil {
				decoded, decErr := planningDecode[[]map[string]any](rawList)
				if decErr != nil {
					return fmt.Errorf("invalid proposed_maintenance_actions in review report: %w", decErr)
				}
				rawActions = append(rawActions, decoded...)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read review report: %w", err)
		}
	}
	if opts.ASNAuditPath != "" {
		if rep, err := readJSONMap(opts.ASNAuditPath); err == nil {
			if rawList, ok := rep["proposed_maintenance_actions"]; ok && rawList != nil {
				decoded, decErr := planningDecode[[]map[string]any](rawList)
				if decErr != nil {
					return fmt.Errorf("invalid proposed_maintenance_actions in asn audit report: %w", decErr)
				}
				rawActions = append(rawActions, decoded...)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read asn audit report: %w", err)
		}
	}
	// Telegram sync actions can only be created from the dedicated audit.
	for _, a := range rawActions {
		if a["action_type"] == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
			return fmt.Errorf("Telegram sync requires the dedicated audit report")
		}
	}
	telegramAuditStatus := ""
	if opts.TelegramCIDRPath != "" {
		rep, readErr := readJSONMap(opts.TelegramCIDRPath)
		if readErr != nil {
			telegramAuditStatus = "REPORT_UNAVAILABLE"
		} else {
			telegramAuditStatus = researchText(rep["status"])
			report, decodeErr := planningDecode[telegramCIDRReport](rep)
			if decodeErr != nil {
				telegramAuditStatus = "INVALID_REPORT"
			} else if report.Status == "DRIFT" {
				content, readErr := os.ReadFile(filepath.Join(dataDir, telegramPlanFile))
				if readErr != nil {
					return readErr
				}
				local, localErr := telegramLocalCIDRs(string(content))
				if localErr != nil {
					return localErr
				}
				action, actionErr := telegramSyncAction(report, local, now)
				if actionErr != nil {
					telegramAuditStatus = "INVALID_REPORT"
				} else if action != nil {
					rawActions = append(rawActions, action)
				}
			}
		}
	}

	filesToLoad := map[string]bool{companyPlanFile: true, policyPlanFile: true, overlayPlanFile: true}
	for _, a := range rawActions {
		if target := researchText(a["target_file"]); planningRowKeys[target] != "" {
			filesToLoad[target] = true
		}
	}
	registries := map[string]map[string]map[string]any{}
	for _, a := range rawActions {
		if a["action_type"] == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
			content, err := os.ReadFile(filepath.Join(dataDir, telegramPlanFile))
			if err != nil {
				return err
			}
			cidrs, err := telegramLocalCIDRs(string(content))
			if err != nil {
				return err
			}
			registries[telegramPlanFile] = map[string]map[string]any{"official": {"cidrs": cidrs}}
		}
	}
	for _, target := range sortedKeys(filesToLoad) {
		rows, rErr := planningRows(dataDir, target)
		if rErr != nil {
			if os.IsNotExist(rErr) && target != companyPlanFile && target != policyPlanFile && target != overlayPlanFile {
				continue
			}
			return rErr
		}
		registries[target] = rows
	}

	if opts.FindingsStatePath != "" {
		if _, statErr := os.Stat(opts.FindingsStatePath); statErr == nil {
			fState, fErr := loadFindingsProgress(opts.FindingsStatePath)
			if fErr != nil {
				return fErr
			}
			rawActions = append(rawActions, findingsPlanningActions(fState, registries)...)
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}

	reviewPlan := planMaintenanceReview(rawActions, registries, guards, []string{}, now)
	selected, _ := reviewPlan["selected_actions"].([]map[string]any)
	blocked, _ := reviewPlan["blocked_actions"].([]map[string]any)
	deferred, _ := reviewPlan["deferred"].([]map[string]any)
	conflicts, _ := reviewPlan["conflicts"].([]string)
	conflictDetails, _ := reviewPlan["conflict_details"].([]map[string]any)

	if len(selected) > maxActions {
		overflow := selected[maxActions:]
		selected = selected[:maxActions]
		for _, a := range overflow {
			a["execution_status"] = "DEFERRED"
			deferred = append(deferred, a)
		}
	}

	// Compute in-memory updated contents without mutating production registries on disk.
	byFile := map[string][]map[string]any{}
	for _, a := range selected {
		target := researchText(a["target_file"])
		byFile[target] = append(byFile[target], a)
	}
	updatedContents := map[string]string{}
	touchedFiles := []string{}
	for _, target := range sortedKeys(mapFromSliceKeys(byFile)) {
		origBytes, err := os.ReadFile(filepath.Join(dataDir, target))
		if err != nil {
			return err
		}
		origText := string(origBytes)
		var updatedText string
		if target == telegramPlanFile {
			updatedText, err = telegramSyncContents(origText, byFile[target], now)
		} else {
			updatedText, err = applyPlanningActions(target, origText, byFile[target])
		}
		if err != nil {
			return err
		}
		if updatedText != origText {
			updatedContents[target] = updatedText
			touchedFiles = append(touchedFiles, ".github/data/"+target)
		}
	}
	if updatedCompany, ok := updatedContents[companyPlanFile]; ok {
		if origTXT, err := os.ReadFile(companyTXTPath); err == nil && string(origTXT) != updatedCompany {
			updatedContents[companyTXTPlanFile] = updatedCompany
			touchedFiles = append(touchedFiles, companyTXTPlanFile)
		}
	}
	sort.Strings(touchedFiles)

	hasChanges := len(touchedFiles) > 0
	batchFP := ""
	batchID := ""
	if hasChanges {
		batchFP = maintenanceBatchFingerprint(selected)
		batchID = fmt.Sprintf("mnt-%s-%s", now.UTC().Format("20060102T150405Z"), batchFP[:12])
	}

	selectedIDs := make([]string, 0, len(selected))
	for _, a := range selected {
		selectedIDs = append(selectedIDs, researchText(a["action_id"]))
	}

	// Update managed maintenance state (planning ledger only; no active PR batch lock yet).
	actionsStore := mState["actions"].(map[string]any)
	nowISO := findingISO(now)
	for _, group := range []struct {
		items  []map[string]any
		status string
	}{
		{selected, "PLANNED_ADVISORY"},
		{blocked, ""},
		{deferred, "DEFERRED"},
	} {
		for _, a := range group.items {
			id := researchText(a["action_id"])
			if id == "" {
				continue
			}
			st := group.status
			if st == "" {
				st = researchText(a["execution_status"])
			}
			actionsStore[id] = map[string]any{
				"action_id":            id,
				"action_type":          researchText(a["action_type"]),
				"target_file":          researchText(a["target_file"]),
				"source":               researchText(a["source"]),
				"source_key":           researchText(a["source_key"]),
				"status":               st,
				"rejection_reason":     researchText(a["rejection_reason"]),
				"evidence_fingerprint": researchText(a["evidence_fingerprint"]),
				"updated_at":           nowISO,
			}
		}
	}
	if len(selected) > 0 || len(blocked) > 0 || len(deferred) > 0 {
		mState["last_plan_has_changes"] = hasChanges
		mState["last_plan_batch_id"] = batchID
		mState["last_planned_at"] = nowISO
	}
	if !opts.DryRun {
		if _, err := persistStateIfChanged(opts.StatePath, mState, mStateBefore, now); err != nil {
			return err
		}
	}

	plan := map[string]any{
		"schema":               "v42-maintenance-plan-v1",
		"generated_at":         now.Format(time.RFC3339),
		"as_of":                now.Format(time.DateOnly),
		"dry_run":              opts.DryRun,
		"rules_version":        planningRules,
		"base_sha":             opts.BaseSHA,
		"state_path":           opts.StatePath,
		"findings_state_path":  opts.FindingsStatePath,
		"asn_audit_path":       opts.ASNAuditPath,
		"review_path":          opts.ReviewPath,
		"has_changes":          hasChanges,
		"batch_id":             batchID,
		"evidence_fingerprint": batchFP,
		"touched_files":        touchedFiles,
		"selected_action_ids":  selectedIDs,
		"selected_actions":     selected,
		"actions":              selected,
		"blocked_actions":      blocked,
		"blocked_count":        len(blocked),
		"deferred":             deferred,
		"conflicts":            conflicts,
		"conflict_details":     conflictDetails,
		"updated_contents":     updatedContents,
		"automatic_admission":  false,
	}
	if opts.TelegramCIDRPath != "" {
		plan["telegram_cidr_audit_status"] = telegramAuditStatus
	}
	return writeJSON(opts.OutPath, plan)
}

func mapFromSliceKeys(m map[string][]map[string]any) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
