package maint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/cleanup"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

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
		for _, af := range []string{"v4", "v6"} {
			if fam, ok := vis[af].(map[string]any); ok {
				if n, ok := auditInt(fam["ris_peers_seeing"]); ok && int(n) > out.RISPeersSeeing {
					out.RISPeersSeeing = int(n)
				}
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
	return maintasn.RunASNDueRecheck(opts)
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
	FindingsStatePath     string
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
	EnableRUReachability  bool
	NativeTunnelEnabled   bool
	RUProbeMaxTargets     int
	ReachabilityRunner    *reachability.Runner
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
	case "v41-static-overrides.tsv", "v41-reviewed-corporate-byoip.tsv", "v41-regional-admission-exclusions.tsv", "v41-reviewed-ipv6-admission-exclusions.tsv", "v41-reviewed-operator-prefixes.tsv":
		if req.Prefix != "" && fetch != nil {
			obs := fetchPrefixOriginObservation(fetch, req.Prefix)
			req.Probe.SourceStatus = obs.SourceStatus
			req.Probe.ObservedOrigins = obs.Origins
			if obs.SourceStatus == "AVAILABLE" && len(obs.Origins) == 0 {
				if p, err := netip.ParsePrefix(req.Prefix); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
					ms := maintasn.FetchIPv6MoreSpecifics(fetch, p, req.ExpectedASN, guards)
					if ms.SourceStatus == "AVAILABLE" && len(ms.MoreSpecifics) > 0 {
						originSet := map[uint32]bool{}
						for _, route := range ms.MoreSpecifics {
							originSet[route.OriginASN] = true
						}
						origins := make([]uint32, 0, len(originSet))
						for asn := range originSet {
							origins = append(origins, asn)
						}
						req.Probe.ObservedOrigins = normalizeSortedOrigins(origins)
					}
				}
			}
			if len(req.Probe.ObservedOrigins) > 0 {
				req.Probe.BGPState = "ANNOUNCED"
				for _, o := range req.Probe.ObservedOrigins {
					if guards[o] {
						req.Probe.GlobalGuardOverlap = true
					}
				}
			}
		}
	case "v41-reviewed-reachable-cdn.tsv", "v41-reviewed-unreachable.tsv":
		req.Probe.PreviousHoldState = prev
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
	switch res.Decision {
	case "", "INCONCLUSIVE", "DEFERRED", "HOLD_ACTIVE":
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

		var findingsState map[string]any
		if opts.FindingsStatePath != "" {
			findingsState, err = loadFindingsProgress(opts.FindingsStatePath)
			if err != nil {
				return err
			}
		}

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

		reachabilityByKey := map[string]reachability.TargetAssessment{}
		if opts.EnableRUReachability || nativeRUVPNEnabled(opts.NativeTunnelEnabled) || opts.ReachabilityRunner != nil {
			var probeTargets []reachability.Target
			for _, item := range selected {
				entryKey := item.File + ":" + item.Entry
				prev, _ := stateEntries[entryKey].(map[string]any)
				if target, ok := buildReviewReachabilityTarget(item, prev, now); ok {
					probeTargets = append(probeTargets, target)
				}
			}
			probeTargets = append(probeTargets, QueueRUReachabilityFromMaintenanceState(findingsState, research, now)...)
			if len(probeTargets) > 0 {
				runner := opts.ReachabilityRunner
				if runner == nil {
					runner = newRUReachabilityRunner(client, opts.RUProbeMaxTargets, opts.ReleaseDir, opts.NativeTunnelEnabled)
				} else if opts.RUProbeMaxTargets > 0 && runner.Budget <= 0 {
					runner.Budget = opts.RUProbeMaxTargets
				}
				if runner.Now == nil {
					runner.Now = func() time.Time { return now }
				}
				reachReport := EvaluateDisputedRoutesReachability(ctx, runner, probeTargets)
				rep["ru_reachability"] = reachReport
				for _, a := range reachReport.Assessments {
					reachabilityByKey[a.Target.ID] = a
				}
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
			if assessment, ok := reachabilityByKey[entryKey]; ok {
				copyAssessment := assessment
				req.Probe.Reachability = &copyAssessment
			}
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
			if req.Prefix != "" {
				recorded["prefix"] = req.Prefix
			}
			if req.Probe.SourceStatus != "" {
				recorded["source_status"] = req.Probe.SourceStatus
			}
			if req.Probe.BGPState != "" {
				recorded["bgp_state"] = req.Probe.BGPState
			}
			if len(req.Probe.ObservedOrigins) > 0 {
				recorded["observed_origins"] = req.Probe.ObservedOrigins
			}
			if req.Probe.RegistrationCountry != "" {
				recorded["registration_country"] = req.Probe.RegistrationCountry
			}
			if req.Probe.InCompanyRegistry {
				recorded["in_company_registry"] = true
			}
			if req.Probe.FixedInputWithoutOverrideCovered != nil {
				recorded["fixed_input_without_override_covered"] = *req.Probe.FixedInputWithoutOverrideCovered
			}
			if req.Probe.BGPLossResilient != nil {
				recorded["bgp_loss_resilient"] = *req.Probe.BGPLossResilient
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
	StatePath              string
	FindingsStatePath      string
	ResearchStatePath      string
	ReleaseDir             string
	ASNAuditPath           string
	TelegramCIDRPath       string
	ReviewPath             string
	ReviewDatesPath        string
	RUBlockedFPPath        string
	RegressionFixturesPath string
	GroundTruthPanelPath   string
	CleanupCandidates      []cleanup.Candidate
	CleanupCoverage        *cleanup.CoverageSnapshot
	DataDir                string
	CompanyTXTPath         string
	BaseSHA                string
	MaxActions             int
	SetMaxActions          bool
	AsOf                   string
	DryRun                 bool
	OutPath                string
	Now                    func() time.Time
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

func linkRoutingReviewEvidence(actions []map[string]any) {
	for _, action := range actions {
		if action["source"] != "findings" || (action["action_type"] != "RECLASSIFY_POLICY_CLASS" && action["action_type"] != "REMOVE_STALE_RULE") {
			continue
		}
		subject, ok := planningASN(action["subject_asn"])
		if !ok {
			continue
		}
		contexts := []map[string]any{}
		for _, candidate := range actions {
			if candidate["source"] != "dns_bgp_research" {
				continue
			}
			origin, ok := planningASN(candidate["subject_asn"])
			if !ok || origin != subject {
				continue
			}
			if observation, ok := candidate["routing_observation"].(map[string]any); ok {
				contexts = append(contexts, observation)
			}
		}
		if len(contexts) > 0 {
			action["routing_observations"] = contexts
		}
	}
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

	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}

	rawActions := []map[string]any{}
	routingResearchStatus := "NOT_REQUESTED"
	if opts.ResearchStatePath != "" {
		if _, statErr := os.Stat(opts.ResearchStatePath); statErr == nil {
			research, loadErr := loadResearchProgress(opts.ResearchStatePath)
			if loadErr != nil {
				return loadErr
			}
			known := map[uint32]bool{}
			for _, target := range targets {
				known[target.asn] = true
			}
			if opts.ReleaseDir == "" {
				routingResearchStatus = "RELEASE_UNAVAILABLE"
			} else if categories, manifest, releaseErr := loadAuditDATSpaces(opts.ReleaseDir); releaseErr != nil {
				routingResearchStatus = "RELEASE_UNAVAILABLE"
			} else {
				ru := categories["RU"]
				rawActions = append(rawActions, routingResearchActions(research, known, guards, &ru, manifest.Assets["geoip_RU.dat"].SHA256, now)...)
				routingResearchStatus = "CHECKED"
			}
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}
	var loadedReviewReport map[string]any
	if opts.ReviewPath != "" {
		if rep, err := readJSONMap(opts.ReviewPath); err == nil {
			loadedReviewReport = rep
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

	filesToLoad := map[string]bool{
		companyPlanFile:                              true,
		policyPlanFile:                               true,
		overlayPlanFile:                              true,
		"v41-static-overrides.tsv":                   true,
		"v41-regional-admission-exclusions.tsv":      true,
		"v41-reviewed-ipv6-admission-exclusions.tsv": true,
		"v41-reviewed-unreachable.tsv":               true,
	}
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

	var loadedFindingsState map[string]any
	if opts.FindingsStatePath != "" {
		if _, statErr := os.Stat(opts.FindingsStatePath); statErr == nil {
			fState, fErr := loadFindingsProgress(opts.FindingsStatePath)
			if fErr != nil {
				return fErr
			}
			loadedFindingsState = fState
			rawActions = append(rawActions, findingsPlanningActions(fState, registries)...)
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}

	companyASNs := map[uint32]bool{}
	for _, target := range targets {
		companyASNs[target.asn] = true
	}

	cleanupPlan, cleanupErr := EvaluateMaintenanceStalenessWithInputs(StalenessInputs{
		DataDir:         dataDir,
		FindingsState:   loadedFindingsState,
		Registries:      registries,
		CompanyASNs:     companyASNs,
		GlobalGuards:    guards,
		ReviewReport:    loadedReviewReport,
		ReviewDatesPath: opts.ReviewDatesPath,
		RUBlockedFPPath: opts.RUBlockedFPPath,
		ExtraCandidates: opts.CleanupCandidates,
		Coverage:        opts.CleanupCoverage,
	}, now)
	if cleanupErr != nil {
		return cleanupErr
	}
	if cleanupPlan.Approved && len(cleanupPlan.ProposedActions) > 0 {
		for _, a := range cleanupPlan.ProposedActions {
			if target := researchText(a["target_file"]); planningRowKeys[target] != "" {
				if _, loaded := registries[target]; !loaded {
					rows, rErr := planningRows(dataDir, target)
					if rErr != nil && !os.IsNotExist(rErr) {
						return rErr
					}
					if rErr == nil {
						registries[target] = rows
					}
				}
			}
		}
		rawActions = append(rawActions, cleanupPlan.ProposedActions...)
	}
	recordOwnerReviewQueue(mState, cleanupPlan.OwnerReviews, now)

	// Existing confirmed findings retain their established planner actions. Add
	// the separately validated address-level context without creating another
	// registry edit or replacing any existing finding evidence.
	linkRoutingReviewEvidence(rawActions)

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

	// Verify real coverage invariants against the planned before/after registry
	// state whenever the caller did not supply an explicit CoverageSnapshot override.
	if opts.CleanupCoverage == nil {
		plannedSnap, snapErr := buildPlannedCoverageSnapshot(dataDir, opts.ReleaseDir, selected, updatedContents, cleanupPlan)
		if snapErr != nil {
			return fmt.Errorf("build planned coverage snapshot: %w", snapErr)
		}
		inv := cleanup.VerifyCleanupInvariants(plannedSnap)
		cleanupPlan.Invariants = &inv
		if !inv.Passed {
			cleanupPlan.Approved = false
			cleanupPlan.BlockedReason = strings.Join(inv.Violations, "; ")
			cleanupPlan.ProposedActions = []map[string]any{}
			for _, a := range selected {
				a["execution_status"] = "REJECTED_INVARIANT"
				a["rejection_reason"] = "cleanup_invariant_violation:" + cleanupPlan.BlockedReason
				blocked = append(blocked, a)
			}
			selected = []map[string]any{}
			updatedContents = map[string]string{}
			touchedFiles = []string{}
		}
	}

	var regUpdated map[string]string
	var regTouched []string
	var regFixturesSummary map[string]any
	if opts.RegressionFixturesPath != "" {
		rawReg, rErr := os.ReadFile(opts.RegressionFixturesPath)
		if rErr != nil {
			if !os.IsNotExist(rErr) {
				return fmt.Errorf("read regression fixtures plan: %w", rErr)
			}
			regFixturesSummary = map[string]any{
				"plan_path":          opts.RegressionFixturesPath,
				"candidate_count":    0,
				"applied_candidates": 0,
				"touched_files":      []string{},
				"has_changes":        false,
			}
		} else {
			var regPlan RegressionFixturePlan
			if err := json.Unmarshal(rawReg, &regPlan); err != nil {
				return fmt.Errorf("parse regression fixtures plan: %w", err)
			}
			if regPlan.Schema != "v42-regression-fixture-plan-v1" {
				return fmt.Errorf("invalid regression fixture plan schema %q", regPlan.Schema)
			}
			gtPath := opts.GroundTruthPanelPath
			if gtPath == "" {
				if filepath.Base(filepath.Clean(dataDir)) == "data" {
					gtPath = filepath.Join(filepath.Dir(filepath.Clean(dataDir)), "eval", "v42-ground-truth-panel.tsv")
				} else {
					gtPath = ".github/eval/v42-ground-truth-panel.tsv"
				}
			}
			minConf := regPlan.MinConfirmations
			if minConf < defaultRegressionMinConfirmations {
				minConf = defaultRegressionMinConfirmations
			}
			var appliedCount int
			regUpdated, regTouched, appliedCount, err = RenderRegressionFixtureUpdates(&regPlan, RegressionFixtureOptions{
				MinConfirmations:     minConf,
				AsOf:                 now,
				RoutingFixturesPath:  filepath.Join(dataDir, "v41-routing-fixtures.tsv"),
				GroundTruthPanelPath: gtPath,
				ControlDomainsPath:   filepath.Join(dataDir, "v42-dns-audit-domains.tsv"),
				TelegramFeedPath:     filepath.Join(dataDir, telegramPlanFile),
			}, updatedContents)
			if err != nil {
				return fmt.Errorf("render regression fixture updates: %w", err)
			}
			if len(regUpdated) > 0 {
				touchedSet := map[string]bool{}
				for _, f := range touchedFiles {
					touchedSet[f] = true
				}
				for name, content := range regUpdated {
					updatedContents[name] = content
				}
				for _, f := range regTouched {
					if !touchedSet[f] {
						touchedSet[f] = true
						touchedFiles = append(touchedFiles, f)
					}
				}
				sort.Strings(touchedFiles)
			}
			if regTouched == nil {
				regTouched = []string{}
			}
			regFixturesSummary = map[string]any{
				"schema":             regPlan.Schema,
				"plan_path":          opts.RegressionFixturesPath,
				"candidate_count":    len(regPlan.Candidates),
				"applied_candidates": appliedCount,
				"touched_files":      regTouched,
				"has_changes":        len(regUpdated) > 0,
			}
		}
	}

	hasChanges := len(touchedFiles) > 0
	batchFP := ""
	batchID := ""
	if hasChanges {
		if len(regUpdated) == 0 {
			batchFP = maintenanceBatchFingerprint(selected)
		} else {
			h := sha256.New()
			h.Write([]byte(maintenanceBatchFingerprint(selected)))
			for _, name := range sortedKeys(mapFromStringKeys(regUpdated)) {
				h.Write([]byte("\x00"))
				h.Write([]byte(name))
				h.Write([]byte("\x00"))
				h.Write([]byte(regUpdated[name]))
			}
			batchFP = hex.EncodeToString(h.Sum(nil))
		}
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
	if len(selected) > 0 || len(blocked) > 0 || len(deferred) > 0 || len(regUpdated) > 0 {
		mState["last_plan_has_changes"] = hasChanges
		mState["last_plan_batch_id"] = batchID
		mState["last_planned_at"] = nowISO
	}
	if !opts.DryRun {
		persisted, err := persistStateIfChanged(opts.StatePath, mState, mStateBefore, now)
		if err != nil {
			return err
		}
		if !persisted && opts.StatePath != "" {
			if _, err := os.Stat(opts.StatePath); os.IsNotExist(err) {
				if err := writeJSON(opts.StatePath, mState); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
	}

	plan := map[string]any{
		"schema":                  "v42-maintenance-plan-v1",
		"generated_at":            now.Format(time.RFC3339),
		"as_of":                   now.Format(time.DateOnly),
		"dry_run":                 opts.DryRun,
		"rules_version":           planningRules,
		"base_sha":                opts.BaseSHA,
		"state_path":              opts.StatePath,
		"findings_state_path":     opts.FindingsStatePath,
		"research_state_path":     opts.ResearchStatePath,
		"routing_research_status": routingResearchStatus,
		"asn_audit_path":          opts.ASNAuditPath,
		"review_path":             opts.ReviewPath,
		"has_changes":             hasChanges,
		"batch_id":                batchID,
		"evidence_fingerprint":    batchFP,
		"touched_files":           touchedFiles,
		"selected_action_ids":     selectedIDs,
		"selected_actions":        selected,
		"actions":                 selected,
		"blocked_actions":         blocked,
		"blocked_count":           len(blocked),
		"deferred":                deferred,
		"conflicts":               conflicts,
		"conflict_details":        conflictDetails,
		"updated_contents":        updatedContents,
		"staleness_cleanup":       cleanupPlan,
		"owner_review_queue":      cleanupPlan.OwnerReviews,
		"automatic_admission":     false,
	}
	if opts.TelegramCIDRPath != "" {
		plan["telegram_cidr_audit_status"] = telegramAuditStatus
	}
	if regFixturesSummary != nil {
		plan["regression_fixtures"] = regFixturesSummary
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
