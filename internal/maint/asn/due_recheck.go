package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

func RunASNDueRecheck(opts ASNAuditOptions) error { return runASNDueRecheck(opts) }

func parseAsOfTime(raw string, nowFn func() time.Time) (time.Time, error) {
	return maintstate.ParseAsOfTime(raw, nowFn)
}

func appendSummaryMarkdown(path, markdown string) error {
	if path == "" || markdown == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(markdown)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func persistStateIfChanged(path string, state map[string]any, before []byte, now time.Time) (bool, error) {
	writer := func(path string, state map[string]any) error {
		if filepath.Base(path) == "v42-asn-research-state.json" {
			return writeResearchState(path, state)
		}
		return writeJSON(path, state)
	}
	return maintstate.PersistStateIfChanged(path, state, before, now, writer)
}

func planningASN(value any) (uint32, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(fmt.Sprint(value)), "AS"), 10, 32)
	return uint32(n), err == nil && n > 0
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
		case "MOAS_OR_ORIGIN_CHANGE":
			result = recheckMOAS(target, entry, corporateGroups(targets), guards, fetch)
		case "GLOBAL_GUARD_OVERLAP":
			if !known[asn] {
				result = findingResult{
					status:     "RESOLVED",
					sub:        "REMOVED_FROM_COMPANY_REGISTRY",
					severity:   "INFO",
					action:     "NONE",
					resolution: "ASN is no longer present in company registry",
					evidence:   map[string]any{"asn": asn, "type": ftype, "in_company_registry": false, "is_global_guard": guards[asn]},
				}
			} else if !guards[asn] {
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
						// Sample disappeared prefixes across both IPv4 and IPv6 so
						// IPv4 prefixes do not starve IPv6 origin-migration checks.
						prevV4 := prev.IPv4[:min(len(prev.IPv4), 2)]
						prevV6 := prev.IPv6[:min(len(prev.IPv6), 2)]
						prevPrefixes := append(append([]string{}, prevV4...), prevV6...)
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
				"unannounced_days":     findingUnannouncedDays(entry, now),
			}
			if in.RoutingStatus != nil {
				ev["independent_routing"] = map[string]any{
					"source_status":    in.RoutingStatus.SourceStatus,
					"active":           in.RoutingStatus.Active,
					"v4_prefixes":      in.RoutingStatus.V4Prefixes,
					"v6_prefixes":      in.RoutingStatus.V6Prefixes,
					"ris_peers_seeing": in.RoutingStatus.RISPeersSeeing,
				}
			}
			if in.PrevHolder != "" {
				ev["prev_holder"] = in.PrevHolder
			}
			if in.CurHolder != "" {
				ev["cur_holder"] = in.CurHolder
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
			prevHolder := ""
			if prevSnap := previous[asn]; prevSnap != nil {
				prevHolder = prevSnap.Holder
			}
			obs := findingObservation{
				row:        row,
				evidence:   researchText(entry["evidence"]),
				risk:       researchText(entry["severity"]),
				note:       target.note,
				guard:      guards[asn],
				prevHolder: prevHolder,
				now:        now,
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
