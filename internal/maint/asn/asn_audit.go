package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type asnMonitorTarget struct {
	asn                 uint32
	layer, group, class string
	country             string
	entity, evidence    string
	note                string
	excluded            map[string]bool
}

type asnSnapshot struct {
	ASN       uint32   `json:"asn"`
	Holder    string   `json:"holder"`
	Country   string   `json:"country"`
	Announced bool     `json:"announced"`
	IPv4      []string `json:"ipv4_prefixes"`
	IPv6      []string `json:"ipv6_prefixes"`
	Sources   []string `json:"sources"`
}

type asnMonitorRow struct {
	ASN         uint32              `json:"asn"`
	Layer       string              `json:"layer"`
	Group       string              `json:"group"`
	PolicyClass string              `json:"policy_class"`
	Status      string              `json:"status"`
	Findings    []map[string]string `json:"findings"`
	Snapshot    *asnSnapshot        `json:"snapshot"`
	Delta       map[string]string   `json:"observed_address_delta,omitempty"`
	MOASChecked map[string]bool     `json:"moas_checked_prefixes,omitempty"`
}

func readASNMonitorTargets(dataDir string) ([]asnMonitorTarget, map[uint32]bool, error) {
	guardPath := filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv")
	if _, err := os.Stat(guardPath); err != nil {
		return nil, nil, err
	}
	guards, err := replay.LoadGlobalGuardASNs(guardPath)
	if err != nil {
		return nil, nil, err
	}
	// Audit an overlap instead of admitting it: never pass this inventory to a writer.
	registry, err := replay.ReadCompanyASNRegistry(filepath.Join(dataDir, "geoip_RU_company_asns.tsv"), nil, 1)
	if err != nil {
		return nil, nil, err
	}
	policy, err := replay.ReadCompanyASNPolicy(filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"), registry, nil)
	if err != nil {
		return nil, nil, err
	}
	var targets []asnMonitorTarget
	for asn, row := range registry {
		targets = append(targets, asnMonitorTarget{asn: asn, layer: "CORPORATE", group: row.Group, class: policy[asn].Class, note: policy[asn].Note, entity: row.Entity, evidence: row.Evidence})
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "v42-verified-service-overlay.tsv"))
	if err != nil {
		return nil, nil, err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if lines[0] != "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes" {
		return nil, nil, fmt.Errorf("invalid overlay registry header")
	}
	seen := map[uint32]bool{}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 7 || fields[1] == "" || fields[2] == "" {
			return nil, nil, fmt.Errorf("invalid overlay registry row")
		}
		asn, err := bgpindex.ParseASNToken(fields[0])
		if err != nil || seen[asn] {
			return nil, nil, fmt.Errorf("invalid or duplicate overlay ASN")
		}
		seen[asn] = true
		target := asnMonitorTarget{asn: asn, layer: "VERIFIED_SERVICE_OVERLAY", group: fields[1], class: "SERVICE_OVERLAY", country: fields[2], excluded: map[string]bool{}}
		if fields[6] != "-" {
			for _, raw := range strings.Split(fields[6], ",") {
				p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(raw))
				if err != nil || p.Bits() == 0 {
					return nil, nil, fmt.Errorf("invalid overlay exclusion")
				}
				target.excluded[p.String()] = true
			}
		}
		targets = append(targets, target)
	}
	if len(seen) == 0 {
		return nil, nil, fmt.Errorf("empty overlay registry")
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].layer != targets[j].layer {
			return targets[i].layer < targets[j].layer
		}
		return targets[i].asn < targets[j].asn
	})
	return targets, guards, nil
}

func fetchASNSnapshot(fetch auditJSONFetcher, asn uint32) (*asnSnapshot, error) {
	base := "https://stat.ripe.net/data/"
	resource := fmt.Sprintf("/data.json?resource=AS%d", asn)
	ov, err := fetch(base + "as-overview" + resource)
	if err != nil {
		return nil, err
	}
	ap, err := fetch(base + "announced-prefixes" + resource)
	if err != nil {
		return nil, err
	}
	overview, ok := ov["data"].(map[string]any)
	announced, ok2 := ap["data"].(map[string]any)
	rows, ok3 := announced["prefixes"].([]any)
	if !ok || !ok2 || !ok3 || ov["status"] != "ok" || ap["status"] != "ok" {
		return nil, fmt.Errorf("invalid RIPEstat snapshot")
	}
	v4, v6 := map[string]bool{}, map[string]bool{}
	for _, row := range rows {
		entry, _ := row.(map[string]any)
		raw, _ := entry["prefix"].(string)
		p, err := bgpindex.ParseStrictPrefix(raw)
		if err != nil || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid RIPEstat announced prefix")
		}
		if p.Addr().Is4() {
			v4[p.String()] = true
		} else {
			v6[p.String()] = true
		}
	}
	holder, _ := overview["holder"].(string)
	country, _ := overview["country"].(string)
	if country == "" {
		block, _ := overview["block"].(map[string]any)
		country, _ = block["country"].(string)
	}
	active, ok := overview["announced"].(bool)
	if !ok {
		active = len(rows) > 0
	}
	return &asnSnapshot{ASN: asn, Holder: strings.TrimSpace(holder), Country: strings.ToUpper(strings.TrimSpace(country)), Announced: active, IPv4: sortedKeys(v4), IPv6: sortedKeys(v6), Sources: []string{"ripestat:as-overview", "ripestat:announced-prefixes"}}, nil
}

func asnSnapshotSpace(s *asnSnapshot) (ipset.Space, error) {
	var prefixes []netip.Prefix
	for i, family := range [][]string{s.IPv4, s.IPv6} {
		if family == nil {
			return ipset.Space{}, fmt.Errorf("missing snapshot address family")
		}
		for _, raw := range family {
			p, err := bgpindex.ParseStrictPrefix(raw)
			if err != nil || p.Bits() == 0 || p.Addr().Is4() != (i == 0) {
				return ipset.Space{}, fmt.Errorf("invalid snapshot prefix")
			}
			prefixes = append(prefixes, p)
		}
	}
	return ipset.FromPrefixes(prefixes)
}

func monitorASN(target asnMonitorTarget, guarded bool, hard ipset.Space, prev *asnSnapshot, fetch auditJSONFetcher, groups map[uint32]string, guards map[uint32]bool) asnMonitorRow {
	row := asnMonitorRow{ASN: target.asn, Layer: target.layer, Group: target.group, PolicyClass: target.class, Status: "PASS", Findings: []map[string]string{}}
	add := func(kind, signal, risk, evidence string) {
		row.Findings = append(row.Findings, map[string]string{"type": kind, "signal_kind": signal, "risk": risk, "evidence": evidence})
		if risk == "HIGH" || risk == "MEDIUM" {
			row.Status = "REVIEW_REQUIRED"
		}
	}
	if guarded {
		add("GLOBAL_GUARD_OVERLAP", "CONFIRMED_CHANGE", "HIGH", "ASN is present in Global Guard")
	}
	snap, err := fetchASNSnapshot(fetch, target.asn)
	if err != nil {
		add("SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "UNKNOWN", err.Error())
		row.Status = "SOURCE_UNAVAILABLE"
		return row
	}
	row.Snapshot = snap
	total := len(snap.IPv4) + len(snap.IPv6)
	if total == 0 {
		risk := "MEDIUM"
		if target.class == "CORE_CORPORATE" {
			risk = "HIGH"
		}
		add("BGP_ANNOUNCEMENTS_DISAPPEARED", "CONFIRMED_CHANGE", risk, "RIPEstat reports no announced prefixes")
	}
	if target.class == "CORE_CORPORATE" {
		for _, hint := range []string{"hosting", "vps", "cloud", "colocation", "datacenter", "dedicated", "isp", "telecom"} {
			if strings.Contains(strings.ToLower(snap.Holder), hint) {
				add("POSSIBLE_MIXED_HOSTING", "HEURISTIC_RISK", "MEDIUM", snap.Holder)
				break
			}
		}
	}
	if target.country != "" && snap.Country != "" && target.country != snap.Country {
		add("COUNTRY_CHANGED_SIGNAL", "HEURISTIC_RISK", "MEDIUM", target.country+" -> "+snap.Country)
	}
	current, err := asnSnapshotSpace(snap)
	if err != nil {
		row.Status = "SOURCE_UNAVAILABLE"
		row.Snapshot = nil
		add("SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "UNKNOWN", err.Error())
		return row
	}
	if !current.Intersect(hard).IsEmpty() {
		add("HARD_EXCLUSION_OVERLAP", "CONFIRMED_CHANGE", "MEDIUM", "Observed announcements intersect published effective exclusions")
	}
	if prev != nil {
		if prev.Holder != "" && snap.Holder != "" && prev.Holder != snap.Holder {
			add("OWNER_CHANGED", "CONFIRMED_CHANGE", "HIGH", prev.Holder+" -> "+snap.Holder)
		}
		if prev.Country != "" && snap.Country != "" && prev.Country != snap.Country {
			add("COUNTRY_CHANGED_SIGNAL", "HEURISTIC_RISK", "MEDIUM", prev.Country+" -> "+snap.Country)
		}
		old, err := asnSnapshotSpace(prev)
		if err != nil {
			add("BASELINE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "UNKNOWN", err.Error())
			return row
		}
		added, removed := current.Diff(old)
		row.Delta = map[string]string{"added_ipv4": added.V4.Count(), "added_ipv6": added.V6.Count(), "removed_ipv4": removed.V4.Count(), "removed_ipv6": removed.V6.Count()}
		oldPrefixes := map[string]bool{}
		for _, p := range append(append([]string{}, prev.IPv4...), prev.IPv6...) {
			oldPrefixes[p] = true
		}
		var newV4, newV6 []string
		for _, p := range snap.IPv4 {
			if !oldPrefixes[p] && !target.excluded[p] {
				newV4 = append(newV4, p)
			}
		}
		for _, p := range snap.IPv6 {
			if !oldPrefixes[p] && !target.excluded[p] {
				newV6 = append(newV6, p)
			}
		}
		newTotal := len(newV4) + len(newV6)
		if newTotal > 0 {
			risk := "MEDIUM"
			if target.layer == "VERIFIED_SERVICE_OVERLAY" {
				risk = "HIGH"
			}
			add("NEW_PREFIXES_DETECTED", "CONFIRMED_CHANGE", risk, fmt.Sprintf("%d new prefix(es)", newTotal))
			// Sample new prefixes symmetrically across both IPv4 and IPv6 so
			// multiple new IPv4 announcements never starve IPv6 MOAS checks.
			sampled := append(append([]string{}, newV4[:min(len(newV4), 3)]...), newV6[:min(len(newV6), 3)]...)
			for _, prefix := range sampled {
				doc, err := fetch("https://stat.ripe.net/data/prefix-overview/data.json?" + url.Values{"resource": {prefix}}.Encode())
				if err != nil || doc["status"] != "ok" {
					continue
				}
				data, _ := doc["data"].(map[string]any)
				origins, ok := data["asns"].([]any)
				if !ok {
					continue
				}
				observed := map[uint32]bool{}
				valid := true
				for _, raw := range origins {
					entry, _ := raw.(map[string]any)
					n, ok := auditInt(entry["asn"])
					if !ok || n <= 0 || n > 4294967295 {
						valid = false
						break
					}
					observed[uint32(n)] = true
				}
				if valid && (len(observed) > 1 || (len(observed) == 1 && !observed[target.asn])) {
					origins := make([]uint32, 0, len(observed))
					for asn := range observed {
						origins = append(origins, asn)
					}
					sort.Slice(origins, func(i, j int) bool { return origins[i] < origins[j] })
					risk := "HIGH"
					if sameCorporateOrigins(target.asn, origins, groups, guards) {
						risk = "INFO"
					}
					add("MOAS_OR_ORIGIN_CHANGE", "CONFIRMED_CHANGE", risk, "RIPEstat reports a conflicting origin for "+prefix)
					encoded, _ := json.Marshal(origins)
					row.Findings[len(row.Findings)-1]["prefix"] = prefix
					row.Findings[len(row.Findings)-1]["observed_origins"] = string(encoded)
				} else if valid && len(observed) == 1 && observed[target.asn] {
					if row.MOASChecked == nil {
						row.MOASChecked = map[string]bool{}
					}
					row.MOASChecked[prefix] = true
				}
			}
		}
		prevTotal := len(prev.IPv4) + len(prev.IPv6)
		if prevTotal > 0 && total >= max(prevTotal*2, prevTotal+25) {
			add("ANOMALOUS_ROUTE_SPIKE", "HEURISTIC_RISK", "HIGH", fmt.Sprintf("%d -> %d prefixes", prevTotal, total))
		}
	}
	return row
}

func buildASNMonitoring(ctx context.Context, targets []asnMonitorTarget, guards map[uint32]bool, hard ipset.Space, previous map[uint32]*asnSnapshot, fetch auditJSONFetcher, groupTargets ...[]asnMonitorTarget) map[string]any {
	rows := []asnMonitorRow{}
	groups := corporateGroups(targets)
	if len(groupTargets) > 0 {
		groups = corporateGroups(groupTargets[0])
	}
	unavailable, alerts := 0, 0
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		row := monitorASN(target, guards[target.asn], hard, previous[target.asn], fetch, groups, guards)
		if ctx.Err() != nil && row.Status == "SOURCE_UNAVAILABLE" {
			break
		}
		rows = append(rows, row)
		if row.Status == "SOURCE_UNAVAILABLE" {
			unavailable++
		} else if row.Status == "REVIEW_REQUIRED" {
			alerts++
		}
	}
	status := "PASS"
	switch {
	case len(rows) < len(targets):
		status = "PARTIAL_BUDGET"
	case unavailable == len(rows):
		status = "SOURCE_UNAVAILABLE"
	case unavailable > 0:
		status = "PARTIAL_SOURCE_UNAVAILABLE"
	case alerts > 0:
		status = "REVIEW_REQUIRED"
	}
	return map[string]any{"status": status, "total_targets": len(targets), "total_monitored": len(rows), "alerts": alerts, "source_unavailable": unavailable, "monitored_asns": rows}
}

// ASNAuditOptions configures advisory ASN monitoring, persistent discovery,
// bounded research collection, findings reconciliation, and baseline updates.
type ASNAuditOptions struct {
	CAIDAASRel               string // Optional CAIDA relationship graph for advisory discovery.
	CAIDAMinProviders        int    // Zero defaults to two for API callers.
	BGPBaselinePath          string // Optional JSON array of BGPPrefixOrigin baseline routes.
	BGPCurrentPath           string // Optional JSON array of BGPPrefixOrigin current routes.
	RIRDelegatedPath         string // Optional delegated RIR statistics file.
	RIRTransfersPath         string // Optional JSON array of RIRTransferRecord items.
	OfficialPublicationsDir  string // Optional directory with official provider publications.
	ResearchImported         bool   // Only due imported candidates; skip discovery and monitoring.
	FinalizeCoveredImported  bool   // Explicit zero-gain shared disposition after advisory research.
	StatePath                string // Managed research state (v42-asn-research-state.json)
	FindingsStatePath        string // Managed findings state (v42-findings-state.json)
	ResearchProgress         string // Isolated local ASN research progress copy
	FindingsProgress         string // Isolated local findings progress copy
	PreviousReportPath       string // Previous asn_audit_prev.json (defaults to dir(StatePath)/asn_audit_prev.json)
	UpdateBaselinePath       string // Optional path to update asn_audit_prev.json
	ReleaseDir               string
	DataDir                  string // Defaults to ".github/data"
	OutPath                  string
	SummaryPath              string
	MaxMonitor               int
	MaxDiscoveryQueries      int // Defaults to 20 when SetMaxDiscoveryQueries is false and <= 0
	SetMaxDiscovery          bool
	DiscoveryIdleInterval    time.Duration // Zero disables idle discovery throttling.
	DiscoveryIdleIntervalSet bool
	MaxResearch              int
	BudgetSeconds            int // Defaults to 1200 (20m) if <= 0
	DueRecheck               bool
	MaxDueItems              int
	SetMaxDueItems           bool
	AsOf                     string
	DryRun                   bool
	HTTPClient               *http.Client
	Now                      func() time.Time
	DueRecheckHandler        func(ASNAuditOptions) error
}

func deriveASNAuditStatus(monitoring, discovery, research map[string]any) string {
	monStatus, _ := monitoring["status"].(string)
	discStatus, _ := discovery["status"].(string)
	resStatus, _ := research["status"].(string)
	switch {
	case resStatus == "PARTIAL_LIMIT":
		return "PARTIAL_LIMIT"
	case monStatus == "PARTIAL_BUDGET" || discStatus == "PARTIAL_BUDGET" || resStatus == "PARTIAL_BUDGET":
		return "PARTIAL_BUDGET"
	case monStatus == "SOURCE_UNAVAILABLE":
		return "SOURCE_UNAVAILABLE"
	case monStatus == "REVIEW_REQUIRED":
		return "REVIEW_REQUIRED"
	case monStatus == "PARTIAL_SOURCE_UNAVAILABLE" || discStatus == "SOURCE_UNAVAILABLE" || discStatus == "PARTIAL_SOURCE_UNAVAILABLE" || resStatus == "PARTIAL_SOURCE_UNAVAILABLE":
		return "PARTIAL_SOURCE_UNAVAILABLE"
	default:
		return "PASS"
	}
}

func updateASNAuditBaseline(baselinePath, previousPath string, report map[string]any) error {
	if baselinePath == "" {
		return nil
	}
	rawReport, err := json.Marshal(report)
	if err != nil {
		return err
	}
	current, err := decodeStateJSON(rawReport)
	if err != nil {
		return err
	}
	previous := map[string]any{}
	readSource := baselinePath
	if _, err := os.Stat(readSource); os.IsNotExist(err) && previousPath != "" && previousPath != baselinePath {
		readSource = previousPath
	}
	if existing, err := readJSONMap(readSource); err == nil {
		previous = existing
	} else if !os.IsNotExist(err) {
		return err
	}

	if mon, ok := current["monitoring"].(map[string]any); ok && mon["status"] != "PARTIAL_BUDGET" {
		priorMon, _ := previous["monitoring"].(map[string]any)
		if priorMon == nil {
			priorMon = previous
		}
		snapshots := map[string]map[string]any{}
		if priorRows, ok := priorMon["monitored_asns"].([]any); ok {
			for _, raw := range priorRows {
				item, ok := raw.(map[string]any)
				if !ok || item["snapshot"] == nil {
					continue
				}
				key := fmt.Sprintf("%v|%v", item["asn"], item["layer"])
				snapshots[key] = item
			}
		}
		rows := []any{}
		if curRows, ok := mon["monitored_asns"].([]any); ok {
			for _, raw := range curRows {
				item, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if item["snapshot"] != nil {
					rows = append(rows, item)
				} else if prior, exists := snapshots[fmt.Sprintf("%v|%v", item["asn"], item["layer"])]; exists {
					rows = append(rows, prior)
				}
			}
		}
		if len(rows) > 0 {
			previous["monitoring"] = map[string]any{"monitored_asns": rows}
		}
	}

	if disc, ok := current["discovery"].(map[string]any); ok && disc["status"] == "PASS" {
		candMap := map[string]map[string]any{}
		if prevDisc, ok := previous["discovery"].(map[string]any); ok {
			if prevCands, ok := prevDisc["candidates"].([]any); ok {
				for _, raw := range prevCands {
					if item, ok := raw.(map[string]any); ok && item["asn"] != nil {
						candMap[fmt.Sprint(item["asn"])] = item
					}
				}
			}
		}
		if curCands, ok := disc["candidates"].([]any); ok {
			for _, raw := range curCands {
				if item, ok := raw.(map[string]any); ok && item["asn"] != nil {
					candMap[fmt.Sprint(item["asn"])] = item
				}
			}
		}
		keys := make([]string, 0, len(candMap))
		for k := range candMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		mergedCands := make([]any, 0, len(keys))
		for _, k := range keys {
			mergedCands = append(mergedCands, candMap[k])
		}
		discCopy := cloneStateMap(disc)
		discCopy["candidates"] = mergedCands
		previous["discovery"] = discCopy
	}

	if len(previous) == 0 {
		return nil
	}
	if gen, ok := current["generated_at"].(string); ok && gen != "" {
		previous["generated_at"] = gen
	}
	return writeJSON(baselinePath, previous)
}

// RunASNAuditWithOptions executes the full advisory ASN monitoring, persistent
// discovery, bounded research, findings lifecycle, and baseline update flow.
func RunASNAuditWithOptions(opts ASNAuditOptions) error {
	if opts.CAIDAMinProviders < 0 {
		return fmt.Errorf("invalid caida-min-providers")
	}
	if opts.FinalizeCoveredImported && (!opts.ResearchImported || opts.MaxResearch != 0) {
		return fmt.Errorf("covered finalization requires imported research with max-research 0")
	}
	if opts.ResearchImported && (opts.StatePath == "" || opts.ResearchProgress != "" || opts.DueRecheck || opts.DryRun || opts.MaxResearch < 0 || opts.MaxResearch > 50) {
		return fmt.Errorf("imported research requires managed state, a bounded limit of 0-50, and no other mode")
	}
	if opts.DueRecheck {
		if opts.DueRecheckHandler == nil {
			return fmt.Errorf("due-recheck handler is unavailable")
		}
		return opts.DueRecheckHandler(opts)
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	if opts.MaxMonitor < 0 {
		return fmt.Errorf("invalid max-monitor")
	}
	if opts.MaxResearch < 0 {
		return fmt.Errorf("invalid max-research")
	}
	maxDiscovery := opts.MaxDiscoveryQueries
	if !opts.SetMaxDiscovery && maxDiscovery <= 0 {
		maxDiscovery = 20
	}
	if maxDiscovery < 0 {
		return fmt.Errorf("invalid max-discovery-queries")
	}
	idleInterval := opts.DiscoveryIdleInterval
	if idleInterval == 0 && !opts.DiscoveryIdleIntervalSet {
		idleInterval = 7 * 24 * time.Hour
	}
	if idleInterval < 0 {
		return fmt.Errorf("invalid discovery-idle-interval")
	}
	if opts.FindingsStatePath != "" && opts.FindingsProgress != "" {
		return fmt.Errorf("cannot combine --findings-state and --findings-progress")
	}

	var progress map[string]any
	progressPath := ""
	managedResearch := false
	if opts.ResearchProgress != "" {
		progressPath = opts.ResearchProgress
		if err := researchProgressPath(progressPath, opts.StatePath, opts.OutPath, opts.SummaryPath); err != nil {
			return err
		}
		progress, err = loadResearchProgress(progressPath, opts.ResearchImported)
		if err != nil {
			return err
		}
	} else if opts.StatePath != "" {
		progressPath = opts.StatePath
		managedResearch = true
		progress, err = loadResearchProgress(progressPath, opts.ResearchImported)
		if err != nil {
			return err
		}
	}

	var findings map[string]any
	findingPath := ""
	managedFindings := false
	if opts.FindingsProgress != "" {
		findingPath = opts.FindingsProgress
		if err := researchProgressPath(findingPath, opts.StatePath, opts.OutPath, opts.SummaryPath, progressPath); err != nil {
			return err
		}
		findings, err = loadFindingsProgress(findingPath)
		if err != nil {
			return err
		}
	} else if opts.FindingsStatePath != "" {
		findingPath = opts.FindingsStatePath
		managedFindings = true
		findings, err = loadFindingsProgress(findingPath)
		if err != nil {
			return err
		}
	}
	// Keep the loaded state available for evaluation, but never give persistence
	// helpers a destination during a dry run.
	if opts.DryRun {
		progressPath, findingPath = "", ""
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	throttled, throttleReason := false, ""
	if !opts.ResearchImported && progress != nil {
		throttled, throttleReason = discoveryIdleThrottle(progress, findings, now, idleInterval)
	}

	allTargets := targets
	if opts.MaxMonitor > 0 && opts.MaxMonitor < len(targets) {
		targets = targets[:opts.MaxMonitor]
	}

	prevPath := opts.PreviousReportPath
	if prevPath == "" && opts.StatePath != "" {
		prevPath = filepath.Join(filepath.Dir(opts.StatePath), "asn_audit_prev.json")
	}
	previous := map[uint32]*asnSnapshot{}
	baselineStatus := "MISSING_OR_EXPIRED"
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
			baselineStatus = "FOUND"
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	var hard ipset.Space
	hardStatus := "MISSING"
	if opts.ReleaseDir != "" {
		hard, err = discoveryinput.ReadDiscoveryBlockFeed(opts.ReleaseDir, dataDir, filepath.Join(opts.ReleaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
		if err == nil {
			hardStatus = "LOADED"
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	budgetSec := opts.BudgetSeconds
	if budgetSec <= 0 {
		budgetSec = 20 * 60
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetSec)*time.Second)
	defer cancel()
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	fetch := auditFetcher(ctx, client)
	monitoring := map[string]any{"status": "SKIPPED", "total_targets": len(targets), "total_monitored": 0}
	if !opts.ResearchImported {
		monitoring = buildASNMonitoring(ctx, targets, guards, hard, previous, fetch, allTargets)
	}
	known := map[uint32]bool{}
	for _, target := range allTargets {
		known[target.asn] = true
	}
	var effective *ipset.Space
	if hardStatus == "LOADED" {
		effective = &hard
	}
	masks := loadResearchCoverageFrom(opts.ReleaseDir, dataDir, effective)
	monitoring["baseline_status"] = baselineStatus
	monitoring["effective_exclusions_status"] = hardStatus
	if hardStatus != "LOADED" && (monitoring["status"] == "PASS" || monitoring["status"] == "REVIEW_REQUIRED") {
		monitoring["status"] = "PARTIAL_SOURCE_UNAVAILABLE"
	}

	var findingsSummary map[string]any
	if findings != nil {
		layers, layerErr := loadFindingLayers(opts.ReleaseDir, dataDir, masks)
		if layerErr != nil {
			monitoring["findings_input_error"] = layerErr.Error()
			if monitoring["status"] == "PASS" || monitoring["status"] == "REVIEW_REQUIRED" {
				monitoring["status"] = "PARTIAL_SOURCE_UNAVAILABLE"
			}
		}
		findingsSummary, err = reconcileFindings(ctx, findingPath, findings, monitoring, allTargets, guards, previous, masks, layers, 20, now)
		if err != nil {
			return err
		}
	}

	discovery := map[string]any{"status": "PARTIAL_BUDGET", "candidates": []map[string]any{}, "automatic_admission": false, "production_registry_mutation": false}
	if opts.ResearchImported {
		discovery["status"] = "SKIPPED"
		changed, err := refreshImportedCoverage(progress, masks)
		if err != nil {
			return err
		}
		if changed {
			if err := saveResearchProgress(progressPath, progress, now); err != nil {
				return err
			}
		}
	} else if throttled {
		discovery = map[string]any{"status": "SKIPPED", "candidates": []map[string]any{}, "automatic_admission": false, "production_registry_mutation": false, "discovery_throttled": true, "throttle_reason": throttleReason}
	} else if ctx.Err() == nil && monitoring["status"] != "PARTIAL_BUDGET" {
		discovery, err = discoverASNSeedsPage(ctx, allTargets, guards, fetch, maxDiscovery, progressPath, progress, now)
		if err != nil {
			return err
		}
		if progress != nil {
			ixp, ixpErr := runIncrementalPeeringDBIXP(ctx, progressPath, progress, known, guards, client, fetch, now)
			if ixpErr != nil {
				return ixpErr
			}
			discovery["peeringdb_ixp"] = ixp
			for _, warning := range researchStrings(ixp["warnings"]) {
				fmt.Fprintln(os.Stderr, "warning:", warning)
			}
		}
	}
	if !opts.ResearchImported && !throttled && ctx.Err() == nil && monitoring["status"] != "PARTIAL_BUDGET" &&
		(opts.BGPBaselinePath != "" || opts.BGPCurrentPath != "" || opts.RIRDelegatedPath != "" || opts.RIRTransfersPath != "" || opts.OfficialPublicationsDir != "") {
		summary, err := runCoverageDiscoveryFeeds(opts, allTargets, known, guards, masks, discovery, progress, now)
		if err != nil {
			return err
		}
		discovery["coverage_discovery"] = summary
		if progress != nil {
			if err := saveResearchProgress(progressPath, progress, now); err != nil {
				return err
			}
		}
	}
	if opts.CAIDAASRel != "" && !opts.ResearchImported && !throttled {
		seeds, err := ReadCAIDASeedProviders(filepath.Join(dataDir, "v41-priority-asns.txt"))
		if err != nil {
			return err
		}
		exclude := map[uint32]bool{}
		for asn := range known {
			exclude[asn] = true
		}
		for asn := range guards {
			exclude[asn] = true
		}
		minimum := opts.CAIDAMinProviders
		if minimum == 0 {
			minimum = 2
		}
		customers, err := ParseCAIDACustomers(opts.CAIDAASRel, seeds, exclude, minimum)
		if err != nil {
			return fmt.Errorf("CAIDA discovery: %w", err)
		}
		mergeCAIDADiscovery(discovery, customers, progress, now)
		if progress != nil {
			if err := saveResearchProgress(progressPath, progress, now); err != nil {
				return err
			}
		}
	}
	if progress != nil && !opts.ResearchImported && !throttled && ctx.Err() == nil && discovery["status"] != "PARTIAL_BUDGET" && discovery["status"] != "SOURCE_UNAVAILABLE" && discovery["status"] != "PARTIAL_SOURCE_UNAVAILABLE" {
		meta, _ := progress["discovery_cursor_meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
		}
		meta["last_discovery_at"] = now.UTC().Format(time.RFC3339)
		progress["discovery_cursor_meta"] = meta
		if err := saveResearchProgress(progressPath, progress, now); err != nil {
			return err
		}
	}

	var finalized []string
	if opts.FinalizeCoveredImported {
		finalized, err = FinalizeCoveredImportedCandidates(progress, masks, now)
		if err != nil {
			return err
		}
		if len(finalized) > 0 {
			if err := saveResearchProgress(progressPath, progress, now); err != nil {
				return err
			}
		}
	}
	var research map[string]any
	lifecycle := "local progress disabled"
	if progress == nil {
		research = buildASNResearch(ctx, discovery, fetch, opts.MaxResearch, known, guards, masks)
	} else {
		research, err = runPersistentASNResearchWithWorkers(ctx, progressPath, progress, fetch, opts.MaxResearch, asnResearchMaxWorkers, known, guards, masks, now, opts.ResearchImported)
		if err != nil {
			return err
		}
		if managedResearch {
			lifecycle = "managed state (advisory-only)"
		} else {
			lifecycle = "isolated local progress; no managed state writer"
		}
	}

	report := map[string]any{
		"schema":                       "v42-asn-audit-v1",
		"generated_at":                 nowFn().UTC().Format(time.RFC3339),
		"baseline_status":              baselineStatus,
		"monitoring":                   monitoring,
		"discovery":                    discovery,
		"research":                     research,
		"status":                       deriveASNAuditStatus(monitoring, discovery, research),
		"automatic_admission":          false,
		"production_registry_mutation": false,
	}
	corporateResearch := progress
	if corporateResearch == nil {
		corporateResearch, _ = readJSONMap(filepath.Join(dataDir, "v42-asn-research-state.json"))
	}
	report["corporate_policy_drift"] = corporatePolicyDrift(allTargets, guards, dataDir, opts.ReleaseDir, corporateResearch)
	if opts.FinalizeCoveredImported {
		report["finalized_already_covered"] = finalized
	}
	if findingsSummary != nil {
		report["findings_lifecycle"] = findingsSummary
	}
	if err := writeJSON(opts.OutPath, report); err != nil {
		return err
	}
	if !opts.DryRun && opts.UpdateBaselinePath != "" {
		if err := updateASNAuditBaseline(opts.UpdateBaselinePath, prevPath, report); err != nil {
			return err
		}
	}
	if opts.SummaryPath != "" {
		f, err := os.OpenFile(opts.SummaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(f, "## v42 ASN Audit\n\n- Monitoring: %s (%d/%d)\n- Effective exclusions: %s\n- Discovery: %s\n- Research/classification: %s (%d/%d); coverage input errors: %d; %s\n", monitoring["status"], monitoring["total_monitored"], monitoring["total_targets"], hardStatus, discovery["status"], research["status"], research["collected"], research["total_candidates"], len(masks.Errors), lifecycle)
		if err == nil && progress != nil {
			candidates, _ := progress["candidates"].(map[string]any)
			uncovered := []string{}
			keys := make([]string, 0, len(candidates))
			for key := range candidates {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				entry, _ := candidates[key].(map[string]any)
				coverage, _ := entry["coverage"].(map[string]any)
				v4, ok4 := new(big.Int).SetString(fmt.Sprint(coverage["uncovered_v4_ips"]), 10)
				v6, ok6 := new(big.Int).SetString(fmt.Sprint(coverage["uncovered_v6_ips"]), 10)
				if !(ok4 && v4.Sign() > 0 || ok6 && v6.Sign() > 0) {
					continue
				}
				uncovered = append(uncovered, fmt.Sprintf("AS%s (%s, %s, v4=%v, v6=%v)", key, researchText(entry["registration_country"]), researchText(entry["lifecycle_status"]), coverage["uncovered_v4_ips"], coverage["uncovered_v6_ips"]))
				if len(uncovered) == 20 {
					break
				}
			}
			if len(uncovered) > 0 {
				_, err = fmt.Fprintf(f, "- Uncovered ASN candidates (up to 20): %s\n", strings.Join(uncovered, " | "))
			}
		}
		if err == nil && findingsSummary != nil {
			findingsMode := "isolated MANUAL_REVIEW"
			if managedFindings {
				findingsMode = "managed state MANUAL_REVIEW"
			}
			_, err = fmt.Fprintf(f, "- Findings lifecycle: total=%d, new=%d, changed=%d, expected=%d, resolved=%d, policy violations=%d (%s)\n", findingsSummary["findings_total"], findingsSummary["new_findings"], findingsSummary["changed_findings"], findingsSummary["expected_findings"], findingsSummary["resolved_findings"], findingsSummary["policy_violations"], findingsMode)
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}

var discoveryORG = regexp.MustCompile(`(?i)\bORG-[A-Z0-9-]+-RIPE\b`)
var discoveryMNT = regexp.MustCompile(`(?i)\b[A-Z0-9-]+-MNT\b`)
var discoveryHandle = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]*$`)

// discoverASNSeeds restores bounded RIPE inverse WHOIS discovery. These are
// discovery signals only, never independent ownership or geographic evidence.
func discoverASNSeeds(ctx context.Context, targets []asnMonitorTarget, guards map[uint32]bool, fetch auditJSONFetcher, limit int) map[string]any {
	report, _ := discoverASNSeedsPage(ctx, targets, guards, fetch, limit, "", nil, time.Time{})
	return report
}

func discoverASNSeedsPage(ctx context.Context, targets []asnMonitorTarget, guards map[uint32]bool, fetch auditJSONFetcher, limit int, progressPath string, progress map[string]any, now time.Time) (map[string]any, error) {
	if limit < 0 {
		return nil, fmt.Errorf("invalid discovery limit")
	}
	var history map[string]any
	if progress != nil {
		var err error
		history, err = loadDiscoveryHistory(progress)
		if err != nil {
			return nil, err
		}
	}
	known := map[uint32]bool{}
	handles := map[string]map[string]bool{}
	groups := map[string][]uint32{}
	seedGroups := map[uint32]string{}
	active := map[string]string{}
	observations := map[string][]string{}
	add := func(handle string, asn uint32, group string) {
		seed := fmt.Sprint(asn)
		observations[seed] = append(observations[seed], handle)
		if handles[handle] == nil {
			handles[handle] = map[string]bool{}
		}
		handles[handle][group] = true
	}
	for _, target := range targets {
		known[target.asn] = true
		if target.layer != "CORPORATE" {
			continue
		}
		active[fmt.Sprint(target.asn)] = target.group
		text := target.entity + " " + target.evidence
		inline := append(discoveryORG.FindAllString(text, -1), discoveryMNT.FindAllString(text, -1)...)
		if len(inline) == 0 {
			groups[target.group] = append(groups[target.group], target.asn)
			seedGroups[target.asn] = target.group
		}
		for _, handle := range inline {
			add(strings.ToUpper(handle), target.asn, target.group)
		}
	}
	groupNames := make([]string, 0, len(groups))
	for group := range groups {
		groupNames = append(groupNames, group)
	}
	sort.Strings(groupNames)
	for _, group := range groupNames {
		sort.Slice(groups[group], func(i, j int) bool { return groups[group][i] < groups[group][j] })
	}
	seeds := []uint32{}
	for index := 0; ; index++ {
		before := len(seeds)
		for _, group := range groupNames {
			if index < len(groups[group]) {
				seeds = append(seeds, groups[group][index])
			}
		}
		if len(seeds) == before {
			break
		}
	}
	whois := len(seeds) != 0
	units := []string{}
	for _, asn := range seeds {
		units = append(units, fmt.Sprintf("AS%d", asn))
	}
	if !whois {
		for handle := range handles {
			units = append(units, handle)
		}
		sort.Strings(units)
	}
	start, unitHash := 0, ""
	seedLimit := limit
	if progress != nil {
		start, unitHash = discoveryCursor(progress, units, whois)
		if limit > 0 {
			seedLimit = max(1, limit/2)
		}
	}
	startCursor := start
	failures := []string{}
	seedQueries := 0
	for i := 0; i < min(seedLimit, len(seeds)); i++ {
		asn := seeds[(start+i)%len(seeds)]
		if ctx.Err() != nil {
			break
		}
		doc, err := fetch(fmt.Sprintf("https://stat.ripe.net/data/whois/data.json?resource=AS%d", asn))
		data, _ := doc["data"].(map[string]any)
		records, ok := data["records"].([]any)
		if ctx.Err() != nil && (err != nil || doc["status"] != "ok" || !ok) {
			break
		}
		seedQueries++
		if err != nil || doc["status"] != "ok" || !ok {
			failures = append(failures, fmt.Sprintf("AS%d WHOIS unavailable", asn))
			continue
		}
		for _, record := range records {
			attrs, _ := record.([]any)
			for _, raw := range attrs {
				attr, _ := raw.(map[string]any)
				key, _ := attr["key"].(string)
				value, _ := attr["value"].(string)
				value = strings.ToUpper(strings.TrimSpace(value))
				if (strings.EqualFold(key, "org") || strings.EqualFold(key, "sponsoring-org")) && discoveryORG.FindString(value) == value && value != "" {
					add(value, asn, seedGroups[asn])
				} else if (strings.EqualFold(key, "mnt-by") || strings.EqualFold(key, "mnt-lower")) && value != "" {
					generic := false
					for _, prefix := range []string{"RIPE-NCC-", "ARIN-", "APNIC-", "LACNIC-", "AFRINIC-"} {
						generic = generic || strings.HasPrefix(value, prefix)
					}
					if !generic && discoveryHandle.MatchString(value) {
						add(value, asn, seedGroups[asn])
					}
				}
			}
		}
	}
	var fresh map[string]bool
	if progress != nil {
		handles, fresh = reconcileDiscoveryHandles(history, active, observations, now, whois)
		if whois {
			advanceDiscoveryCursor(progress, units, unitHash, start, seedQueries, seedQueries, now)
		}
		progress["known_discovery_units"] = units
		syncDiscoveryHistory(progress, history)
		if progressPath != "" {
			if err := saveResearchProgress(progressPath, progress, now); err != nil {
				return nil, err
			}
		}
	}
	monitorTargets := make([]MonitorTarget, 0, len(targets))
	for _, target := range targets {
		monitorTargets = append(monitorTargets, MonitorTarget{
			ASN: target.asn, Layer: target.layer, Group: target.group, Class: target.class,
			Country: target.country, Entity: target.entity, Evidence: target.evidence,
			Note: target.note, Excluded: target.excluded,
		})
	}
	type candidate struct {
		group, sources, reasons map[string]bool
		organization, country   string
	}
	found := map[uint32]*candidate{}
	candidateRows := func() []map[string]any {
		asns := make([]uint32, 0, len(found))
		for asn := range found {
			asns = append(asns, asn)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		inputs := make([]DiscoveryCandidateInput, 0, len(asns))
		for _, asn := range asns {
			c := found[asn]
			inputs = append(inputs, DiscoveryCandidateInput{
				ASN:                asn,
				Organization:       c.organization,
				PresumedGroup:      strings.Join(sortedKeys(c.group), ", "),
				Country:            c.country,
				DiscoverySources:   sortedKeys(c.sources),
				DiscoveryReasons:   sortedKeys(c.reasons),
				AutomaticAdmission: false,
			})
		}
		correlated := map[uint32]DiscoveryCandidateInput{}
		for _, item := range DiscoverConfirmedCorporateGroupRelated(inputs, monitorTargets, guards) {
			correlated[item.ASN] = item
		}
		candidates := []map[string]any{}
		for _, in := range inputs {
			if enriched, ok := correlated[in.ASN]; ok {
				hadGroup := strings.TrimSpace(in.PresumedGroup) != ""
				if !hadGroup {
					in.PresumedGroup = enriched.PresumedGroup
					in.DiscoverySources = researchStrings(in.DiscoverySources, enriched.DiscoverySources)
					in.DiscoveryReasons = researchStrings(in.DiscoveryReasons, enriched.DiscoveryReasons)
				}
				in.IsCorporateRelated = enriched.IsCorporateRelated
			}
			cats, rank := ClassifyDiscoveryPriority(in)
			row := map[string]any{
				"asn":                 in.ASN,
				"organization":        in.Organization,
				"presumed_group":      in.PresumedGroup,
				"discovery_sources":   in.DiscoverySources,
				"discovery_reasons":   in.DiscoveryReasons,
				"priority_categories": cats,
				"priority_rank":       rank,
				"evidence_status":     "INSUFFICIENT",
				"automatic_admission": false,
			}
			if in.Country != "" {
				row["registration_country"] = in.Country
			}
			candidates = append(candidates, row)
		}
		return candidates
	}
	checkpoint := func(handle, status, failure string, wasRetry bool) error {
		if progress == nil {
			return nil
		}
		markDiscoveryHandle(history, handle, status, failure, now)
		if !whois && !wasRetry {
			index := sort.SearchStrings(units, handle)
			if index < len(units) && units[index] == handle {
				traversed := (index-start+len(units))%len(units) + 1
				advanceDiscoveryCursor(progress, units, unitHash, start, traversed, 1, now)
				start = (index + 1) % len(units)
			}
		}
		// A handle completion and all its discovered candidates share one
		// atomic checkpoint; interruption cannot consume unpersisted work.
		enqueueResearchCandidates(progress, candidateRows(), now)
		syncDiscoveryHistory(progress, history)
		if progressPath != "" {
			return saveResearchProgress(progressPath, progress, now)
		}
		return nil
	}
	queries := 0
	skipped := []string{}
	handleNames := make([]string, 0, len(handles))
	for handle := range handles {
		handleNames = append(handleNames, handle)
	}
	sort.Strings(handleNames)
	if progress != nil {
		handleNames = discoveryHandleQueue(history, handles, fresh, units, start, limit, whois)
	}
	for _, handle := range handleNames[:min(limit, len(handleNames))] {
		if ctx.Err() != nil {
			break
		}
		wasRetry := progress != nil && history[handle].(map[string]any)["status"] == "retry"
		attr := "mnt-by"
		if strings.HasPrefix(handle, "ORG-") {
			attr = "org"
		}
		q := url.Values{"inverse-attribute": {attr}, "type-filter": {"aut-num"}, "query-string": {handle}}
		doc, err := fetch("https://rest.db.ripe.net/search.json?" + q.Encode())
		objects, _ := doc["objects"].(map[string]any)
		rows, ok := objects["object"].([]any)
		if ctx.Err() != nil && (err != nil || !ok) {
			break
		}
		queries++
		if err != nil || !ok {
			failure := handle + " inverse WHOIS unavailable"
			failures = append(failures, failure)
			if err := checkpoint(handle, "retry", failure, wasRetry); err != nil {
				return nil, err
			}
			continue
		}
		largeMnt := len(rows) > 100 && attr == "mnt-by"
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			if row["type"] != "aut-num" {
				continue
			}
			primary, _ := row["primary-key"].(map[string]any)
			attrs, _ := primary["attribute"].([]any)
			if len(attrs) != 1 {
				continue
			}
			key, _ := attrs[0].(map[string]any)
			value, _ := key["value"].(string)
			if key["name"] != "aut-num" || !strings.HasPrefix(strings.ToUpper(value), "AS") {
				continue
			}
			asn, err := bgpindex.ParseASNToken(strings.ToUpper(value))
			if err != nil || asn == 0 || known[asn] || guards[asn] {
				continue
			}
			attributes, _ := row["attributes"].(map[string]any)
			items, _ := attributes["attribute"].([]any)
			matched := false
			name, descr, country := "", "", ""
			relatedOrgs := []string{}
			for _, item := range items {
				entry, _ := item.(map[string]any)
				v, _ := entry["value"].(string)
				switch entry["name"] {
				case attr:
					matched = matched || strings.EqualFold(v, handle)
				case "org":
					orgVal := strings.ToUpper(strings.TrimSpace(v))
					if discoveryORG.FindString(orgVal) == orgVal && orgVal != "" {
						relatedOrgs = append(relatedOrgs, orgVal)
					}
				case "as-name":
					name = v
				case "descr":
					descr = v
				case "country":
					country = strings.ToUpper(strings.TrimSpace(v))
				}
			}
			if !matched || (largeMnt && country != "RU" && country != "BY" && country != "KZ") {
				continue
			}
			if attr == "mnt-by" && progress != nil {
				stamp := now.UTC().Format(time.RFC3339Nano)
				groups := sortedKeys(handles[handle])
				parentEntry, _ := history[handle].(map[string]any)
				parentSeeds, _ := parentEntry["whois_seeds"].(map[string]any)
				for _, orgHandle := range relatedOrgs {
					if _, exists := history[orgHandle]; !exists {
						entry := map[string]any{
							"handle":      orgHandle,
							"status":      "deferred",
							"groups":      groups,
							"source_kind": "subsidiary_org",
							"version":     1,
							"updated_at":  stamp,
							"queued_at":   stamp,
						}
						if len(parentSeeds) > 0 {
							copiedSeeds := make(map[string]any, len(parentSeeds))
							for seed, group := range parentSeeds {
								copiedSeeds[seed] = group
							}
							entry["whois_seeds"] = copiedSeeds
						}
						history[orgHandle] = entry
					}
				}
			}
			if found[asn] == nil {
				found[asn] = &candidate{group: map[string]bool{}, sources: map[string]bool{}, reasons: map[string]bool{}}
			}
			c := found[asn]
			if c.organization == "" {
				c.organization = name
				if name == "" {
					c.organization = descr
				}
			}
			if c.country == "" && country != "" {
				c.country = country
			}
			for group := range handles[handle] {
				c.group[group] = true
			}
			c.sources["ripe-db:inverse-"+attr+":"+handle] = true
			c.reasons["Shared RIPE "+attr+" handle "+handle] = true
		}
		if err := checkpoint(handle, "completed", "", wasRetry); err != nil {
			return nil, err
		}
	}
	candidates := candidateRows()
	status := "PARTIAL_MIGRATION"
	if progress != nil {
		status = "PASS"
	}
	if ctx.Err() != nil {
		status = "PARTIAL_BUDGET"
	} else if len(failures) != 0 && len(candidates) == 0 {
		status = "SOURCE_UNAVAILABLE"
	} else if len(failures) != 0 && progress != nil {
		status = "PARTIAL_SOURCE_UNAVAILABLE"
	}
	report := map[string]any{"status": status, "candidates": candidates, "errors": failures, "skipped_generic_handles": skipped, "whois_seed_queries": seedQueries, "whois_seed_total": len(seeds), "inverse_queries": queries, "inverse_total": len(handleNames), "automatic_admission": false, "production_registry_mutation": false}
	if progress != nil {
		meta := progress["discovery_cursor_meta"].(map[string]any)
		retry, deferred, waiting := 0, 0, 0
		var oldest time.Time
		for _, raw := range history {
			entry := raw.(map[string]any)
			switch entry["status"] {
			case "retry":
				retry++
			case "deferred", "pending":
				deferred++
			}
			if entry["whois_unchecked"] != nil {
				waiting++
			}
			if discoveryPending(entry["status"]) {
				t := researchTime(entry["queued_at"])
				if !t.IsZero() && (oldest.IsZero() || t.Before(oldest)) {
					oldest = t
				}
			}
		}
		report["total_handles"], report["start_cursor"], report["queried_handles"] = len(units), startCursor, queries
		report["next_cursor"], report["discovery_cursor_meta"] = progress["discovery_cursor"], meta
		report["retry_handles_total"], report["deferred_handles"], report["handle_history_total"] = retry, deferred, len(history)
		report["awaiting_whois_confirmation"], report["skipped_handles"] = waiting, progress["skipped_handles"]
		report["oldest_pending_at"] = nil
		if !oldest.IsZero() {
			report["oldest_pending_at"] = oldest.UTC().Format(time.RFC3339Nano)
		}
		report["queued_total"] = len(progress["candidates"].(map[string]any))
		if whois {
			report["whois_cycle_generation"], report["whois_cursor_meta"], report["whois_seed_count"] = meta["cycle_generation"], meta, len(seeds)
		}
	}
	return report, nil
}

func runCoverageDiscoveryFeeds(opts ASNAuditOptions, allTargets []asnMonitorTarget, known, guards map[uint32]bool, masks researchCoverageMasks, discovery, progress map[string]any, now time.Time) (map[string]any, error) {
	var inputs []DiscoveryCandidateInput
	sourcesUsed := []string{}
	bgpCount, rirCount, pubCount := 0, 0, 0

	if opts.BGPBaselinePath != "" || opts.BGPCurrentPath != "" {
		var baseline, current []BGPPrefixOrigin
		if opts.BGPBaselinePath != "" {
			raw, err := os.ReadFile(opts.BGPBaselinePath)
			if err != nil {
				return nil, fmt.Errorf("read BGP baseline: %w", err)
			}
			if err := json.Unmarshal(raw, &baseline); err != nil {
				return nil, fmt.Errorf("parse BGP baseline: %w", err)
			}
		}
		if opts.BGPCurrentPath != "" {
			raw, err := os.ReadFile(opts.BGPCurrentPath)
			if err != nil {
				return nil, fmt.Errorf("read BGP current: %w", err)
			}
			if err := json.Unmarshal(raw, &current); err != nil {
				return nil, fmt.Errorf("parse BGP current: %w", err)
			}
		}
		knownGroups := map[uint32]string{}
		for _, t := range allTargets {
			if t.layer == "CORPORATE" && t.group != "" {
				knownGroups[t.asn] = t.group
			}
		}
		got, err := DiscoverBGPNewRoutesAndOriginChanges(baseline, current, known, guards, knownGroups)
		if err != nil {
			return nil, fmt.Errorf("BGP discovery: %w", err)
		}
		bgpCount = len(got)
		inputs = append(inputs, got...)
		sourcesUsed = append(sourcesUsed, "bgp")
	}

	if opts.RIRDelegatedPath != "" || opts.RIRTransfersPath != "" {
		var delegated *os.File
		if opts.RIRDelegatedPath != "" {
			f, err := os.Open(opts.RIRDelegatedPath)
			if err != nil {
				return nil, fmt.Errorf("open RIR delegated: %w", err)
			}
			delegated = f
			defer delegated.Close()
		}
		var transfers []RIRTransferRecord
		if opts.RIRTransfersPath != "" {
			raw, err := os.ReadFile(opts.RIRTransfersPath)
			if err != nil {
				return nil, fmt.Errorf("read RIR transfers: %w", err)
			}
			if err := json.Unmarshal(raw, &transfers); err != nil {
				return nil, fmt.Errorf("parse RIR transfers: %w", err)
			}
		}
		groupNames := map[string]string{}
		for _, t := range allTargets {
			if t.layer != "CORPORATE" || strings.TrimSpace(t.group) == "" {
				continue
			}
			groupNames[t.group] = t.group
			if norm := normalizeResearchGroup(t.entity, t.asn); norm != "" {
				groupNames[norm] = t.group
			}
		}
		got, err := DiscoverRIRAllocationsAndTransfers(delegated, transfers, time.Time{}, known, guards, groupNames)
		if err != nil {
			return nil, fmt.Errorf("RIR discovery: %w", err)
		}
		rirCount = len(got)
		inputs = append(inputs, got...)
		sourcesUsed = append(sourcesUsed, "rir")
	}

	if opts.OfficialPublicationsDir != "" {
		pubs, err := loadOfficialPublicationsDir(opts.OfficialPublicationsDir)
		if err != nil {
			return nil, fmt.Errorf("load official publications: %w", err)
		}
		got, err := DiscoverOfficialPublications(pubs, known, guards)
		if err != nil {
			return nil, fmt.Errorf("official publications discovery: %w", err)
		}
		pubCount = len(got)
		inputs = append(inputs, got...)
		sourcesUsed = append(sourcesUsed, "official-publications")
	}

	mergedByASN := map[uint32]*DiscoveryCandidateInput{}
	for _, item := range inputs {
		existing := mergedByASN[item.ASN]
		if existing == nil {
			copyItem := item
			mergedByASN[item.ASN] = &copyItem
			continue
		}
		if existing.Organization == "" && item.Organization != "" {
			existing.Organization = item.Organization
		}
		if existing.PresumedGroup == "" && item.PresumedGroup != "" {
			existing.PresumedGroup = item.PresumedGroup
		}
		if existing.Country == "" && item.Country != "" {
			existing.Country = item.Country
		}
		if existing.Description == "" && item.Description != "" {
			existing.Description = item.Description
		}
		existing.IsKnownASN = existing.IsKnownASN || item.IsKnownASN
		existing.IsBYOIPOrLeased = existing.IsBYOIPOrLeased || item.IsBYOIPOrLeased
		existing.IsRussianIXPMember = existing.IsRussianIXPMember || item.IsRussianIXPMember
		existing.IsCorporateRelated = existing.IsCorporateRelated || item.IsCorporateRelated
		existing.IPv4Prefixes = researchStrings(existing.IPv4Prefixes, item.IPv4Prefixes)
		existing.IPv6Prefixes = researchStrings(existing.IPv6Prefixes, item.IPv6Prefixes)
		existing.DiscoverySources = researchStrings(existing.DiscoverySources, item.DiscoverySources)
		existing.DiscoveryReasons = researchStrings(existing.DiscoveryReasons, item.DiscoveryReasons)
		existing.AutomaticAdmission = false
	}
	mergedInputs := sortedDiscoveryInputs(mergedByASN)

	monitorTargets := make([]MonitorTarget, 0, len(allTargets))
	for _, t := range allTargets {
		monitorTargets = append(monitorTargets, MonitorTarget{
			ASN: t.asn, Layer: t.layer, Group: t.group, Class: t.class,
			Country: t.country, Entity: t.entity, Evidence: t.evidence,
			Note: t.note, Excluded: t.excluded,
		})
	}
	correlated := map[uint32]DiscoveryCandidateInput{}
	for _, item := range DiscoverConfirmedCorporateGroupRelated(mergedInputs, monitorTargets, guards) {
		correlated[item.ASN] = item
	}

	masksComplete := len(masks.Errors) == 0 && masks.RU != nil && masks.Private != nil && masks.Effective != nil && masks.Mandatory != nil && masks.Admission != nil
	suppressed, inactive, reviewable := 0, 0, 0

	existingRows, _ := discovery["candidates"].([]map[string]any)
	byASN := make(map[uint32]map[string]any, len(existingRows))
	for _, row := range existingRows {
		if asn, ok := row["asn"].(uint32); ok {
			byASN[asn] = row
		}
	}
	toEnqueue := make([]map[string]any, 0, len(mergedInputs))
	for _, in := range mergedInputs {
		if enriched, ok := correlated[in.ASN]; ok {
			in.PresumedGroup = enriched.PresumedGroup
			in.IsCorporateRelated = enriched.IsCorporateRelated
			in.DiscoverySources = researchStrings(in.DiscoverySources, enriched.DiscoverySources)
			in.DiscoveryReasons = researchStrings(in.DiscoveryReasons, enriched.DiscoveryReasons)
		}
		cats, rank := ClassifyDiscoveryPriority(in)
		row := map[string]any{
			"asn":                 in.ASN,
			"organization":        in.Organization,
			"presumed_group":      in.PresumedGroup,
			"discovery_sources":   in.DiscoverySources,
			"discovery_reasons":   in.DiscoveryReasons,
			"priority_categories": cats,
			"priority_rank":       rank,
			"evidence_status":     "INSUFFICIENT",
			"automatic_admission": false,
		}
		if in.Country != "" {
			row["registration_country"] = in.Country
		}
		if masksComplete {
			eval, err := EvaluateDiscoveryCandidateValue(in, masks, known, guards)
			if err != nil {
				return nil, fmt.Errorf("evaluate AS%d: %w", in.ASN, err)
			}
			row["discovery_evaluation"] = eval
			row["recommended_class"] = eval.RecommendedClass
			row["admission_mode"] = eval.AdmissionMode
			row["lifecycle_status"] = eval.LifecycleStatus
			row["pr_eligible"] = eval.PREligible
			row["noisy_pr_suppressed"] = eval.NoisyPRSuppressed
			if eval.MonitoringMode != "" {
				row["monitoring_mode"] = eval.MonitoringMode
			}
			if eval.Coverage != nil {
				row["coverage"] = eval.Coverage
			}
			if eval.NoisyPRSuppressed {
				suppressed++
			} else if eval.LifecycleStatus == "INACTIVE_MONITORING" {
				inactive++
			} else if eval.PREligible {
				reviewable++
			}
		}
		toEnqueue = append(toEnqueue, row)
		if prev := byASN[in.ASN]; prev != nil {
			prev["discovery_sources"] = researchStrings(prev["discovery_sources"], row["discovery_sources"])
			prev["discovery_reasons"] = researchStrings(prev["discovery_reasons"], row["discovery_reasons"])
			if mergedCats := researchStrings(prev["priority_categories"], row["priority_categories"]); len(mergedCats) > 0 {
				prev["priority_categories"] = mergedCats
			}
			if prevRank, err := researchCounter(prev["priority_rank"]); err != nil || prevRank == 0 || (rank > 0 && rank < prevRank) {
				prev["priority_rank"] = rank
			}
			if researchText(prev["organization"]) == "" && in.Organization != "" {
				prev["organization"] = in.Organization
			}
			if researchText(prev["presumed_group"]) == "" && in.PresumedGroup != "" {
				prev["presumed_group"] = in.PresumedGroup
			}
			if researchText(prev["registration_country"]) == "" && in.Country != "" {
				prev["registration_country"] = in.Country
			}
			for _, k := range []string{"discovery_evaluation", "recommended_class", "admission_mode", "lifecycle_status", "pr_eligible", "noisy_pr_suppressed", "monitoring_mode", "coverage"} {
				if row[k] != nil {
					prev[k] = row[k]
				}
			}
			prev["automatic_admission"] = false
		} else {
			existingRows = append(existingRows, row)
			byASN[in.ASN] = row
		}
	}
	discovery["candidates"] = existingRows
	if progress != nil && len(toEnqueue) > 0 {
		enqueueResearchCandidates(progress, toEnqueue, now)
	}
	return map[string]any{
		"sources":             sourcesUsed,
		"bgp_candidates":      bgpCount,
		"rir_candidates":      rirCount,
		"pub_candidates":      pubCount,
		"merged_candidates":   len(mergedInputs),
		"masks_complete":      masksComplete,
		"suppressed_covered":  suppressed,
		"inactive_monitoring": inactive,
		"reviewable":          reviewable,
		"automatic_admission": false,
	}, nil
}

func loadOfficialPublicationsDir(dir string) ([]OfficialPublication, error) {
	manifestPath := filepath.Join(dir, "manifest.json")
	if raw, err := os.ReadFile(manifestPath); err == nil {
		var entries []struct {
			Provider string `json:"provider"`
			Category string `json:"category"`
			Country  string `json:"country"`
			Format   string `json:"format"`
			ASN      uint32 `json:"asn"`
			File     string `json:"file"`
		}
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("parse manifest.json: %w", err)
		}
		pubs := make([]OfficialPublication, 0, len(entries))
		for _, e := range entries {
			if strings.TrimSpace(e.File) == "" {
				return nil, fmt.Errorf("manifest entry for %q missing file", e.Provider)
			}
			body, err := os.ReadFile(filepath.Join(dir, filepath.Base(e.File)))
			if err != nil {
				return nil, fmt.Errorf("read publication file %q: %w", e.File, err)
			}
			pubs = append(pubs, OfficialPublication{
				Provider: e.Provider,
				Category: e.Category,
				Country:  e.Country,
				Format:   e.Format,
				ASN:      e.ASN,
				Body:     strings.NewReader(string(body)),
			})
		}
		return pubs, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	pubs := []OfficialPublication{}
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(strings.ToLower(de.Name()), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			return nil, err
		}
		var doc struct {
			Provider     string   `json:"provider"`
			Category     string   `json:"category"`
			Country      string   `json:"country"`
			Format       string   `json:"format"`
			ASN          uint32   `json:"asn"`
			Prefixes     []string `json:"prefixes"`
			IPv4Prefixes []string `json:"ipv4_prefixes"`
			IPv6Prefixes []string `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse publication %s: %w", de.Name(), err)
		}
		format := doc.Format
		if format == "" {
			format = "json"
		}
		pubs = append(pubs, OfficialPublication{
			Provider: doc.Provider,
			Category: doc.Category,
			Country:  doc.Country,
			Format:   format,
			ASN:      doc.ASN,
			Body:     strings.NewReader(string(raw)),
		})
	}
	return pubs, nil
}
