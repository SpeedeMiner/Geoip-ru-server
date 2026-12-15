package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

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

func monitorASN(target asnMonitorTarget, guarded bool, hard ipset.Space, prev *asnSnapshot, fetch auditJSONFetcher) asnMonitorRow {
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
		var newPrefixes []string
		for _, p := range append(append([]string{}, snap.IPv4...), snap.IPv6...) {
			if !oldPrefixes[p] && !target.excluded[p] {
				newPrefixes = append(newPrefixes, p)
			}
		}
		if len(newPrefixes) > 0 {
			risk := "MEDIUM"
			if target.layer == "VERIFIED_SERVICE_OVERLAY" {
				risk = "HIGH"
			}
			add("NEW_PREFIXES_DETECTED", "CONFIRMED_CHANGE", risk, fmt.Sprintf("%d new prefix(es)", len(newPrefixes)))
			for _, prefix := range newPrefixes[:min(len(newPrefixes), 3)] {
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
					add("MOAS_OR_ORIGIN_CHANGE", "CONFIRMED_CHANGE", "HIGH", "RIPEstat reports a conflicting origin for "+prefix)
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

func buildASNMonitoring(ctx context.Context, targets []asnMonitorTarget, guards map[uint32]bool, hard ipset.Space, previous map[uint32]*asnSnapshot, fetch auditJSONFetcher) map[string]any {
	rows := []asnMonitorRow{}
	unavailable, alerts := 0, 0
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		row := monitorASN(target, guards[target.asn], hard, previous[target.asn], fetch)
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

// RunASNAudit runs advisory monitoring, discovery and bounded research collection.
func RunASNAudit(statePath, releaseDir, outPath, summaryPath, progressPath string, maxMonitor, maxResearch int, findingsPath ...string) error {
	targets, guards, err := readASNMonitorTargets(".github/data")
	if err != nil {
		return err
	}
	if maxMonitor < 0 {
		return fmt.Errorf("invalid max-monitor")
	}
	if maxResearch < 0 {
		return fmt.Errorf("invalid max-research")
	}
	var progress map[string]any
	if progressPath != "" {
		if err := researchProgressPath(progressPath, statePath, outPath, summaryPath); err != nil {
			return err
		}
		progress, err = loadResearchProgress(progressPath)
		if err != nil {
			return err
		}
	}
	var findings map[string]any
	var findingPath string
	if len(findingsPath) > 0 && findingsPath[0] != "" {
		findingPath = findingsPath[0]
		if err := researchProgressPath(findingPath, statePath, outPath, summaryPath, progressPath); err != nil {
			return err
		}
		findings, err = loadFindingsProgress(findingPath)
		if err != nil {
			return err
		}
	}
	allTargets := targets
	if maxMonitor > 0 && maxMonitor < len(targets) {
		targets = targets[:maxMonitor]
	}
	previous := map[uint32]*asnSnapshot{}
	baselineStatus := "MISSING_OR_EXPIRED"
	if raw, err := os.ReadFile(filepath.Join(filepath.Dir(statePath), "asn_audit_prev.json")); err == nil {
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
	var hard ipset.Space
	hardStatus := "MISSING"
	if releaseDir != "" {
		prefixes, _, invalid, err := replay.ReadBlockedFeed(filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
		if err == nil {
			if invalid != 0 || len(prefixes) == 0 {
				return fmt.Errorf("invalid published effective exclusions")
			}
			hard, err = ipset.FromPrefixes(prefixes)
			if err != nil {
				return err
			}
			hardStatus = "LOADED"
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := auditFetcher(ctx, client)
	now := time.Now().UTC()
	discovery, err := discoverASNSeedsPage(ctx, allTargets, guards, fetch, 20, progressPath, progress, now)
	if err != nil {
		return err
	}
	monitoring := buildASNMonitoring(ctx, targets, guards, hard, previous, fetch)
	known := map[uint32]bool{}
	for _, target := range allTargets {
		known[target.asn] = true
	}
	var effective *ipset.Space
	if hardStatus == "LOADED" {
		effective = &hard
	}
	masks := loadResearchCoverage(releaseDir, effective)
	monitoring["baseline_status"] = baselineStatus
	monitoring["effective_exclusions_status"] = hardStatus
	if hardStatus != "LOADED" && (monitoring["status"] == "PASS" || monitoring["status"] == "REVIEW_REQUIRED") {
		monitoring["status"] = "PARTIAL_SOURCE_UNAVAILABLE"
	}
	var findingsSummary map[string]any
	if findings != nil {
		layers, layerErr := loadFindingLayers(releaseDir, ".github/data", masks)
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
	var research map[string]any
	lifecycle := "local progress disabled"
	if progress == nil {
		research = buildASNResearch(ctx, discovery, fetch, maxResearch, known, guards, masks)
	} else {
		research, err = runPersistentASNResearch(ctx, progressPath, progress, fetch, maxResearch, known, guards, masks, now)
		if err != nil {
			return err
		}
		lifecycle = "isolated local progress; no managed state writer"
	}
	report := map[string]any{"schema": "v42-asn-audit-v1", "generated_at": time.Now().UTC().Format(time.RFC3339), "baseline_status": baselineStatus, "monitoring": monitoring, "discovery": discovery, "research": research, "status": "INCOMPLETE_MIGRATION"}
	if findingsSummary != nil {
		report["findings_lifecycle"] = findingsSummary
	}
	if err := writeJSON(outPath, report); err != nil {
		return err
	}
	if summaryPath != "" {
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(f, "## v42 ASN Audit\n\n- Monitoring: %s (%d/%d)\n- Effective exclusions: %s\n- Discovery: %s\n- Research/classification: %s (%d/%d); coverage input errors: %d; %s\n", monitoring["status"], monitoring["total_monitored"], monitoring["total_targets"], hardStatus, discovery["status"], research["status"], research["collected"], research["total_candidates"], len(masks.errors), lifecycle)
		if err == nil && findingsSummary != nil {
			_, err = fmt.Fprintf(f, "- Findings lifecycle: total=%d, new=%d, changed=%d, expected=%d, resolved=%d, policy violations=%d (isolated MANUAL_REVIEW)\n", findingsSummary["findings_total"], findingsSummary["new_findings"], findingsSummary["changed_findings"], findingsSummary["expected_findings"], findingsSummary["resolved_findings"], findingsSummary["policy_violations"])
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
				if strings.EqualFold(key, "org") && discoveryORG.FindString(value) == value && value != "" {
					add(value, asn, seedGroups[asn])
				} else if strings.EqualFold(key, "mnt-by") && value != "" {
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
		if err := saveResearchProgress(progressPath, progress, now); err != nil {
			return nil, err
		}
	}
	type candidate struct {
		group, sources, reasons map[string]bool
		organization            string
	}
	found := map[uint32]*candidate{}
	candidateRows := func() []map[string]any {
		asns := make([]uint32, 0, len(found))
		for asn := range found {
			asns = append(asns, asn)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		candidates := []map[string]any{}
		for _, asn := range asns {
			c := found[asn]
			candidates = append(candidates, map[string]any{"asn": asn, "organization": c.organization, "presumed_group": strings.Join(sortedKeys(c.group), ", "), "discovery_sources": sortedKeys(c.sources), "discovery_reasons": sortedKeys(c.reasons), "evidence_status": "INSUFFICIENT", "automatic_admission": false})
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
			traversed := (index-start+len(units))%len(units) + 1
			advanceDiscoveryCursor(progress, units, unitHash, start, traversed, 1, now)
			start = (index + 1) % len(units)
		}
		// A handle completion and all its discovered candidates share one
		// atomic checkpoint; interruption cannot consume unpersisted work.
		enqueueResearchCandidates(progress, candidateRows(), now)
		syncDiscoveryHistory(progress, history)
		return saveResearchProgress(progressPath, progress, now)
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
		if len(rows) > 100 && attr == "mnt-by" {
			skipped = append(skipped, handle)
			if progress != nil {
				entry := history[handle].(map[string]any)
				entry["attr"], entry["count"] = attr, len(rows)
			}
			if err := checkpoint(handle, "permanently_skipped", "", wasRetry); err != nil {
				return nil, err
			}
			continue
		}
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
			name, descr := "", ""
			for _, item := range items {
				entry, _ := item.(map[string]any)
				v, _ := entry["value"].(string)
				switch entry["name"] {
				case attr:
					matched = matched || strings.EqualFold(v, handle)
				case "as-name":
					name = v
				case "descr":
					descr = v
				}
			}
			if !matched {
				continue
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
