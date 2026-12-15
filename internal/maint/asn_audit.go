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
		targets = append(targets, asnMonitorTarget{asn: asn, layer: "CORPORATE", group: row.Group, class: policy[asn].Class})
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

// RunASNAudit runs advisory monitoring; discovery and findings lifecycle are not yet accepted.
func RunASNAudit(statePath, releaseDir, outPath, summaryPath string, maxMonitor int) error {
	targets, guards, err := readASNMonitorTargets(".github/data")
	if err != nil {
		return err
	}
	if maxMonitor < 0 {
		return fmt.Errorf("invalid max-monitor")
	}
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
	monitoring := buildASNMonitoring(ctx, targets, guards, hard, previous, auditFetcher(ctx, client))
	monitoring["baseline_status"] = baselineStatus
	monitoring["effective_exclusions_status"] = hardStatus
	if hardStatus != "LOADED" && monitoring["status"] == "PASS" {
		monitoring["status"] = "PARTIAL_SOURCE_UNAVAILABLE"
	}
	report := map[string]any{"schema": "v42-asn-audit-v1", "generated_at": time.Now().UTC().Format(time.RFC3339), "baseline_status": baselineStatus, "monitoring": monitoring, "discovery": map[string]any{"status": "NOT_MIGRATED", "candidates": []any{}}, "status": "INCOMPLETE_MIGRATION"}
	if err := writeJSON(outPath, report); err != nil {
		return err
	}
	if summaryPath != "" {
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(f, "## v42 ASN Audit\n\n- Monitoring: %s (%d/%d)\n- Effective exclusions: %s\n- Discovery and lifecycle: not migrated\n", monitoring["status"], monitoring["total_monitored"], monitoring["total_targets"], hardStatus)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}
