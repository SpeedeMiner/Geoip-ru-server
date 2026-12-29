package maint

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/routeviews"
)

type operatorEntry struct {
	Prefix netip.Prefix
	ASN    uint32
}

func readOperatorEntries(r io.Reader) ([]operatorEntry, error) {
	c := csv.NewReader(r)
	c.Comma = '\t'
	header, err := c.Read()
	if err != nil {
		return nil, err
	}
	if len(header) != 3 && len(header) != 6 {
		return nil, fmt.Errorf("invalid operator columns")
	}
	cols := map[string]int{}
	for i, name := range header {
		if _, ok := cols[name]; ok {
			return nil, fmt.Errorf("duplicate column")
		}
		cols[name] = i
	}
	required := []string{"country", "prefix", "origin_asn"}
	if len(header) == 6 {
		required = append(required, "checked_on", "review_after", "evidence_url")
	}
	for _, name := range required {
		if _, ok := cols[name]; !ok {
			return nil, fmt.Errorf("missing %s", name)
		}
	}
	var entries []operatorEntry
	seen := map[netip.Prefix]bool{}
	for {
		row, err := c.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		p, err := bgpindex.ParseStrictPrefix(row[cols["prefix"]])
		if err != nil || seen[p] {
			return nil, fmt.Errorf("invalid or duplicate prefix")
		}
		asn, err := bgpindex.ParseASNToken(row[cols["origin_asn"]])
		if err != nil || asn == 0 {
			return nil, fmt.Errorf("invalid origin")
		}
		seen[p] = true
		entries = append(entries, operatorEntry{p, asn})
	}
	return entries, nil
}

func operatorDrift(entries []operatorEntry, index bgpindex.OperatorOrigins) []map[string]any {
	findings := []map[string]any{}
	for _, e := range entries {
		for _, source := range []struct {
			name    string
			origins []uint32
		}{{"ipverse", index.IPverse[e.Prefix]}, {"RIS", index.RIS[e.Prefix]}} {
			match := false
			for _, asn := range source.origins {
				if asn == e.ASN {
					match = true
				}
			}
			if match && len(source.origins) == 1 {
				continue
			}
			origins := append([]uint32{}, source.origins...)
			sort.Slice(origins, func(i, j int) bool { return origins[i] < origins[j] })
			kind := "ORIGIN_CHANGED"
			if len(origins) == 0 {
				kind = "EXACT_PREFIX_NOT_OBSERVED"
			} else if match {
				kind = "MULTIPLE_ORIGINS"
			}
			findings = append(findings, map[string]any{"prefix": e.Prefix.String(), "expected_asn": e.ASN, "source": source.name, "observed_origins": origins, "kind": kind, "advisory_only": true})
		}
	}
	return findings
}

// annotateWeakRIS adds independent evidence only when the reviewed origin is
// still visible below the RIS threshold and is absent from the strong set.
func annotateWeakRIS(entries []operatorEntry, index bgpindex.OperatorOrigins, findings []map[string]any, check *routeviews.Check) []map[string]any {
	byPrefix := make(map[netip.Prefix]operatorEntry, len(entries))
	for _, entry := range entries {
		byPrefix[entry.Prefix] = entry
	}
	queue := []map[string]any{}
	for _, finding := range findings {
		if finding["source"] != "RIS" {
			continue
		}
		prefix, err := netip.ParsePrefix(finding["prefix"].(string))
		if err != nil {
			continue
		}
		entry, ok := byPrefix[prefix]
		if !ok {
			continue
		}
		peers := index.WeakRIS[prefix][entry.ASN]
		if peers <= 0 || peers >= bgpindex.RISMinPeers {
			continue
		}
		strong := false
		for _, origin := range index.RIS[prefix] {
			strong = strong || origin == entry.ASN
		}
		if strong {
			continue
		}
		status, reason := check.Classify(prefix, entry.ASN)
		finding["kind"] = status
		finding["visibility_status"] = status
		finding["ris_peers"] = peers
		finding["routeviews_evidence"] = reason
		finding["review_required"] = true
		queue = append(queue, finding)
	}
	return queue
}

// RunOperatorOriginAudit reports exact-prefix observations without modifying policy.
func RunOperatorOriginAudit(registry, archive, risDir, output string) error {
	return RunOperatorOriginAuditWithOptions(OperatorOriginAuditOptions{Registry: registry, Archive: archive, RISDir: risDir, Output: output})
}

type OperatorOriginAuditOptions struct {
	Registry, Archive, RISDir, Output string
	EnqueueResearchStatePath          string
	DataDir                           string
}

func enqueueOperatorOriginFindings(report map[string]any, statePath, dataDir string, now time.Time) error {
	enqueued := []string{}
	findings, _ := report["findings"].([]map[string]any)
	if len(findings) == 0 {
		if raw, ok := report["findings"].([]any); ok {
			for _, item := range raw {
				if m, ok := item.(map[string]any); ok {
					findings = append(findings, m)
				}
			}
		}
	}
	if statePath == "" || len(findings) == 0 {
		report["enqueued_asns"] = enqueued
		return nil
	}
	if dataDir == "" {
		dataDir = ".github/data"
	}
	known, err := readReviewAfterGlobalASNs(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"))
	if err != nil {
		return fmt.Errorf("read managed ASN registries: %w", err)
	}
	state, err := loadResearchProgress(statePath)
	if err != nil {
		return err
	}
	candidates := state["candidates"].(map[string]any)
	unique := map[uint32]bool{}
	for _, finding := range findings {
		if finding["kind"] != "ORIGIN_CHANGED" {
			continue
		}
		origins := []uint32{}
		switch raw := finding["observed_origins"].(type) {
		case []uint32:
			origins = append(origins, raw...)
		case []any:
			for _, item := range raw {
				value, ok := item.(float64)
				if ok && value >= 1 && value <= 4294967295 && value == float64(uint32(value)) {
					origins = append(origins, uint32(value))
				}
			}
		}
		for _, asn := range origins {
			if asn == 0 {
				continue
			}
			key := strconv.FormatUint(uint64(asn), 10)
			if !known[key] && candidates[key] == nil {
				unique[asn] = true
			}
		}
	}
	rows := make([]map[string]any, 0, len(unique))
	for asn := range unique {
		rows = append(rows, map[string]any{"asn": asn, "organization": "", "presumed_group": "operator-origin-audit", "discovery_sources": []string{"operator_origin_audit"}, "discovery_source": "operator_origin_audit", "discovery_reasons": []string{"ORIGIN_CHANGED observed origin"}})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["asn"].(uint32) < rows[j]["asn"].(uint32) })
	if len(rows) > 0 {
		enqueueResearchCandidates(state, rows, now)
		if err := saveResearchProgress(statePath, state, now); err != nil {
			return err
		}
		for _, row := range rows {
			enqueued = append(enqueued, fmt.Sprintf("AS%d", row["asn"].(uint32)))
		}
	}
	report["enqueued_asns"] = enqueued
	return nil
}

func RunOperatorOriginAuditWithOptions(opts OperatorOriginAuditOptions) error {
	f, err := os.Open(opts.Registry)
	if err != nil {
		return err
	}
	entries, err := readOperatorEntries(f)
	f.Close()
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("empty operator registry")
	}
	targets := map[netip.Prefix]bool{}
	for _, e := range entries {
		targets[e.Prefix] = true
	}
	idx, err := bgpindex.ReadOperatorOrigins(opts.Archive, opts.RISDir, targets)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeviews.RunBudget)
	defer cancel()
	findings := operatorDrift(entries, idx)
	queue := annotateWeakRIS(entries, idx, findings, routeviews.NewCheck(ctx))
	report := map[string]any{"schema": "operator-origin-audit-v1", "checked_at": time.Now().UTC().Format(time.RFC3339), "advisory_only": true, "entries": len(entries), "findings": findings, "review_queue": queue, "note": "Withdrawal refers to the reviewed exact prefix/origin pair absent from both observed sources; it does not establish global withdrawal. No policy changes are made."}
	if err := enqueueOperatorOriginFindings(report, opts.EnqueueResearchStatePath, opts.DataDir, time.Now().UTC()); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if strings.TrimSpace(opts.Output) == "" {
		return fmt.Errorf("missing output")
	}
	return os.WriteFile(opts.Output, append(raw, '\n'), 0600)
}
