package maint

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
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

// RunOperatorOriginAudit reports exact-prefix observations without modifying policy.
func RunOperatorOriginAudit(registry, archive, risDir, output string) error {
	f, err := os.Open(registry)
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
	idx, err := bgpindex.ReadOperatorOrigins(archive, risDir, targets)
	if err != nil {
		return err
	}
	report := map[string]any{"schema": "operator-origin-audit-v1", "checked_at": time.Now().UTC().Format(time.RFC3339), "advisory_only": true, "entries": len(entries), "findings": operatorDrift(entries, idx), "note": "Exact-prefix absence in a source does not establish global withdrawal."}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) == "" {
		return fmt.Errorf("missing output")
	}
	return os.WriteFile(output, append(raw, '\n'), 0600)
}
