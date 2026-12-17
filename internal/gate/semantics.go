package gate

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const advisoryIP = "antifilter-ip.lst"

type SourceComparison struct {
	Source                  string   `json:"source"`
	Family                  int      `json:"family"`
	RoutingRole             string   `json:"routing_role"`
	PreviousAddresses       string   `json:"previous_addresses"`
	CurrentAddresses        string   `json:"current_addresses"`
	Added                   string   `json:"added"`
	Removed                 string   `json:"removed"`
	PreviousRecords         int      `json:"previous_records"`
	CurrentRecords          int      `json:"current_records"`
	Reasons                 []string `json:"reasons"`
	Blocking                bool     `json:"blocking"`
	NegativeEvidenceAllowed *bool    `json:"negative_evidence_allowed,omitempty"`
}

type SemanticReport struct {
	Rows                  []SourceComparison `json:"rows"`
	RoutingCriticalStatus string             `json:"routing_critical_status"`
	IntegrityStatus       string             `json:"integrity_status"`
	AdvisoryStatus        string             `json:"advisory_status"`
}

type sourcePair struct {
	Previous  string `json:"previous"`
	Candidate string `json:"candidate"`
	Raw       bool   `json:"raw"`
}

var sourceRoots = []string{
	"Telegram", "runetfreedom-static-telegram", "selected-origins", "selected-origin-labels",
	"RIS", "RIR", "W1ZARDZ", "Loyalsoldier",
	"davoyan-geoip.dat", "grimbird-geoip.dat", "hydra-geoip.dat", "v2fly-geoip.dat",
	"v2fly-geoip.dat.sha256sum", "loyalsoldier-by.dat", "loyalsoldier-private.dat", "loyalsoldier-ru.dat",
	"escapingworm-operator-cidr.txt", "w1zardz-ru-ipv4.txt", "kyoresuas-ru-standard-ipv4.txt",
	"kyoresuas-ru-standard-ipv6.txt", "kyoresuas-services.json", "telegram-official-cidrs.txt",
	"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
	"delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
	"iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz", advisoryIP, "antifilter-subnet.lst",
	"geoip_RU_v38_approved_blocked_baseline.txt", "geoip_RU_v38_pinned_antifilter-ip.lst",
	"geoip_RU_v38_pinned_antifilter-ipresolve.lst", "geoip_RU_v38_pinned_antifilter-subnet.lst",
}

func compareInventory(path string) (*SemanticReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pairs map[string]sourcePair
	if err := json.Unmarshal(raw, &pairs); err != nil || len(pairs) == 0 {
		return nil, fmt.Errorf("invalid or empty materialized source inventory")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	report := &SemanticReport{RoutingCriticalStatus: "PASS", IntegrityStatus: "PASS", AdvisoryStatus: "PASS"}
	var names []string
	for name := range pairs {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		pair := pairs[name]
		base, _, _ := strings.Cut(name, ":")
		if !slices.Contains(sourceRoots, base) {
			return nil, failure(3, "UNKNOWN_SOURCE_CLASS: %s", name)
		}
		old, err := readInventory(root, pair.Previous)
		if err != nil {
			return nil, fmt.Errorf("previous %s: %w", name, err)
		}
		now, err := readInventory(root, pair.Candidate)
		if err != nil {
			return nil, fmt.Errorf("candidate %s: %w", name, err)
		}
		for _, family := range []int{4, 6} {
			row := sourceRow(name, family, old, now, pair.Raw)
			report.Rows = append(report.Rows, row)
			switch {
			case row.Blocking:
				if row.RoutingRole == "ROUTING_CRITICAL" {
					report.RoutingCriticalStatus = "FAIL"
				}
				if row.RoutingRole != "ROUTING_CRITICAL" || slices.Contains(row.Reasons, "RECORD_COUNT_COLLAPSE") ||
					slices.Contains(row.Reasons, "ADDRESS_FAMILY_CHANGED") || slices.Contains(row.Reasons, "NEW_OVERBROAD_PREFIX") {
					report.IntegrityStatus = "FAIL"
				}
			case row.NegativeEvidenceAllowed != nil:
				report.AdvisoryStatus = "DEGRADED"
			}
		}
	}
	if report.RoutingCriticalStatus == "FAIL" || report.IntegrityStatus == "FAIL" {
		report.AdvisoryStatus = "PASS"
		for i := range report.Rows {
			report.Rows[i].NegativeEvidenceAllowed = nil
		}
		return report, failure(3, "MANDATORY_SEMANTIC_DRIFT")
	}
	return report, nil
}

func readInventory(root *os.Root, path string) (map[netip.Prefix]bool, error) {
	if !filepath.IsLocal(path) {
		return nil, fmt.Errorf("source inventory path must be local")
	}
	f, err := root.Open(filepath.FromSlash(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("nonregular source inventory")
	}
	result := map[netip.Prefix]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid or overbroad CIDR %q", line)
		}
		result[p] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("empty source inventory")
	}
	return result, nil
}

func sourceRow(name string, family int, old, now map[netip.Prefix]bool, raw bool) SourceComparison {
	before, after, broad := sourceIntervals(family, old, now)
	prior, _ := ipset.FromPrefixes(before)
	current, _ := ipset.FromPrefixes(after)
	added, removed := current.Diff(prior)
	row := SourceComparison{Source: name, Family: family, RoutingRole: "ROUTING_CRITICAL",
		PreviousRecords: len(before), CurrentRecords: len(after), Reasons: []string{}}
	if family == 4 {
		row.PreviousAddresses, row.CurrentAddresses = prior.V4.Count(), current.V4.Count()
		row.Added, row.Removed = added.V4.Count(), removed.V4.Count()
	} else {
		row.PreviousAddresses, row.CurrentAddresses = prior.V6.Count(), current.V6.Count()
		row.Added, row.Removed = added.V6.Count(), removed.V6.Count()
	}
	pinned := strings.HasPrefix(name, "geoip_RU_v38_")
	if name == advisoryIP {
		row.RoutingRole = "ADVISORY"
	} else if pinned {
		row.RoutingRole = "HISTORICAL_EVIDENCE"
	}
	if (!added.IsEmpty() || !removed.IsEmpty()) && len(after) < (len(before)+1)/2 {
		row.Reasons = append(row.Reasons, "RECORD_COUNT_COLLAPSE")
	}
	if prior.IsEmpty() != current.IsEmpty() {
		row.Reasons = append(row.Reasons, "ADDRESS_FAMILY_CHANGED")
	}
	if scaledAbove(row.Added, 2, row.PreviousAddresses) {
		row.Reasons = append(row.Reasons, "EXCESSIVE_EXPANSION")
	}
	if scaledAbove(row.Removed, 10, row.PreviousAddresses) {
		row.Reasons = append(row.Reasons, "EXCESSIVE_LOSS")
	}
	protected := name == "Telegram" || name == "Loyalsoldier:PRIVATE"
	if raw {
		protected = pinned || strings.HasPrefix(name, "iana-") ||
			name == "loyalsoldier-private.dat:PRIVATE" || name == "telegram-official-cidrs.txt"
	}
	if protected && !removed.IsEmpty() {
		row.Reasons = append(row.Reasons, "PROTECTED_SEGMENT_LOST")
	}
	if raw && broad {
		row.Reasons = append(row.Reasons, "NEW_OVERBROAD_PREFIX")
	}
	if raw && pinned && !added.IsEmpty() {
		row.Reasons = append(row.Reasons, "PINNED_SEGMENT_CHANGED")
	}
	if name == advisoryIP && family == 4 && row.PreviousAddresses != "0" && slices.Equal(row.Reasons, []string{"EXCESSIVE_LOSS"}) {
		allowed := false
		row.NegativeEvidenceAllowed = &allowed
	} else {
		row.Blocking = len(row.Reasons) != 0
	}
	return row
}

func sourceIntervals(family int, old, now map[netip.Prefix]bool) (before, after []netip.Prefix, broad bool) {
	minimumBits := 8
	if family == 6 {
		minimumBits = 16
	}
	for prefix := range old {
		if prefix.Addr().Is4() == (family == 4) {
			before = append(before, prefix)
		}
	}
	for prefix := range now {
		if prefix.Addr().Is4() == (family == 4) {
			after = append(after, prefix)
			broad = broad || (prefix.Bits() < minimumBits && !old[prefix])
		}
	}
	return
}

func scaledAbove(value string, multiplier int64, limit string) bool {
	part, _ := new(big.Int).SetString(value, 10)
	baseline, _ := new(big.Int).SetString(limit, 10)
	return part.Mul(part, big.NewInt(multiplier)).Cmp(baseline) > 0
}
