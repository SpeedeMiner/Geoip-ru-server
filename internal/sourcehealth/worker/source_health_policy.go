package worker

import (
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strings"
)

// These rows retain the F-043-v2 report fields used by the publication gate.
type healthCIDRRow struct {
	Source                  string   `json:"source"`
	Family                  int      `json:"family"`
	PreviousAddresses       string   `json:"previous_addresses"`
	CurrentAddresses        string   `json:"current_addresses"`
	Added                   string   `json:"added"`
	Removed                 string   `json:"removed"`
	PreviousRecords         int      `json:"previous_records"`
	CurrentRecords          int      `json:"current_records"`
	Reasons                 []string `json:"reasons"`
	NeedsReview             bool     `json:"needs_review"`
	AffectedIntervalsDigest string   `json:"affected_intervals_digest"`

	BlockingReasons *[]string           `json:"blocking_reasons,omitempty"`
	Warnings        []healthCIDRWarning `json:"warnings,omitempty"`
}

type healthCIDRWarning struct {
	ReasonCode string `json:"reason_code"`
}

type healthSentinelRow struct {
	Source           string   `json:"source"`
	Family           int      `json:"family"`
	Check            string   `json:"check"`
	PreviousControls int      `json:"previous_controls"`
	LostControls     int      `json:"lost_controls"`
	Reasons          []string `json:"reasons"`
	NeedsReview      bool     `json:"needs_review"`
}

type healthRecordRow struct {
	Source          string   `json:"source"`
	Family          string   `json:"family"`
	PreviousRecords int      `json:"previous_records"`
	CurrentRecords  int      `json:"current_records"`
	AddedRecords    int      `json:"added_records"`
	RemovedRecords  int      `json:"removed_records"`
	Reasons         []string `json:"reasons"`
	NeedsReview     bool     `json:"needs_review"`
}

func scaledHealthCountAbove(value string, factor int64, baseline string) bool {
	// Counts come from intervalSet.size and can exceed uint64 for IPv6.
	n, _ := new(big.Int).SetString(value, 10)
	limit, _ := new(big.Int).SetString(baseline, 10)
	return n.Mul(n, big.NewInt(factor)).Cmp(limit) > 0
}

func assessHealthCIDR(delta healthSourceDelta, raw bool) healthCIDRRow {
	name := delta.Source
	protected := name == "Telegram" || name == "Loyalsoldier:PRIVATE" || name == "IANA:PRIVATE"
	pinned := raw && strings.HasPrefix(name, "geoip_RU_v38_")
	if raw {
		protected = pinned || strings.HasPrefix(name, "iana-") ||
			name == "loyalsoldier-private.dat:PRIVATE" || name == "telegram-official-cidrs.txt"
	}
	pool := strings.HasPrefix(name, "delegated-") &&
		(strings.HasSuffix(name, ":available") || strings.HasSuffix(name, ":reserved"))
	added, removed := delta.Added != "0", delta.Removed != "0"
	reasons := []string{}
	if (added || removed) && delta.CurrentRecords*2 < delta.PreviousRecords {
		reasons = append(reasons, "RECORD_COUNT_COLLAPSE")
	}
	if (delta.PreviousAddresses == "0") != (delta.CurrentAddresses == "0") {
		reasons = append(reasons, "ADDRESS_FAMILY_CHANGED")
	}
	if scaledHealthCountAbove(delta.Added, 2, delta.PreviousAddresses) {
		reasons = append(reasons, "EXCESSIVE_EXPANSION")
	}
	if scaledHealthCountAbove(delta.Removed, 10, delta.PreviousAddresses) {
		reasons = append(reasons, "EXCESSIVE_LOSS")
	}
	if protected && removed {
		reasons = append(reasons, "PROTECTED_SEGMENT_LOST")
	}
	if raw && delta.NewBroad && !pool {
		reasons = append(reasons, "NEW_OVERBROAD_PREFIX")
	}
	if pinned && added {
		reasons = append(reasons, "PINNED_SEGMENT_CHANGED")
	}
	row := healthCIDRRow{
		Source: name, Family: delta.Family,
		PreviousAddresses: delta.PreviousAddresses, CurrentAddresses: delta.CurrentAddresses,
		Added: delta.Added, Removed: delta.Removed,
		AffectedIntervalsDigest: delta.AffectedIntervalsDigest,
		PreviousRecords:         delta.PreviousRecords, CurrentRecords: delta.CurrentRecords,
		Reasons: reasons, NeedsReview: len(reasons) != 0,
	}
	if pool {
		blocking := []string{}
		for _, reason := range reasons {
			switch reason {
			case "EXCESSIVE_EXPANSION", "EXCESSIVE_LOSS", "RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED":
				row.Warnings = append(row.Warnings, healthCIDRWarning{ReasonCode: reason})
			default:
				blocking = append(blocking, reason)
			}
		}
		if len(row.Warnings) != 0 || len(blocking) != 0 {
			row.BlockingReasons = &blocking
		}
		row.NeedsReview = len(blocking) != 0
	}
	return row
}

func assessHealthInventory(deltas []healthSourceDelta, raw bool) ([]healthCIDRRow, []healthSentinelRow) {
	rows := make([]healthCIDRRow, 0, len(deltas))
	sentinels := []healthSentinelRow{}
	for _, delta := range deltas {
		rows = append(rows, assessHealthCIDR(delta, raw))
		if delta.HasSentinels {
			reasons := []string{}
			if delta.LostSentinels != 0 {
				reasons = append(reasons, "PROTECTED_SENTINEL_LOST")
			}
			sentinels = append(sentinels, healthSentinelRow{
				Source: delta.Source, Family: delta.Family, Check: "sentinels",
				PreviousControls: delta.PreviousSentinels, LostControls: delta.LostSentinels,
				Reasons: reasons, NeedsReview: delta.LostSentinels != 0,
			})
		}
	}
	return rows, sentinels
}

func assessHealthRecords(deltas map[string]healthRecordDelta) []healthRecordRow {
	rows := make([]healthRecordRow, 0, len(deltas))
	for _, name := range slices.Sorted(maps.Keys(deltas)) {
		delta := deltas[name]
		reasons := []string{}
		if delta.Current == 0 || delta.Added*2 > delta.Previous || delta.Removed*10 > delta.Previous {
			reasons = append(reasons, "RECORD_ASSIGNMENT_DRIFT")
		}
		rows = append(rows, healthRecordRow{
			Source: name, Family: "record",
			PreviousRecords: delta.Previous, CurrentRecords: delta.Current,
			AddedRecords: delta.Added, RemovedRecords: delta.Removed,
			Reasons: reasons, NeedsReview: len(reasons) != 0,
		})
	}
	return rows
}

type healthRISUnknownRow struct {
	Source            string   `json:"source"`
	Family            int      `json:"family"`
	SemanticStatus    string   `json:"semantic_status"`
	PreviousAvailable bool     `json:"previous_available"`
	CurrentAvailable  bool     `json:"current_available"`
	Reasons           []string `json:"reasons"`
	NeedsReview       bool     `json:"needs_review"`
}

type healthRISRow struct {
	Source                  string   `json:"source"`
	Family                  int      `json:"family"`
	SemanticStatus          string   `json:"semantic_status"`
	PreviousRecords         int      `json:"previous_records"`
	CurrentRecords          int      `json:"current_records"`
	Added                   string   `json:"added"`
	Removed                 string   `json:"removed"`
	Reasons                 []string `json:"reasons"`
	NeedsReview             bool     `json:"needs_review"`
	AffectedIntervalsDigest string   `json:"affected_intervals_digest"`
}

type healthRISWarning struct {
	ReasonCode string `json:"reason_code"`
	Records    int    `json:"records"`
}

type healthRISBroadRow struct {
	healthRISRow
	BlockingReasons []string           `json:"blocking_reasons"`
	Warnings        []healthRISWarning `json:"warnings"`
}

func assessHealthRIS(family int, delta healthRISDelta, evidence [2]map[risKey]risPeerCount, assignments map[risKey]bool, guardASNs map[uint32]bool) []any {
	if !delta.PreviousAvailable || !delta.CurrentAvailable {
		return []any{healthRISUnknownRow{
			Source: "RIS", Family: family, SemanticStatus: "UNKNOWN",
			PreviousAvailable: delta.PreviousAvailable, CurrentAvailable: delta.CurrentAvailable,
			Reasons: []string{"RIS_EVIDENCE_UNAVAILABLE"},
		}}
	}
	rows := make([]any, 0, len(delta.Groups))
	for i, group := range delta.Groups {
		label := [...]string{"strong", "weak", "broad"}[i]
		row := healthRISRow{
			Source: "RIS:" + label, Family: family, SemanticStatus: "CHECKED",
			PreviousRecords: group.PreviousRecords, CurrentRecords: group.CurrentRecords,
			Added: group.Added, Removed: group.Removed, Reasons: []string{},
			AffectedIntervalsDigest: group.AffectedIntervalsDigest,
		}
		switch {
		case label == "broad" && family == 6:
			rows = append(rows, assessBroadIPv6RIS(row, evidence, assignments, guardASNs))
			continue
		case label == "broad":
			if group.NewBroad {
				row.Reasons = append(row.Reasons, "NEW_OVERBROAD_RIS_PREFIX")
			}
		default:
			if scaledHealthCountAbove(group.Added, 2, group.PreviousAddresses) {
				row.Reasons = append(row.Reasons, "EXCESSIVE_EXPANSION")
			}
			if scaledHealthCountAbove(group.Removed, 10, group.PreviousAddresses) {
				row.Reasons = append(row.Reasons, "EXCESSIVE_LOSS")
			}
			if (group.Added != "0" || group.Removed != "0" || group.CurrentRecords == 0) && group.CurrentRecords*2 < group.PreviousRecords {
				row.Reasons = append(row.Reasons, "RECORD_COUNT_COLLAPSE")
			}
		}
		if len(row.Reasons) != 0 {
			row.SemanticStatus, row.NeedsReview = "FAIL", true
		}
		rows = append(rows, row)
	}
	return rows
}

func assessBroadIPv6RIS(row healthRISRow, evidence [2]map[risKey]risPeerCount, assignments map[risKey]bool, guardASNs map[uint32]bool) healthRISBroadRow {
	result := healthRISBroadRow{healthRISRow: row, BlockingReasons: []string{}, Warnings: []healthRISWarning{}}
	var byPrefix [2]map[netip.Prefix]map[uint32]string
	for i, table := range evidence {
		byPrefix[i] = make(map[netip.Prefix]map[uint32]string)
		for key, peers := range table {
			origins := byPrefix[i][key.prefix]
			if origins == nil {
				origins = make(map[uint32]string)
				byPrefix[i][key.prefix] = origins
			}
			origins[key.asn] = peers.String()
		}
	}
	complete := len(byPrefix[0]) == row.PreviousRecords && len(byPrefix[1]) == row.CurrentRecords
	if !complete {
		result.BlockingReasons = append(result.BlockingReasons, "RIS_BROAD_EVIDENCE_INCOMPLETE")
	}
	for prefix, old := range byPrefix[0] {
		if now, found := byPrefix[1][prefix]; found && !maps.Equal(old, now) {
			result.BlockingReasons = append(result.BlockingReasons, "RIS_BROAD_ORIGIN_EVIDENCE_CHANGED")
			break
		}
	}
	for _, change := range []struct {
		side   int
		reason string
	}{{1, "NEW_OVERBROAD_RIS_PREFIX"}, {0, "REMOVED_OVERBROAD_RIS_PREFIX"}} {
		total, safe := 0, 0
		for prefix, origins := range byPrefix[change.side] {
			if _, found := byPrefix[1-change.side][prefix]; found {
				continue
			}
			total++
			if !complete || assignments == nil || len(guardASNs) == 0 || len(origins) != 1 {
				continue
			}
			for asn := range origins {
				key := risKey{prefix, asn}
				peers := evidence[change.side][key]
				if asn != 0 && peers.wide == nil && peers.small > 0 && peers.small < healthMinPeers &&
					!guardASNs[asn] && !assignments[key] {
					safe++
				}
			}
		}
		if total != 0 {
			result.Reasons = append(result.Reasons, change.reason)
		}
		if safe != 0 {
			result.Warnings = append(result.Warnings, healthRISWarning{change.reason, safe})
		}
		if safe < total {
			result.BlockingReasons = append(result.BlockingReasons, change.reason)
		}
	}
	for _, reason := range result.BlockingReasons {
		if !slices.Contains(result.Reasons, reason) {
			result.Reasons = append(result.Reasons, reason)
		}
	}
	if len(result.BlockingReasons) != 0 {
		result.SemanticStatus, result.NeedsReview = "FAIL", true
	} else if len(result.Warnings) != 0 {
		result.SemanticStatus = "WARNING"
	}
	return result
}
