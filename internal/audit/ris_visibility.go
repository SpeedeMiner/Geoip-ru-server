package audit

import (
	"context"
	"fmt"
	"net/netip"
	"sort"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/routeviews"
)

// RunRISVisibilityAudit explains previously covered space lost from the
// candidate when the exact RIS announcement remains below five peers.
func RunRISVisibilityAudit(previous, candidate, ris4, ris6, output string) error {
	ctx, cancel := context.WithTimeout(context.Background(), routeviews.RunBudget)
	defer cancel()
	return runRISVisibilityAudit(previous, candidate, ris4, ris6, output, routeviews.NewCheck(ctx))
}

func runRISVisibilityAudit(previous, candidate, ris4, ris6, output string, check *routeviews.Check) error {
	before, _, err := gate.ReadStrictDAT(previous)
	if err != nil {
		return fmt.Errorf("previous DAT: %w", err)
	}
	after, _, err := gate.ReadStrictDAT(candidate)
	if err != nil {
		return fmt.Errorf("candidate DAT: %w", err)
	}
	if before["RU"].IsEmpty() || after["RU"].IsEmpty() {
		return fmt.Errorf("missing RU coverage")
	}
	lost := before["RU"].Subtract(after["RU"])
	lostPrefixes := lost.ToCIDRs()
	lostSet := make(map[netip.Prefix]bool, len(lostPrefixes))
	for _, p := range lostPrefixes {
		lostSet[p] = true
	}

	type origin struct {
		prefix netip.Prefix
		asn    uint32
	}
	// Keep the maximum peer count for each exact prefix/origin pair.
	// A strong origin must not suppress a different weak origin of a MOAS.
	observed := map[origin]int64{}
	for _, input := range []struct {
		path   string
		family int
	}{{ris4, 4}, {ris6, 6}} {
		if err := bgpindex.VisitRISVisibility(input.path, input.family, func(p netip.Prefix, asn uint32, peers int64) {
			if peers <= 0 || !overlapsLost(p, lostPrefixes, lostSet) {
				return
			}
			key := origin{prefix: p, asn: asn}
			if peers > observed[key] {
				observed[key] = peers
			}
		}); err != nil {
			return fmt.Errorf("RIS IPv%d: %w", input.family, err)
		}
	}
	weak := make([]origin, 0)
	for key, peers := range observed {
		if peers < 5 {
			weak = append(weak, key)
		}
	}
	sort.Slice(weak, func(i, j int) bool {
		if weak[i].prefix != weak[j].prefix {
			return weak[i].prefix.String() < weak[j].prefix.String()
		}
		return weak[i].asn < weak[j].asn
	})
	findings := []map[string]any{}
	for _, key := range weak {
		status, reason := check.Classify(key.prefix, key.asn)
		findings = append(findings, map[string]any{
			"prefix": key.prefix.String(), "asn": key.asn, "ris_peers": observed[key],
			"status": status, "routeviews_evidence": reason, "review_required": true,
		})
	}
	return writeJSONFile(output, map[string]any{
		"schema": "ris-visibility-audit-v1", "advisory_only": true,
		"findings": findings, "review_queue": findings,
		"note": "Statuses describe the exact prefix/origin in the observed collectors. Withdrawal is not proof of global unreachability.",
	})
}

func overlapsLost(p netip.Prefix, prefixes []netip.Prefix, set map[netip.Prefix]bool) bool {
	for bits := p.Bits(); bits >= 0; bits-- {
		if set[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return true
		}
	}
	i := sort.Search(len(prefixes), func(i int) bool {
		return prefixes[i].Addr().Compare(p.Addr()) >= 0
	})
	return i < len(prefixes) && p.Contains(prefixes[i].Addr())
}
