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

	type observation struct {
		strong bool
		weak   map[uint32]int64
	}
	observed := map[netip.Prefix]*observation{}
	for _, input := range []struct {
		path   string
		family int
	}{{ris4, 4}, {ris6, 6}} {
		if err := bgpindex.VisitRISVisibility(input.path, input.family, func(p netip.Prefix, asn uint32, peers int64) {
			if peers <= 0 || !overlapsLost(p, lostPrefixes, lostSet) {
				return
			}
			o := observed[p]
			if o == nil {
				o = &observation{weak: map[uint32]int64{}}
				observed[p] = o
			}
			if peers >= 5 {
				o.strong = true
			} else if peers > o.weak[asn] {
				o.weak[asn] = peers
			}
		}); err != nil {
			return fmt.Errorf("RIS IPv%d: %w", input.family, err)
		}
	}
	prefixes := make([]netip.Prefix, 0, len(observed))
	for p, o := range observed {
		if !o.strong && len(o.weak) > 0 {
			prefixes = append(prefixes, p)
		}
	}
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	findings := []map[string]any{}
	for _, p := range prefixes {
		o := observed[p]
		asns := make([]uint32, 0, len(o.weak))
		for asn := range o.weak {
			asns = append(asns, asn)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		for _, asn := range asns {
			status, reason := check.Classify(p, asn)
			findings = append(findings, map[string]any{
				"prefix": p.String(), "asn": asn, "ris_peers": o.weak[asn],
				"status": status, "routeviews_evidence": reason, "review_required": true,
			})
		}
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
