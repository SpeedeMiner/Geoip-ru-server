package maint

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type findingLayers struct {
	prefixes map[string][]netip.Prefix
	spaces   map[string]ipset.Space
	all      ipset.Space
	ready    bool
}

func buildFindingLayers(prefixes map[string][]netip.Prefix) (findingLayers, error) {
	out := findingLayers{prefixes: prefixes, spaces: map[string]ipset.Space{}}
	for cat, nets := range prefixes {
		sp, err := ipset.FromPrefixes(nets)
		if err != nil {
			return findingLayers{}, err
		}
		out.spaces[cat] = sp
		out.all = out.all.Union(sp)
	}
	out.ready = true
	return out, nil
}

// Preserve prefix-level provenance (not just a collapsed union) for Python fingerprints.
func loadFindingLayers(releaseDir, dataDir string, masks researchCoverageMasks) (findingLayers, error) {
	if len(masks.errors) != 0 || masks.ru == nil || masks.private == nil || masks.effective == nil || masks.mandatory == nil || masks.admission == nil {
		return findingLayers{}, fmt.Errorf("findings coverage inputs unavailable")
	}
	layers := map[string][]netip.Prefix{"private": masks.private.ToCIDRs()}
	seen := map[netip.Prefix]bool{}
	parse := func(path string, tsv bool, visit func(netip.Prefix, string)) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || (tsv && i == 0) {
				continue
			}
			token, prov, _ := strings.Cut(line, "#")
			if tsv {
				token, _, _ = strings.Cut(token, "\t")
			}
			token = strings.TrimSpace(token)
			p, err := netip.ParsePrefix(token)
			if err != nil {
				addr, addrErr := netip.ParseAddr(token)
				if addrErr != nil {
					return fmt.Errorf("invalid finding exclusion %s:%d", path, i+1)
				}
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
			visit(p.Masked(), strings.TrimSpace(prov))
		}
		return nil
	}
	classify := func(p netip.Prefix, prov string) {
		tags := map[string]bool{}
		if strings.HasPrefix(prov, "sources=") {
			for _, tag := range strings.Split(strings.TrimPrefix(prov, "sources="), ",") {
				tags[strings.TrimSpace(tag)] = true
			}
		}
		tg, mandatory := tags["runetfreedom-static-telegram"], tags["reviewed-rkn-ip-record"]
		if tg {
			layers["telegram"] = append(layers["telegram"], p)
		}
		if mandatory {
			layers["mandatory_hard"] = append(layers["mandatory_hard"], p)
		}
		if tags["antifilter-subnet.lst"] && !tg && !mandatory {
			layers["external_subnet"] = append(layers["external_subnet"], p)
		}
		if len(tags) == 0 && !seen[p] {
			layers["unprovenanced_hard"] = append(layers["unprovenanced_hard"], p)
		}
		seen[p] = true
	}
	hardPath := filepath.Join(releaseDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt")
	if err := parse(hardPath, false, classify); os.IsNotExist(err) {
		subnets, _, invalid, subnetErr := replay.ReadBlockedFeed(filepath.Join(releaseDir, "antifilter-subnet.lst"))
		if subnetErr != nil && !os.IsNotExist(subnetErr) || invalid != 0 {
			return findingLayers{}, fmt.Errorf("Core subnet evidence unavailable")
		}
		for _, p := range subnets {
			if p.Addr().Is4() && p.Bits() >= 16 || p.Addr().Is6() && p.Bits() >= 112 {
				layers["external_subnet"] = append(layers["external_subnet"], p)
			}
		}
		if err := parse(filepath.Join(dataDir, "v41-telegram-official-cidrs.txt"), false, func(p netip.Prefix, _ string) {
			layers["telegram"] = append(layers["telegram"], p)
		}); err != nil {
			return findingLayers{}, err
		}
	} else if err != nil {
		return findingLayers{}, err
	}
	for _, item := range []struct{ name, cat string }{
		{"v41-reviewed-rkn-ip-records.tsv", "mandatory_hard"},
		{"v41-regional-admission-exclusions.tsv", "admission_exclusion"},
		{"v41-reviewed-ipv6-admission-exclusions.tsv", "admission_exclusion"},
		{"v41-reviewed-unreachable.tsv", "reviewed_unreachable"},
	} {
		if err := parse(filepath.Join(dataDir, item.name), true, func(p netip.Prefix, _ string) {
			layers[item.cat] = append(layers[item.cat], p)
			if item.cat == "mandatory_hard" {
				seen[p] = true
			}
		}); err != nil {
			return findingLayers{}, err
		}
	}
	if err := parse(filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"), false, classify); err != nil && !os.IsNotExist(err) {
		return findingLayers{}, err
	}
	out, err := buildFindingLayers(layers)
	if err != nil {
		return findingLayers{}, err
	}
	out.all = out.all.Union(*masks.mandatory).Union(*masks.effective)
	return out, nil
}

func investigateFindingOverlap(obs findingObservation, masks researchCoverageMasks, layers findingLayers) findingResult {
	result := findingResult{status: "SOURCE_UNAVAILABLE", sub: "SOURCE_UNAVAILABLE", severity: "UNKNOWN", action: "RETRY_WHEN_SOURCE_AVAILABLE", days: 1, resolution: "Hard exclusion or DAT coverage source unavailable"}
	if !layers.ready || masks.ru == nil || masks.mandatory == nil || masks.effective == nil || obs.row.Snapshot == nil {
		return result
	}
	ann, err := asnSnapshotSpace(obs.row.Snapshot)
	if err != nil {
		return result
	}
	s := layers.spaces
	mandatory := s["private"].Union(s["telegram"]).Union(s["mandatory_hard"]).Union(*masks.mandatory)
	external := s["external_subnet"].Subtract(mandatory)
	admission := s["admission_exclusion"].Subtract(mandatory)
	unreachable := s["reviewed_unreachable"].Subtract(mandatory)
	resolver := s["resolver_only"].Subtract(mandatory.Union(external).Union(admission))
	known := mandatory.Union(external).Union(admission).Union(unreachable).Union(resolver)
	unprovenanced := s["unprovenanced_hard"].Union(*masks.effective).Subtract(known)
	core := obs.row.PolicyClass == "CORE_CORPORATE"
	local := obs.row.PolicyClass == "LOCAL_CLOUD"
	for _, token := range strings.Split(obs.note, ";") {
		local = local || (obs.row.PolicyClass == "SHARED_INFRA" && strings.TrimSpace(token) == "LOCAL_CLOUD")
	}
	overlay := obs.row.PolicyClass == "SERVICE_OVERLAY"
	enforced, protected, ambiguous := mandatory, ipset.Space{}, ipset.Space{}
	if obs.guard {
		enforced = enforced.Union(ann)
	}
	add := func(mask ipset.Space, permitted bool) {
		if permitted {
			protected = protected.Union(mask)
		} else {
			enforced = enforced.Union(mask)
		}
	}
	add(external, core || local)
	add(admission, core)
	add(unreachable, core || local || overlay)
	add(resolver, core || local || overlay || obs.row.PolicyClass == "SHARED_INFRA")
	if core || local {
		ambiguous = unprovenanced
	} else {
		enforced = enforced.Union(unprovenanced)
	}
	protected = protected.Subtract(enforced)
	ambiguous = ambiguous.Subtract(enforced.Union(protected))
	overlap := ann.Intersect(enforced.Union(protected).Union(ambiguous))
	inDAT := ann.Intersect(*masks.ru)
	violated, uncertain, retained := inDAT.Intersect(enforced), inDAT.Intersect(ambiguous), inDAT.Intersect(protected)
	result.evidence = map[string]any{"asn": obs.row.ASN, "policy_class": obs.row.PolicyClass, "policy_note": obs.note,
		"overlap_ips_v4": overlap.V4.Count(), "overlap_ips_v6": overlap.V6.Count(),
		"leaked_violation_ips_v4": violated.V4.Count(), "leaked_violation_ips_v6": violated.V6.Count(),
		"ambiguous_in_dat_ips_v4": uncertain.V4.Count(), "ambiguous_in_dat_ips_v6": uncertain.V6.Count(),
		"protected_in_dat_ips_v4": retained.V4.Count(), "protected_in_dat_ips_v6": retained.V6.Count()}
	switch {
	case !violated.IsEmpty():
		result.status, result.sub, result.severity, result.action, result.resolution = "POLICY_VIOLATION", "POLICY_VIOLATION", "HIGH", "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION", "Enforced exclusion overlaps final DAT"
	case !uncertain.IsEmpty():
		result.status, result.sub, result.severity, result.action, result.resolution = "EVIDENCE_INSUFFICIENT", "EVIDENCE_INSUFFICIENT", "MEDIUM", "COLLECT_HARD_EXCLUSION_PROVENANCE", "Unprovenanced hard exclusion overlaps final DAT"
	case overlap.IsEmpty():
		result.status, result.sub, result.severity, result.action, result.days, result.resolution = "RESOLVED", "NO_OVERLAP", "INFO", "NONE", 0, "No hard-exclusion overlap currently observed"
	case !retained.IsEmpty():
		result.status, result.sub, result.severity, result.action, result.days, result.resolution = "EXPECTED", "EXPECTED_PROTECTED_OVERLAP", "INFO", "PERIODIC_RECHECK", 30, "Permitted policy-protected overlap"
	default:
		result.status, result.sub, result.severity, result.action, result.days, result.resolution = "EXPECTED", "EXPECTED_POLICY_OVERLAP", "INFO", "PERIODIC_RECHECK", 30, "Hard exclusions properly stripped from final DAT"
	}
	return result
}
