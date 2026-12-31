package policy

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func computeGlobalGuardProviders(dataDir, replayDir string, direct, whitelist, preGuardRU, mask ipset.Space, risRoutes map[int][]netip.Prefix) map[string]any {
	provRecs := readTSVRecords(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"))
	asnToProvs := make(map[int][]string)
	provPrefixes := make(map[string][]netip.Prefix)
	for _, r := range provRecs {
		if strings.TrimSpace(r["POLICY"]) != "DENY_GEOIP_ONLY" {
			continue
		}
		name := strings.TrimSpace(r["PROVIDER"])
		tok := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(r["ASN"])), "AS")
		asn, err := strconv.Atoi(tok)
		if err != nil || name == "" {
			continue
		}
		asnToProvs[asn] = append(asnToProvs[asn], name)
		if _, ok := provPrefixes[name]; !ok {
			provPrefixes[name] = nil
		}
	}

	// Read global_asn_ipverse.jsonl (schema: {"asn": ..., "ipv4": [...], "ipv6": [...]})
	if f, err := os.Open(filepath.Join(replayDir, "loo-bgp-index", "global_asn_ipverse.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var row globalASNIPverseRecord
			if json.Unmarshal(sc.Bytes(), &row) != nil {
				continue
			}
			provs := asnToProvs[int(row.ASN)]
			if len(provs) == 0 {
				continue
			}
			for _, fam := range []struct {
				prefixes []string
				v6       bool
			}{
				{row.IPv4, false},
				{row.IPv6, true},
			} {
				for _, ps := range fam.prefixes {
					p, perr := netip.ParsePrefix(strings.TrimSpace(ps))
					if perr != nil || !p.IsValid() || p.Bits() == 0 {
						continue
					}
					if fam.v6 && p.Addr().Is6() && p.Bits() >= 96 && p.Addr().Is4In6() {
						continue
					}
					p = p.Masked()
					for _, name := range provs {
						provPrefixes[name] = append(provPrefixes[name], p)
					}
				}
			}
		}
		f.Close()
	}

	for asn, names := range asnToProvs {
		for _, p := range risRoutes[asn] {
			for _, name := range names {
				provPrefixes[name] = append(provPrefixes[name], p)
			}
		}
	}
	stats := func(sp ipset.Space) map[string]any {
		v4c, v6c := countCIDRs(sp)
		return map[string]any{
			"ipv4": map[string]any{"addresses": sp.V4.Count(), "cidrs": v4c},
			"ipv6": map[string]any{"addresses": sp.V6.Count(), "cidrs": v6c},
		}
	}

	marginal := mask.Intersect(direct)
	// old = legacy \ (mask \ marginal)
	old := preGuardRU.Subtract(mask.Subtract(marginal))

	names := make([]string, 0, len(provPrefixes))
	var unionAll ipset.Space
	provSpaces := make(map[string]ipset.Space, len(provPrefixes))
	for name, prefs := range provPrefixes {
		names = append(names, name)
		sp, _ := ipset.FromPrefixes(prefs)
		provSpaces[name] = sp
		unionAll = unionAll.Union(sp)
	}
	sort.Strings(names)
	names = append(names, "ALL_GLOBAL_UNION")
	provSpaces["ALL_GLOBAL_UNION"] = unionAll

	out := make(map[string]any, len(names))
	for _, name := range names {
		nets := provSpaces[name]
		raw := direct.Intersect(nets)
		elig := raw.Intersect(old)
		rem := marginal.Intersect(nets)
		ret := elig.Subtract(rem)
		white := whitelist.Intersect(nets)
		whitePrev := white.Intersect(old)
		out[name] = map[string]any{
			"direct_raw_overlap":            stats(raw),
			"direct_previous_ru_overlap":    stats(elig),
			"direct_removed":                stats(rem),
			"direct_retained":               stats(ret),
			"whitelist_raw_overlap":         stats(white),
			"whitelist_previous_ru_overlap": stats(whitePrev),
		}
	}
	return out
}
func loadPolicyInputs(path, digest string) (policyInputs, error) {
	sets := make(policyInputs, len(policyOperands))
	empty := make(map[string]bool)
	known := make(map[string]bool, len(policyOperands))
	for _, operand := range policyOperands {
		known[operand.name] = true
	}
	err := scanPolicyFile(path, digest, maxPolicyInputBytes, func(line string) error {
		key, value, ok := strings.Cut(line, "\t")
		if !ok || !known[key] {
			return errors.New("unknown or missing policy operand")
		}
		return readPolicyPrefix(sets, empty, key, value)
	})
	if err != nil {
		return nil, err
	}
	for _, operand := range policyOperands {
		space, ok := sets[operand.name]
		if !ok {
			return nil, fmt.Errorf("missing policy operand %q", operand.name)
		}
		sets[operand.name] = normalizePolicySpace(space)
	}
	for _, name := range []string{"ipv6-rir", "ipv6-ipverse", "ipv6-ris"} {
		if len(sets[name][1]) == 0 || len(sets[name][0]) != 0 {
			return nil, fmt.Errorf("incomplete IPv6 guard evidence for %q", name)
		}
	}
	return sets, nil
}

func comparePolicySpace(stage, kind string, got, want policySpace) []policyMismatch {
	goOnly, pythonOnly := got.subtract(want), want.subtract(got)
	if goOnly.empty() && pythonOnly.empty() {
		return nil
	}
	return []policyMismatch{{stage, kind,
		[2]string{goOnly[0].size(), goOnly[1].size()},
		[2]string{pythonOnly[0].size(), pythonOnly[1].size()}}}
}
