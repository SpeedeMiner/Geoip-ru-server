package policy

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

// formatPythonCIDR matches Python 3.13+ ipaddress network formatting,
// including dotted IPv4-mapped IPv6 addresses in contract digests.
func formatPythonCIDR(p netip.Prefix) string {
	p = p.Masked()
	a := p.Addr()
	if a.Is4() || a.Is4In6() {
		return p.String()
	}
	b := a.As16()
	var g [8]uint16
	for i := 0; i < 8; i++ {
		g[i] = binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	// RFC 5952: compress the longest run of consecutive zero hextets (len >= 2).
	bestStart, bestLen := -1, 1
	curStart, curLen := -1, 0
	for i := 0; i < 8; i++ {
		if g[i] == 0 {
			if curStart < 0 {
				curStart = i
				curLen = 1
			} else {
				curLen++
			}
			if curLen > bestLen {
				bestStart = curStart
				bestLen = curLen
			}
		} else {
			curStart = -1
			curLen = 0
		}
	}
	var sb strings.Builder
	if bestStart >= 0 {
		for i := 0; i < bestStart; i++ {
			if i > 0 {
				sb.WriteByte(':')
			}
			sb.WriteString(strconv.FormatUint(uint64(g[i]), 16))
		}
		sb.WriteString("::")
		after := bestStart + bestLen
		for i := after; i < 8; i++ {
			if i > after {
				sb.WriteByte(':')
			}
			sb.WriteString(strconv.FormatUint(uint64(g[i]), 16))
		}
	} else {
		for i := 0; i < 8; i++ {
			if i > 0 {
				sb.WriteByte(':')
			}
			sb.WriteString(strconv.FormatUint(uint64(g[i]), 16))
		}
	}
	sb.WriteByte('/')
	sb.WriteString(strconv.Itoa(p.Bits()))
	return sb.String()
}

func parseHydraGeoIP(path string) (direct, whitelist ipset.Space, directCnt, whitelistCnt int, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, 0, 0, err
	}
	var list router.GeoIPList
	if err := proto.Unmarshal(raw, &list); err != nil {
		return ipset.Space{}, ipset.Space{}, 0, 0, err
	}
	var dPrefixes, wPrefixes []netip.Prefix
	for _, entry := range list.Entry {
		code := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		if code != "DIRECT" && code != "WHITELIST" {
			continue
		}
		seen := make(map[netip.Prefix]bool, len(entry.Cidr))
		for _, c := range entry.Cidr {
			var addr netip.Addr
			if len(c.Ip) == 4 {
				var a [4]byte
				copy(a[:], c.Ip)
				addr = netip.AddrFrom4(a)
			} else if len(c.Ip) == 16 {
				var a [16]byte
				copy(a[:], c.Ip)
				addr = netip.AddrFrom16(a)
			} else {
				continue
			}
			p := netip.PrefixFrom(addr, int(c.Prefix)).Masked()
			if !p.IsValid() || seen[p] {
				continue
			}
			seen[p] = true
			if code == "DIRECT" {
				dPrefixes = append(dPrefixes, p)
			} else {
				wPrefixes = append(wPrefixes, p)
			}
		}
		if code == "DIRECT" {
			directCnt = len(seen)
		} else {
			whitelistCnt = len(seen)
		}
	}
	direct, err = ipset.FromPrefixes(dPrefixes)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, 0, 0, err
	}
	whitelist, err = ipset.FromPrefixes(wPrefixes)
	if err != nil {
		return ipset.Space{}, ipset.Space{}, 0, 0, err
	}
	return direct, whitelist, directCnt, whitelistCnt, nil
}

func computeIpsumStats(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return map[string]any{
			"raw_rows": 0, "valid_rows": 0, "invalid_rows": 0,
			"unique_valid_prefixes": 0, "status": "DEGRADED_DIAGNOSTIC", "role": "diagnostic-only",
		}
	}
	seen := make(map[netip.Prefix]bool)
	var valid, invalid int
	s := strings.TrimPrefix(string(raw), "\ufeff")
	for _, original := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(original)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := strings.Trim(fields[0], `"`)
		p, perr := netip.ParsePrefix(tok)
		if perr != nil || !p.IsValid() || !p.Addr().Is4() || p.Bits() != 24 || p != p.Masked() {
			invalid++
			continue
		}
		valid++
		seen[p] = true
	}
	threshold := (valid + invalid) / 1000
	if threshold < 20 {
		threshold = 20
	}
	status := "AVAILABLE"
	if len(seen) < 1000 || invalid > threshold {
		status = "DEGRADED_DIAGNOSTIC"
	}
	return map[string]any{
		"raw_rows":              valid + invalid,
		"valid_rows":            valid,
		"invalid_rows":          invalid,
		"unique_valid_prefixes": len(seen),
		"status":                status,
		"role":                  "diagnostic-only",
	}
}

func computeW1zardzStats(w1Path, exclPath string, exclSHA string) map[string]any {
	exclSp, _, err := parseUniqueCIDRFileToSpace(exclPath)
	if err != nil {
		exclSp = ipset.Space{}
	}
	raw, err := os.ReadFile(w1Path)
	if err != nil {
		return map[string]any{
			"raw_files":                   []string{filepath.Base(w1Path)},
			"raw_rows":                    0,
			"valid_rows":                  0,
			"invalid_rows":                0,
			"admitted_input_cidrs":        0,
			"excluded_ipv4_addresses":     0,
			"admission_exclusions_sha256": exclSHA,
			"role":                        "advisory-only",
			"advisory_filtered_cidrs":     0,
		}
	}
	var valid, invalid int
	var rawPrefixes []netip.Prefix
	s := strings.TrimPrefix(string(raw), "\ufeff")
	for _, original := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(original)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := strings.Trim(fields[0], `"`)
		var p netip.Prefix
		var perr error
		if strings.Contains(tok, "/") {
			p, perr = netip.ParsePrefix(tok)
		} else {
			var a netip.Addr
			a, perr = netip.ParseAddr(tok)
			if perr == nil && a.Zone() == "" {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if perr != nil || !p.IsValid() || !p.Addr().Is4() {
			invalid++
			continue
		}
		p = p.Masked()
		valid++
		rawPrefixes = append(rawPrefixes, p)
	}
	rawSp, _ := ipset.FromPrefixes(rawPrefixes)
	removedSp := rawSp.Intersect(exclSp)
	filteredSp := rawSp.Subtract(exclSp)
	exclAddrs, _ := strconv.ParseInt(removedSp.V4.Count(), 10, 64)
	return map[string]any{
		"raw_files":                   []string{filepath.Base(w1Path)},
		"raw_rows":                    valid + invalid,
		"valid_rows":                  valid,
		"invalid_rows":                invalid,
		"admitted_input_cidrs":        0,
		"excluded_ipv4_addresses":     exclAddrs,
		"admission_exclusions_sha256": exclSHA,
		"role":                        "advisory-only",
		"advisory_filtered_cidrs":     len(filteredSp.V4.ToCIDRs()),
	}
}

func computeAdmissionRemovalCounts(res *BuildResult, dataDir string) (regV4 int64, revV6Str string, unreachV4, unreachV6 int64) {
	// Match validate_v41_overlay.py:284-299:
	//   available = (eligible \ PRIVATE) \ EffectiveBlocked
	//   clean = available \ Unreachable
	//   regional_admission_exclusions.removed_after_block_policy = {"ipv4": clean ∩ ForeignV4, "ipv6": 0}
	//   reviewed_ipv6_admission_exclusions.removed_after_block_policy = {"ipv6": clean ∩ ForeignV6}
	//   reviewed_unreachable.removed_after_other_policy = {"ipv4": (available \ Foreign) ∩ UnreachableV4, "ipv6": ...}
	foreignSp, _, _ := parseUniqueCIDRFileToSpace(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"))
	foreignV6Sp, _, _ := parseUniqueCIDRFileToSpace(filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"))
	foreignAll := foreignSp.Union(foreignV6Sp)
	unreachSp, _, _ := parseUniqueCIDRFileToSpace(filepath.Join(dataDir, "v41-reviewed-unreachable.tsv"))

	// P07 is eligible \ PRIVATE; subtract P08 (EffectiveBlocked) before P09 admission & unreachable.
	available := res.Stages["P07"].Subtract(res.EffectiveBlocked)
	clean := available.Subtract(unreachSp)
	regV4, _ = strconv.ParseInt(clean.V4.Intersect(foreignAll.V4).Count(), 10, 64)
	revV6Str = clean.V6.Intersect(foreignAll.V6).Count()
	withoutGeo := available.Subtract(foreignAll)
	unreachV4, _ = strconv.ParseInt(withoutGeo.V4.Intersect(unreachSp.V4).Count(), 10, 64)
	unreachV6, _ = strconv.ParseInt(withoutGeo.V6.Intersect(unreachSp.V6).Count(), 10, 64)
	return regV4, revV6Str, unreachV4, unreachV6
}

func computeOverlayPerASN(records []map[string]string, inputsDir, replayDir string) (map[string]any, error) {
	sort.Slice(records, func(i, j int) bool {
		ai, _ := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(records[i]["asn"])), "AS"))
		aj, _ := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(records[j]["asn"])), "AS"))
		return ai < aj
	})
	wanted := make(map[int]map[string]string, len(records))
	var asns []int
	for _, r := range records {
		tok := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(r["asn"])), "AS")
		n, err := strconv.Atoi(tok)
		if err != nil {
			continue
		}
		wanted[n] = r
		asns = append(asns, n)
	}
	sort.Ints(asns)
	ipverseByASN := make(map[int]map[netip.Prefix]bool, len(asns))
	risByASN := make(map[int]map[netip.Prefix]bool, len(asns))
	for _, asn := range asns {
		ipverseByASN[asn] = make(map[netip.Prefix]bool)
		risByASN[asn] = make(map[netip.Prefix]bool)
	}

	// Read ipverse prefixes for wanted ASNs from as-ip-blocks.tar.gz.
	archivePath := filepath.Join(inputsDir, "as-ip-blocks.tar.gz")
	if f, err := os.Open(archivePath); err == nil {
		defer f.Close()
		if gz, err := gzip.NewReader(f); err == nil {
			defer gz.Close()
			tr := tar.NewReader(gz)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					break
				}
				if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(hdr.Name, "aggregated.json") {
					continue
				}
				// Fast path: match /<asn>/aggregated.json
				base := filepath.ToSlash(hdr.Name)
				parts := strings.Split(base, "/")
				if len(parts) < 2 {
					continue
				}
				asn, aerr := strconv.Atoi(parts[len(parts)-2])
				if aerr != nil {
					continue
				}
				if _, ok := wanted[asn]; !ok {
					continue
				}
				body, err := io.ReadAll(tr)
				if err != nil {
					continue
				}
				var item struct {
					Prefixes struct {
						IPv4 []string `json:"ipv4"`
						IPv6 []string `json:"ipv6"`
					} `json:"prefixes"`
				}
				if json.Unmarshal(body, &item) != nil {
					continue
				}
				for _, s := range item.Prefixes.IPv4 {
					if p, perr := netip.ParsePrefix(strings.TrimSpace(s)); perr == nil && p.IsValid() && p.Bits() >= 8 {
						ipverseByASN[asn][p.Masked()] = true
					}
				}
				for _, s := range item.Prefixes.IPv6 {
					if p, perr := netip.ParsePrefix(strings.TrimSpace(s)); perr == nil && p.IsValid() && p.Bits() >= 12 {
						ipverseByASN[asn][p.Masked()] = true
					}
				}
			}
		}
	}

	// Read RIS routes (>= 5 peers) for wanted ASNs from pre-built loo-bgp-index/ris_routes_v{4,6}.tsv.
	for _, fam := range []int{4, 6} {
		path := filepath.Join(replayDir, "loo-bgp-index", fmt.Sprintf("ris_routes_v%d.tsv", fam))
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "prefix\t") {
				continue
			}
			cols := strings.Split(line, "\t")
			if len(cols) < 3 {
				continue
			}
			asn, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(cols[1]), "AS"))
			if err != nil {
				continue
			}
			if _, ok := wanted[asn]; !ok {
				continue
			}
			peers, err := strconv.Atoi(cols[2])
			if err != nil || peers < 5 {
				continue
			}
			p, err := netip.ParsePrefix(cols[0])
			if err != nil || !p.IsValid() {
				continue
			}
			if fam == 4 && p.Bits() < 8 {
				continue
			}
			if fam == 6 && p.Bits() < 12 {
				continue
			}
			risByASN[asn][p.Masked()] = true
		}
		f.Close()
	}

	perASN := make(map[string]any, len(asns))
	for _, asn := range asns {
		info := wanted[asn]
		var obs []netip.Prefix
		for p := range ipverseByASN[asn] {
			obs = append(obs, p)
		}
		for p := range risByASN[asn] {
			obs = append(obs, p)
		}
		obsSp, _ := ipset.FromPrefixes(obs)
		var excludedStrs []string
		rawExcl := strings.TrimSpace(info["excluded_prefixes"])
		if rawExcl != "" && rawExcl != "-" {
			var exP []netip.Prefix
			for _, tok := range strings.Split(rawExcl, ",") {
				tok = strings.TrimSpace(tok)
				if p, err := netip.ParsePrefix(tok); err == nil && p.IsValid() {
					p = p.Masked()
					exP = append(exP, p)
					excludedStrs = append(excludedStrs, formatPythonCIDR(p))
				}
			}
			if len(exP) > 0 {
				exSp, _ := ipset.FromPrefixes(exP)
				obsSp = obsSp.Subtract(exSp)
				sort.Strings(excludedStrs)
			}
		}
		v4c, v6c := countCIDRs(obsSp)
		entry := map[string]any{
			"service":         info["service"],
			"country":         info["country"],
			"ipverse_cidrs":   len(ipverseByASN[asn]),
			"ris_ge5_cidrs":   len(risByASN[asn]),
			"collapsed_cidrs": v4c + v6c,
			"address_space":   addrCountsMap(obsSp),
		}
		if len(excludedStrs) > 0 {
			entry["excluded_prefixes"] = excludedStrs
		}
		perASN[info["asn"]] = entry
	}
	return perASN, nil
}

func computeGlobalGuardProviders(dataDir, replayDir string, direct, whitelist, preGuardRU, mask ipset.Space) map[string]any {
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

	// Also read RIS routes for global ASNs (>= 5 peers)
	for _, fam := range []int{4, 6} {
		f, err := os.Open(filepath.Join(replayDir, "loo-bgp-index", fmt.Sprintf("ris_routes_v%d.tsv", fam)))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			cols := strings.Split(sc.Text(), "\t")
			if len(cols) < 3 {
				continue
			}
			asn, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(cols[1]), "AS"))
			if err != nil {
				continue
			}
			provs := asnToProvs[asn]
			if len(provs) == 0 {
				continue
			}
			peers, err := strconv.Atoi(cols[2])
			if err != nil || peers < 5 {
				continue
			}
			p, err := netip.ParsePrefix(cols[0])
			if err != nil || !p.IsValid() {
				continue
			}
			p = p.Masked()
			for _, name := range provs {
				provPrefixes[name] = append(provPrefixes[name], p)
			}
		}
		f.Close()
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

func computeRegionalUnobservedRetained(replayDir, inputsDir string, ru ipset.Space) int {
	readSet := func(path string) ipset.Set128 {
		sp, _, err := parseUniqueCIDRFileToSpace(path)
		if err != nil {
			return ipset.Set128{}
		}
		return sp.V6
	}
	idxDir := filepath.Join(replayDir, "loo-bgp-index")
	ipverse := readSet(filepath.Join(idxDir, "ipv6_guard_ipverse_prefixes.txt"))
	strong := readSet(filepath.Join(idxDir, "ipv6_guard_ris_strong_prefixes.txt"))
	weak := readSet(filepath.Join(idxDir, "ipv6_guard_ris_weak_prefixes.txt"))
	observed := ipverse.Union(strong).Union(weak)

	// Load regional delegated IPv6 from RIR delegated files in inputsDir.
	var regPrefixes []netip.Prefix
	for _, name := range []string{
		"delegated-afrinic-latest",
		"delegated-apnic-latest",
		"delegated-arin-extended-latest",
		"delegated-lacnic-latest",
		"delegated-ripencc-latest",
	} {
		f, err := os.Open(filepath.Join(inputsDir, name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cols := strings.Split(line, "|")
			if len(cols) < 7 || cols[2] != "ipv6" {
				continue
			}
			cc := strings.ToUpper(strings.TrimSpace(cols[1]))
			if cc != "RU" && cc != "BY" && cc != "KZ" {
				continue
			}
			p, perr := netip.ParsePrefix(strings.TrimSpace(cols[3]) + "/" + strings.TrimSpace(cols[4]))
			if perr == nil && p.IsValid() && p.Bits() > 0 {
				regPrefixes = append(regPrefixes, p.Masked())
			}
		}
		f.Close()
	}
	regSp, _ := ipset.FromPrefixes(regPrefixes)
	kept := 0
	for _, p := range ru.V6.ToCIDRs() {
		one, _ := ipset.FromPrefixes([]netip.Prefix{p})
		if !one.V6.Intersect(observed).IsEmpty() {
			continue
		}
		if !one.V6.Intersect(regSp.V6).IsEmpty() {
			kept++
		}
	}
	return kept
}
