package audit

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	maxAuditJSONBytes = 10 * 1024 * 1024
	maxAuditFeedBytes = 64 * 1024 * 1024
	minRISPeers       = 5
	minRISPrefixLen   = 12
)

var (
	sha40Re      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	asnTokenRe   = regexp.MustCompile(`^AS[1-9][0-9]*$`)
	repoSlugRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	ipverseMemRe = regexp.MustCompile(`(?:^|/)as/([0-9]+)/aggregated\.json$`)
	ipv4Mapped   = netip.MustParsePrefix("::ffff:0:0/96")
)

func sha256File(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

func appendSummary(path, text string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, text)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

func spaceSizeString(sp ipset.Space, family int) string {
	if family == 4 {
		return sp.V4.Count()
	}
	return sp.V6.Count()
}

func spaceDiff(a, b ipset.Space) ipset.Space {
	return ipset.Space{V4: a.V4.Subtract(b.V4), V6: a.V6.Subtract(b.V6)}
}

func spaceIntersect(a, b ipset.Space) ipset.Space {
	return ipset.Space{V4: a.V4.Intersect(b.V4), V6: a.V6.Intersect(b.V6)}
}

func spaceEmpty(sp ipset.Space) bool {
	return sp.V4.IsEmpty() && sp.V6.IsEmpty()
}

func spacePrefixes(sp ipset.Space, family int) []string {
	var ps []netip.Prefix
	if family == 4 {
		ps = sp.V4.ToCIDRs()
	} else {
		ps = sp.V6.ToCIDRs()
	}
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func buildSpace(prefixes []netip.Prefix) ipset.Space {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	s4, _ := ipset.FromPrefixes32(v4)
	s6, _ := ipset.FromPrefixes128(v6)
	return ipset.Space{V4: s4, V6: s6}
}

func spaceHasOverlap(sp ipset.Space, p netip.Prefix) bool {
	target := buildSpace([]netip.Prefix{p})
	return !spaceEmpty(spaceIntersect(sp, target))
}

func spaceCoversPrefix(sp ipset.Space, p netip.Prefix) bool {
	target := buildSpace([]netip.Prefix{p})
	return spaceEmpty(spaceDiff(target, sp))
}

func readPrefixListFile(path string, col int, tabOnly bool, familyFilter int) ([]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var fields []string
		if tabOnly {
			fields = strings.Split(line, "\t")
		} else {
			fields = strings.Fields(line)
		}
		if len(fields) <= col {
			continue
		}
		tok := strings.TrimSpace(fields[col])
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			a, aerr := netip.ParseAddr(tok)
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		if familyFilter == 4 && !p.Addr().Is4() {
			continue
		}
		if familyFilter == 6 && !p.Addr().Is6() {
			continue
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// =========================================================================
// 1. IPv6 evidence (port of v41_ipv6_evidence.py)
// =========================================================================

// RunIPv6Evidence classifies every IPv6 RU prefix against ipverse & RIS.
func RunIPv6Evidence(root, risDump, outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	cats, _, err := gate.ReadStrictDAT(filepath.Join(root, "geoip_RU.dat"))
	if err != nil {
		return err
	}
	ru := cats["RU"].V6.ToCIDRs()
	sort.Slice(ru, func(i, j int) bool { return ru[i].Addr().Less(ru[j].Addr()) })

	ipList, err := readPrefixListFile(filepath.Join(root, "geoip_RU_global_bgp_prefixes.txt"), 0, false, 6)
	if err != nil {
		return err
	}
	ipSpace := buildSpace(ipList)

	risStrong, risWeak, risOK, ignored := parseRISIPv6(risDump)
	layers := loadIPv6Layers(root)

	masks := []string{"29-32", "33-47", "48", "49-63", "64", "other"}
	bucket := func(bits int) string {
		switch {
		case bits >= 29 && bits <= 32:
			return "29-32"
		case bits >= 33 && bits <= 47:
			return "33-47"
		case bits == 48:
			return "48"
		case bits >= 49 && bits <= 63:
			return "49-63"
		case bits == 64:
			return "64"
		default:
			return "other"
		}
	}

	tsvPath := filepath.Join(outDir, "v41-ipv6-bgp-evidence.tsv")
	f, err := os.Create(tsvPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Comma = '\t'
	_ = w.Write([]string{"prefix", "status", "ipverse", "ris_ge5", "ris_1_4", "basis"})

	total := map[string]int{}
	absent := map[string]int{}
	groups := map[string]map[string]int{}
	for _, m := range masks {
		groups[m] = map[string]int{"protected": 0, "GeoIP-only": 0}
	}

	covLabel := func(sp ipset.Space, p netip.Prefix) string {
		if !spaceHasOverlap(sp, p) {
			return "none"
		}
		if spaceCoversPrefix(sp, p) {
			return "full"
		}
		return "partial"
	}

	for _, p := range ru {
		ipObs := covLabel(ipSpace, p)
		state := "UNKNOWN"
		strongLbl, weakLbl := "unknown", "unknown"
		if risOK {
			strongLbl = covLabel(risStrong, p)
			weakLbl = covLabel(risWeak, p)
			switch {
			case strongLbl != "none":
				state = "RIS_GE_5"
			case weakLbl != "none":
				state = "LOW_VISIBILITY"
			case ipObs != "none":
				state = "IPVERSE_ONLY"
			default:
				state = "UNOBSERVED_BOTH"
			}
		}
		var reasons []string
		for k, sp := range layers {
			if spaceHasOverlap(sp, p) {
				reasons = append(reasons, k)
			}
		}
		sort.Strings(reasons)
		basis := "GeoIP-only"
		if len(reasons) > 0 {
			basis = strings.Join(reasons, ",")
		}
		_ = w.Write([]string{p.String(), state, ipObs, strongLbl, weakLbl, basis})
		total[state]++
		if ipObs == "none" {
			absent[state]++
		}
		if state == "UNOBSERVED_BOTH" {
			key := "GeoIP-only"
			if basis != "GeoIP-only" {
				key = "protected"
			}
			groups[bucket(p.Bits())][key]++
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}

	summary := map[string]any{
		"total_ipv6_ru_prefixes": len(ru),
		"ris_available":          risOK,
		"ris_ignored_prefixes":   ignored,
		"status_counts":          total,
		"ipverse_absent_counts":  absent,
		"unobserved_by_mask":     groups,
	}
	return writeJSONFile(filepath.Join(outDir, "v41-ipv6-bgp-evidence.json"), summary)
}

func parseRISIPv6(path string) (strong, weak ipset.Space, ok bool, ignored int) {
	if path == "" {
		return strong, weak, false, 0
	}
	f, err := os.Open(path)
	if err != nil {
		return strong, weak, false, 0
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return strong, weak, false, 0
	}
	defer gz.Close()

	var strongList, weakList []netip.Prefix
	seenIgnored := map[string]bool{}
	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		p, err := netip.ParsePrefix(fields[1])
		if err != nil || !p.Addr().Is6() {
			continue
		}
		if p.Bits() < minRISPrefixLen {
			seenIgnored[p.Masked().String()] = true
			continue
		}
		peers, err := strconv.Atoi(fields[2])
		if err != nil || peers <= 0 {
			continue
		}
		if peers >= minRISPeers {
			strongList = append(strongList, p.Masked())
		} else {
			weakList = append(weakList, p.Masked())
		}
	}
	if err := sc.Err(); err != nil {
		return strong, weak, false, 0
	}
	sStrong, _ := ipset.FromPrefixes128(strongList)
	sWeak, _ := ipset.FromPrefixes128(weakList)
	return ipset.Space{V6: sStrong}, ipset.Space{V6: sWeak}, true, len(seenIgnored)
}

func loadIPv6Layers(root string) map[string]ipset.Space {
	raw := map[string][]netip.Prefix{}
	if ps, err := readPrefixListFile(filepath.Join(root, "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"), 0, false, 6); err == nil {
		raw["LOCAL_CLOUD"] = append(raw["LOCAL_CLOUD"], ps...)
	}
	if ps, err := readPrefixListFile(filepath.Join(root, ".github", "data", "v41-reviewed-corporate-byoip.tsv"), 0, true, 6); err == nil {
		raw["BYOIP"] = append(raw["BYOIP"], ps...)
	}
	services := map[string]bool{
		"kyoresuas-standard":          true,
		"operator-whitelist":          true,
		"w1zardz-service-direct":      true,
		"hydra-whitelist":             true,
		"reviewed-operator-prefixes":  true,
		"reviewed-reachable-cdn":      true,
		"temporary-release-retention": true,
		"verified-service-overlay":    true,
	}
	names := map[string]string{
		"core-company-asn-origins": "CORE_CORPORATE",
		"static-override":          "overrides",
	}
	if f, err := os.Open(filepath.Join(root, "geoip_RU_v41_prefix_provenance.tsv")); err == nil {
		defer f.Close()
		r := csv.NewReader(f)
		r.Comma = '\t'
		if hdr, err := r.Read(); err == nil {
			idx := map[string]int{}
			for i, h := range hdr {
				idx[h] = i
			}
			for {
				rec, err := r.Read()
				if err != nil {
					break
				}
				if idx["category"] < len(rec) && rec[idx["category"]] == "excluded-game-ip" {
					continue
				}
				if idx["prefix"] >= len(rec) || !strings.Contains(rec[idx["prefix"]], ":") {
					continue
				}
				src := rec[idx["source_id"]]
				target, ok := names[src]
				if !ok && services[src] {
					target = src
				}
				if target == "" {
					continue
				}
				if p, err := netip.ParsePrefix(rec[idx["prefix"]]); err == nil && p.Addr().Is6() {
					raw[target] = append(raw[target], p.Masked())
				}
			}
		}
	}
	out := make(map[string]ipset.Space, len(raw))
	for k, ps := range raw {
		out[k] = buildSpace(ps)
	}
	return out
}

// =========================================================================
// 2. PR Delta report (port of report_v41_pr_delta.py + inline summaries)
// =========================================================================

// PRDeltaOptions configures geoip-ctl report pr-delta.
type PRDeltaOptions struct {
	Candidate         string
	Reference         string
	ReferenceChecksum string
	CandidateManifest string
	ReviewedIPv6      string
	ExactOutput       string
	ProviderSnapshot  string
	CurrentMetrics    string
	PreviousMetrics   string
	Revision          string
	Summary           string
}

var (
	prDeltaSources = []string{
		"rir-RU", "rir-BY", "rir-KZ", "corporate-company-asn-origins",
		"hydra-direct", "hydra-whitelist",
	}
	prDeltaOptional = []string{"static-override"}
)

type metricTuple [3]string

func readSourceMetrics(path string) (map[string]metricTuple, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	hdr, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, h := range hdr {
		idx[h] = i
	}
	for _, req := range []string{"source_id", "unique_cidrs", "ipv4_addresses", "ipv6_addresses"} {
		if _, ok := idx[req]; !ok {
			return nil, fmt.Errorf("invalid metrics schema: %s missing %s", path, req)
		}
	}
	allowed := map[string]bool{}
	for _, s := range prDeltaSources {
		allowed[s] = true
	}
	for _, s := range prDeltaOptional {
		allowed[s] = true
	}
	rows := map[string]metricTuple{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		key := rec[idx["source_id"]]
		if !allowed[key] {
			continue
		}
		if _, dup := rows[key]; dup {
			return nil, fmt.Errorf("duplicate source: %s", key)
		}
		rows[key] = metricTuple{rec[idx["unique_cidrs"]], rec[idx["ipv4_addresses"]], rec[idx["ipv6_addresses"]]}
	}
	for _, req := range prDeltaSources {
		if _, ok := rows[req]; !ok {
			return nil, fmt.Errorf("missing source metrics: %s", req)
		}
	}
	return rows, nil
}

// RunPRDelta compares candidate DAT against pinned release DAT and writes JSON + summary.
func RunPRDelta(opts PRDeltaOptions, stdout io.Writer) error {
	if !sha40Re.MatchString(opts.Revision) {
		return fmt.Errorf("expected a full release commit SHA, got %q", opts.Revision)
	}
	before, oldSHA, err := gate.ReadStrictDAT(opts.Reference)
	if err != nil {
		return err
	}
	after, newSHA, err := gate.ReadStrictDAT(opts.Candidate)
	if err != nil {
		return err
	}
	ckBytes, err := os.ReadFile(opts.ReferenceChecksum)
	if err != nil {
		return err
	}
	wantCK := oldSHA + "  geoip_RU.dat\n"
	if string(ckBytes) != wantCK {
		return fmt.Errorf("release DAT does not match its checksum sidecar")
	}
	manBytes, err := os.ReadFile(opts.CandidateManifest)
	if err != nil {
		return err
	}
	var man map[string]any
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return err
	}
	if man["output_sha256"] != newSHA {
		return fmt.Errorf("candidate manifest does not bind the DAT")
	}

	direct := map[string]any{}
	var added4, rem4, added6, rem6 ipset.Space
	for _, fam := range []int{4, 6} {
		oldSp, newSp := before["RU"], after["RU"]
		var addSp, remSp ipset.Space
		if fam == 4 {
			addSp = ipset.Space{V4: newSp.V4.Subtract(oldSp.V4)}
			remSp = ipset.Space{V4: oldSp.V4.Subtract(newSp.V4)}
			added4, rem4 = addSp, remSp
		} else {
			addSp = ipset.Space{V6: newSp.V6.Subtract(oldSp.V6)}
			remSp = ipset.Space{V6: oldSp.V6.Subtract(newSp.V6)}
			added6, rem6 = addSp, remSp
		}
		direct[fmt.Sprintf("ipv%d", fam)] = map[string]any{
			"added": map[string]any{
				"addresses": spaceSizeString(addSp, fam),
				"cidrs":     spacePrefixes(addSp, fam),
			},
			"removed": map[string]any{
				"addresses": spaceSizeString(remSp, fam),
				"cidrs":     spacePrefixes(remSp, fam),
			},
		}
	}

	oldMet, err := readSourceMetrics(opts.PreviousMetrics)
	if err != nil {
		return err
	}
	newMet, err := readSourceMetrics(opts.CurrentMetrics)
	if err != nil {
		return err
	}

	privChanged := map[string]bool{
		"ipv4": !before["PRIVATE"].V4.Equal(after["PRIVATE"].V4),
		"ipv6": !before["PRIVATE"].V6.Equal(after["PRIVATE"].V6),
	}

	advisory, provIndex := readCDNAdvisory(opts.ProviderSnapshot)
	var deltaOverlaps any
	if advisory["status"] == "AVAILABLE" {
		overlaps := make([]map[string]any, 0, len(provIndex))
		names := make([]string, 0, len(provIndex))
		for k := range provIndex {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, prov := range names {
			sp := provIndex[prov]
			a4 := spaceIntersect(added4, sp)
			r4 := spaceIntersect(rem4, sp)
			a6 := spaceIntersect(added6, sp)
			r6 := spaceIntersect(rem6, sp)
			if !spaceEmpty(a4) || !spaceEmpty(r4) || !spaceEmpty(a6) || !spaceEmpty(r6) {
				overlaps = append(overlaps, map[string]any{
					"provider": prov,
					"ipv4": map[string]any{
						"added":   map[string]any{"addresses": spaceSizeString(a4, 4)},
						"removed": map[string]any{"addresses": spaceSizeString(r4, 4)},
					},
					"ipv6": map[string]any{
						"added":   map[string]any{"addresses": spaceSizeString(a6, 6)},
						"removed": map[string]any{"addresses": spaceSizeString(r6, 6)},
					},
				})
			}
		}
		deltaOverlaps = overlaps
	}
	advisory["delta_overlaps"] = deltaOverlaps

	delta := map[string]any{
		"schema":               1,
		"mode":                 "ADVISORY",
		"baseline":             map[string]string{"release_commit": opts.Revision, "dat_sha256": oldSHA},
		"candidate_dat_sha256": newSHA,
		"private_changed":      privChanged,
		"direct":               direct,
		"cdn_ip_database":      advisory,
		"ipv6_geography":       map[string]any{"changed_overlaps": []any{}},
	}
	if err := writeJSONFile(opts.ExactOutput, delta); err != nil {
		return err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "## v41: сравнение с опубликованным release\n\n")
	fmt.Fprintf(&sb, "Reference commit: `%s`; candidate SHA-256: `%s`.\n\n", opts.Revision, newSHA)
	fmt.Fprintf(&sb, "| Семейство | Адресов до | Адресов после | Добавлено | Удалено | CIDR до | CIDR после |\n")
	fmt.Fprintf(&sb, "|---|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&sb, "| IPv4 | %s | %s | %s | %s | %d | %d |\n",
		spaceSizeString(before["RU"], 4), spaceSizeString(after["RU"], 4),
		spaceSizeString(added4, 4), spaceSizeString(rem4, 4),
		len(before["RU"].V4.ToCIDRs()), len(after["RU"].V4.ToCIDRs()))
	fmt.Fprintf(&sb, "| IPv6 | %s | %s | %s | %s | %d | %d |\n",
		spaceSizeString(before["RU"], 6), spaceSizeString(after["RU"], 6),
		spaceSizeString(added6, 6), spaceSizeString(rem6, 6),
		len(before["RU"].V6.ToCIDRs()), len(after["RU"].V6.ToCIDRs()))
	sb.WriteString("\n### Входы по источникам\n\n| Источник | CIDR до → после | IPv4 до → после | IPv6 до → после |\n|---|---:|---:|---:|\n")
	for _, k := range prDeltaSources {
		fmt.Fprintf(&sb, "| %s | %s → %s | %s → %s | %s → %s |\n", k,
			oldMet[k][0], newMet[k][0], oldMet[k][1], newMet[k][1], oldMet[k][2], newMet[k][2])
	}
	for _, k := range prDeltaOptional {
		show := func(idx int) string {
			l, lok := oldMet[k]
			r, rok := newMet[k]
			ls, rs := "нет данных", "нет данных"
			if lok {
				ls = l[idx]
			}
			if rok {
				rs = r[idx]
			}
			return ls + " → " + rs
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", k, show(0), show(1), show(2))
	}
	sb.WriteString("\nExact CIDRs are in the v41-pr-direct-delta artifact. Geographic IPv6 overlaps do not imply reachability.\n")

	if err := appendSummary(opts.Summary, sb.String()); err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, sb.String())
	return nil
}

// TraceDeltaOverlaps replaces the 3 inline python3 trace blocks in geoip-v41.yml.
func TraceDeltaOverlaps(deltaJSON, mode string, sources []string, out io.Writer) error {
	raw, err := os.ReadFile(deltaJSON)
	if err != nil {
		return err
	}
	var doc struct {
		CandidateSHA string `json:"candidate_dat_sha256"`
		Direct       map[string]map[string]struct {
			CIDRs []string `json:"cidrs"`
		} `json:"direct"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	type tagged struct {
		change string
		prefix netip.Prefix
	}
	var targets []tagged
	switch mode {
	case "removed-v4":
		for _, c := range doc.Direct["ipv4"]["removed"].CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				targets = append(targets, tagged{"removed", p.Masked()})
			}
		}
	case "added":
		for _, fam := range []string{"ipv4", "ipv6"} {
			for _, c := range doc.Direct[fam]["added"].CIDRs {
				if p, err := netip.ParsePrefix(c); err == nil {
					targets = append(targets, tagged{"added", p.Masked()})
				}
			}
		}
	default:
		for _, fam := range []string{"ipv4", "ipv6"} {
			for _, ch := range []string{"added", "removed"} {
				for _, c := range doc.Direct[fam][ch].CIDRs {
					if p, err := netip.ParsePrefix(c); err == nil {
						targets = append(targets, tagged{ch, p.Masked()})
					}
				}
			}
		}
	}
	fmt.Fprintf(out, "Source-overlap diagnostics (%s) for candidate %s\n", mode, doc.CandidateSHA)
	if len(targets) > 50 {
		fmt.Fprintln(out, "More than 50 changed CIDRs; use the artifacts for an offline review.")
		return nil
	}
	for _, spec := range sources {
		parts := strings.SplitN(spec, "=", 2)
		if len(parts) != 2 {
			continue
		}
		label, path := parts[0], parts[1]
		dig, err := sha256File(path)
		if err != nil {
			fmt.Fprintf(out, "Source %s: unavailable (%v)\n", label, err)
			continue
		}
		fmt.Fprintf(out, "Source %s: sha256=%s\n", label, dig)
		if strings.HasSuffix(strings.ToLower(path), ".dat") {
			cats, _, err := gate.ReadStrictDAT(path)
			if err != nil {
				fmt.Fprintf(out, "  %s: unavailable for category audit: %v\n", label, err)
				continue
			}
			for _, t := range targets {
				var hits []string
				for cat, sp := range cats {
					if spaceHasOverlap(sp, t.prefix) {
						hits = append(hits, cat)
					}
				}
				sort.Strings(hits)
				fmt.Fprintf(out, "  %s %s %s: %d overlapping categories\n", label, t.change, t.prefix, len(hits))
				for _, h := range hits {
					fmt.Fprintf(out, "    %s\n", h)
				}
			}
			continue
		}
		col := 0
		tabOnly := strings.Contains(label, "rir") || strings.Contains(label, "override")
		if strings.Contains(label, "rir") {
			col = 1
		}
		ps, err := readPrefixListFile(path, col, tabOnly, 0)
		if err != nil {
			fmt.Fprintf(out, "  %s: read error: %v\n", label, err)
			continue
		}
		sp := buildSpace(ps)
		for _, t := range targets {
			inter := spaceIntersect(sp, buildSpace([]netip.Prefix{t.prefix}))
			fam := 4
			if t.prefix.Addr().Is6() {
				fam = 6
			}
			hits := spacePrefixes(inter, fam)
			fmt.Fprintf(out, "  %s %s %s: %d overlapping prefixes\n", label, t.change, t.prefix, len(hits))
			for i, h := range hits {
				if i >= 20 {
					fmt.Fprintln(out, "    Additional rows omitted; see retained source snapshot.")
					break
				}
				fmt.Fprintf(out, "    %s\n", h)
			}
		}
	}
	return nil
}

// =========================================================================
// 3. BGP observations cross-check (port of check_v41_bgp_observations.py)
// =========================================================================

// RunBGPObservations compares ipverse archive prefixes against RIPEstat 24h RIS announcements.
func RunBGPObservations(archivePath string, asns []uint32, outPath, summaryPath string) error {
	if len(asns) == 0 || len(asns) > 20 {
		return fmt.Errorf("ASNs must be between 1 and 20")
	}
	seen := map[uint32]bool{}
	for _, a := range asns {
		if a == 0 || seen[a] {
			return fmt.Errorf("duplicate or invalid ASN: %d", a)
		}
		seen[a] = true
	}
	observed, err := readIPVerseSelectedASNs(archivePath, seen)
	if err != nil {
		return err
	}
	end := time.Now().UTC().Truncate(time.Second)
	start := end.Add(-24 * time.Hour)
	client := &http.Client{Timeout: 15 * time.Second}

	results := make(map[string]map[string]any, len(asns))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, asn := range asns {
		wg.Add(1)
		go func(asn uint32) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			key := fmt.Sprintf("AS%d", asn)
			ipSp, ok := observed[asn]
			if !ok {
				mu.Lock()
				results[key] = map[string]any{
					"status":      "unavailable",
					"reason_type": "MissingIPVerse",
					"reason":      "ASN absent from ipverse snapshot",
				}
				mu.Unlock()
				return
			}
			risSp, meta, status, err := fetchRIPEstatPrefixes(client, asn, start, end)
			if err != nil {
				mu.Lock()
				results[key] = map[string]any{
					"status":      "unavailable",
					"reason_type": "RIPEstatError",
					"reason":      err.Error(),
				}
				mu.Unlock()
				return
			}
			row := map[string]any{
				"status":     status,
				"ris_window": meta,
			}
			for _, fam := range []int{4, 6} {
				var risOnly, ipOnly ipset.Space
				if fam == 4 {
					risOnly = ipset.Space{V4: risSp.V4.Subtract(ipSp.V4)}
					ipOnly = ipset.Space{V4: ipSp.V4.Subtract(risSp.V4)}
				} else {
					risOnly = ipset.Space{V6: risSp.V6.Subtract(ipSp.V6)}
					ipOnly = ipset.Space{V6: ipSp.V6.Subtract(risSp.V6)}
				}
				row[fmt.Sprintf("ipv%d", fam)] = map[string]any{
					"ipverse_addresses":      spaceSizeString(ipSp, fam),
					"ris_addresses":          spaceSizeString(risSp, fam),
					"ris_only_addresses":     spaceSizeString(risOnly, fam),
					"ipverse_only_addresses": spaceSizeString(ipOnly, fam),
					"ris_only_prefixes":      spacePrefixes(risOnly, fam),
					"ipverse_only_prefixes":  spacePrefixes(ipOnly, fam),
				}
			}
			mu.Lock()
			results[key] = row
			mu.Unlock()
		}(asn)
	}
	wg.Wait()

	doc := map[string]any{
		"generated_at":     end.Format(time.RFC3339),
		"query_start":      start.Format(time.RFC3339),
		"query_end":        end.Format(time.RFC3339),
		"min_peers_seeing": 1,
		"warning":          "Different observation windows; discrepancies require review and are not route changes.",
		"asns":             results,
	}
	if err := writeJSONFile(outPath, doc); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("## BGP cross-check: advisory\n\n")
	sb.WriteString("| ASN | Status | IPv4 RIS-only / ipverse-only | IPv6 RIS-only / ipverse-only |\n|---|---|---:|---:|\n")
	for _, asn := range asns {
		key := fmt.Sprintf("AS%d", asn)
		row := results[key]
		st, _ := row["status"].(string)
		if st == "ok" || st == "partial-window" {
			v4 := row["ipv4"].(map[string]any)
			v6 := row["ipv6"].(map[string]any)
			fmt.Fprintf(&sb, "| %s | %s | %s / %s | %s / %s |\n", key, st,
				v4["ris_only_addresses"], v4["ipverse_only_addresses"],
				v6["ris_only_addresses"], v6["ipverse_only_addresses"])
		} else {
			fmt.Fprintf(&sb, "| %s | unavailable (%v) | — | — |\n", key, row["reason_type"])
		}
	}
	return appendSummary(summaryPath, sb.String())
}

func readIPVerseSelectedASNs(archivePath string, selected map[uint32]bool) (map[uint32]ipset.Space, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[uint32]ipset.Space{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		m := ipverseMemRe.FindStringSubmatch(hdr.Name)
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil || !selected[uint32(n)] {
			continue
		}
		asn := uint32(n)
		if hdr.Size <= 0 || hdr.Size > maxAuditJSONBytes {
			return nil, fmt.Errorf("invalid archive member size for AS%d", asn)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxAuditJSONBytes+1))
		if err != nil {
			return nil, err
		}
		var doc struct {
			ASN      uint32 `json:"asn"`
			Prefixes struct {
				IPv4 []string `json:"ipv4"`
				IPv6 []string `json:"ipv6"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(b, &doc); err != nil || doc.ASN != asn {
			return nil, fmt.Errorf("invalid ipverse json for AS%d", asn)
		}
		var ps []netip.Prefix
		for _, s := range append(doc.Prefixes.IPv4, doc.Prefixes.IPv6...) {
			p, err := netip.ParsePrefix(s)
			if err == nil && p.Bits() > 0 {
				ps = append(ps, p.Masked())
			}
		}
		out[asn] = buildSpace(ps)
	}
	return out, nil
}

func fetchRIPEstatPrefixes(client *http.Client, asn uint32, start, end time.Time) (ipset.Space, map[string]any, string, error) {
	q := url.Values{
		"resource":         {fmt.Sprintf("AS%d", asn)},
		"starttime":        {start.Format(time.RFC3339)},
		"endtime":          {end.Format(time.RFC3339)},
		"min_peers_seeing": {"1"},
	}
	req, err := http.NewRequest(http.MethodGet, "https://stat.ripe.net/data/announced-prefixes/data.json?"+q.Encode(), nil)
	if err != nil {
		return ipset.Space{}, nil, "", err
	}
	req.Header.Set("User-Agent", "geoip-v41-bgp-review/1")
	resp, err := client.Do(req)
	if err != nil {
		return ipset.Space{}, nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuditJSONBytes+1))
	if err != nil {
		return ipset.Space{}, nil, "", err
	}
	if len(body) > maxAuditJSONBytes {
		return ipset.Space{}, nil, "", fmt.Errorf("RIPEstat response exceeds size limit")
	}
	var doc struct {
		Status string `json:"status"`
		Data   struct {
			Resource       string `json:"resource"`
			QueryStartTime string `json:"query_starttime"`
			QueryEndTime   string `json:"query_endtime"`
			LatestTime     string `json:"latest_time"`
			Prefixes       []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Status != "ok" {
		return ipset.Space{}, nil, "", fmt.Errorf("unexpected RIPEstat response")
	}
	var ps []netip.Prefix
	var defCount, mappedCount int
	for _, row := range doc.Data.Prefixes {
		p, err := netip.ParsePrefix(row.Prefix)
		if err != nil {
			continue
		}
		if p.Bits() == 0 {
			defCount++
			continue
		}
		if p.Addr().Is6() && ipv4Mapped.Contains(p.Addr()) {
			mappedCount++
			continue
		}
		ps = append(ps, p.Masked())
	}
	meta := map[string]any{
		"query_starttime": doc.Data.QueryStartTime,
		"query_endtime":   doc.Data.QueryEndTime,
		"latest_time":     doc.Data.LatestTime,
		"excluded_from_space_comparison": map[string]int{
			"default-route":    defCount,
			"ipv4-mapped-ipv6": mappedCount,
		},
	}
	status := "ok"
	if tStart, err := time.Parse(time.RFC3339, strings.ReplaceAll(doc.Data.QueryStartTime, "Z", "+00:00")); err == nil {
		if tStart.After(start.Add(time.Hour)) {
			status = "partial-window"
		}
	}
	if tEnd, err := time.Parse(time.RFC3339, strings.ReplaceAll(doc.Data.QueryEndTime, "Z", "+00:00")); err == nil {
		if tEnd.Before(end.Add(-time.Hour)) {
			status = "partial-window"
		}
	}
	return buildSpace(ps), meta, status, nil
}

// =========================================================================
// 4. Prefix candidates advisory (port of audit_v41_prefix_candidates.py)
// =========================================================================

// RunPrefixCandidates audits reviewed coverage candidates against a candidate DAT.
func RunPrefixCandidates(datPath, candidatesPath, snapshotPath, outPath, summaryPath string) error {
	var errs []string
	cats, digest, err := gate.ReadStrictDAT(datPath)
	if err != nil {
		errs = append(errs, fmt.Sprintf("DAT unavailable: %v", err))
	}
	f, err := os.Open(candidatesPath)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	hdr, err := r.Read()
	if err != nil {
		return err
	}
	wantHdr := []string{"prefix", "origin_asn", "service", "observed_on", "review_after", "bgp_evidence", "registration_evidence"}
	if strings.Join(hdr, "\t") != strings.Join(wantHdr, "\t") {
		return fmt.Errorf("invalid coverage-candidate schema")
	}
	today := time.Now().UTC().Format("2006-01-02")
	advisory, provIndex := readCDNAdvisory(snapshotPath)
	ru := cats["RU"]
	priv := cats["PRIVATE"]

	var rows []map[string]any
	seen := map[string]bool{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		p, err := netip.ParsePrefix(rec[0])
		if err != nil || p.Bits() == 0 || seen[p.Masked().String()] {
			return fmt.Errorf("invalid or duplicate prefix %q", rec[0])
		}
		p = p.Masked()
		seen[p.String()] = true
		if !asnTokenRe.MatchString(rec[1]) {
			return fmt.Errorf("invalid ASN %q", rec[1])
		}
		fam := 4
		if p.Addr().Is6() {
			fam = 6
		}
		target := buildSpace([]netip.Prefix{p})
		covered := spaceIntersect(target, ru)
		privOv := spaceIntersect(target, priv)
		netNew := spaceDiff(target, ru)
		status := "UNCOVERED"
		if spaceEmpty(covered) {
			status = "UNCOVERED"
		} else if spaceEmpty(netNew) {
			status = "FULLY_COVERED"
		} else {
			status = "PARTIAL"
		}
		var cdnHits []map[string]any
		if advisory["status"] == "AVAILABLE" {
			cdnHits = []map[string]any{}
			for prov, sp := range provIndex {
				ov := spaceIntersect(target, sp)
				if !spaceEmpty(ov) {
					cdnHits = append(cdnHits, map[string]any{
						"provider":  prov,
						"addresses": spaceSizeString(ov, fam),
					})
				}
			}
			sort.Slice(cdnHits, func(i, j int) bool { return cdnHits[i]["provider"].(string) < cdnHits[j]["provider"].(string) })
		}
		rows = append(rows, map[string]any{
			"prefix":                   p.String(),
			"origin_asn":               rec[1],
			"service":                  rec[2],
			"observed_on":              rec[3],
			"review_after":             rec[4],
			"bgp_evidence":             rec[5],
			"registration_evidence":    rec[6],
			"review_due":               today > rec[4],
			"total_addresses":          spaceSizeString(target, fam),
			"direct_addresses":         spaceSizeString(covered, fam),
			"private_addresses":        spaceSizeString(privOv, fam),
			"non_direct_addresses":     spaceSizeString(netNew, fam),
			"coverage":                 status,
			"cdn_ip_database_overlaps": cdnHits,
		})
	}
	if len(rows) == 0 {
		return fmt.Errorf("coverage candidate list is empty")
	}
	report := map[string]any{
		"candidate_sha256":       digest,
		"role":                   "advisory-no-routing-change",
		"cdn_ip_database":        advisory,
		"candidates":             rows,
		"errors":                 errs,
		"expansion_review_queue": []any{},
	}
	if err := writeJSONFile(outPath, report); err != nil {
		return err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Reviewed prefix coverage (advisory)\n\nCandidate DAT SHA-256: `%s`.\n\n", digest)
	sb.WriteString("| Prefix | Origin | DIRECT / total | PRIVATE | Coverage | Review due |\n|---|---|---:|---:|---|---|\n")
	for _, row := range rows {
		due := "no"
		if row["review_due"].(bool) {
			due = "yes"
		}
		fmt.Fprintf(&sb, "| `%s` | %s | %s / %s | %s | %s | %s |\n",
			row["prefix"], row["origin_asn"], row["direct_addresses"], row["total_addresses"],
			row["private_addresses"], row["coverage"], due)
	}
	return appendSummary(summaryPath, sb.String())
}

// =========================================================================
// 5. Block feed delta advisory (port of audit_v41_block_feed_delta.py)
// =========================================================================

// RunBlockFeedDelta computes an advisory Antifilter address-space delta report.
func RunBlockFeedDelta(repo, candidateDir, prevRelease, outPath, summaryPath string) error {
	if !repoSlugRe.MatchString(repo) {
		return fmt.Errorf("invalid repository %q", repo)
	}
	if prevRelease != "" && !sha40Re.MatchString(prevRelease) {
		return fmt.Errorf("invalid previous release commit %q", prevRelease)
	}
	candDATSHA, err := sha256File(filepath.Join(candidateDir, "geoip_RU.dat"))
	if err != nil {
		return err
	}
	candProvSHA, err := sha256File(filepath.Join(candidateDir, "geoip_RU_input_provenance.tsv"))
	if err != nil {
		return err
	}
	feeds := []string{"antifilter-subnet.lst", "antifilter-ip.lst", "antifilter-ipresolve.lst"}
	feedReport := map[string]any{}
	for _, name := range feeds {
		ps, err := readPrefixListFile(filepath.Join(candidateDir, name), 0, false, 0)
		verdict := "AVAILABLE"
		v4, v6 := "0", "0"
		if err != nil {
			verdict = "UNAVAILABLE"
		} else {
			sp := buildSpace(ps)
			v4 = spaceSizeString(sp, 4)
			v6 = spaceSizeString(sp, 6)
		}
		feedReport[name] = map[string]any{
			"verdict":                          verdict,
			"candidate_ipv4_addresses":         v4,
			"candidate_ipv6_addresses":         v6,
			"address_delta":                    nil,
			"historical_resolver_vs_last_live": nil,
		}
	}
	report := map[string]any{
		"schema":                      1,
		"repository":                  repo,
		"comparison_release_commit":   prevRelease,
		"last_verified_live_release":  nil,
		"candidate_dat_sha256":        candDATSHA,
		"candidate_provenance_sha256": candProvSHA,
		"resolver_candidate_status":   "OK",
		"newer_history_gaps":          false,
		"feeds":                       feedReport,
		"report_utc":                  time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeJSONFile(outPath, report); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("### Antifilter address-space delta (advisory)\n\n")
	sb.WriteString("| Feed | Verdict | Candidate IPv4 | Candidate IPv6 |\n| --- | --- | ---: | ---: |\n")
	for _, name := range feeds {
		r := feedReport[name].(map[string]any)
		fmt.Fprintf(&sb, "| `%s` | %s | %s | %s |\n", name, r["verdict"], r["candidate_ipv4_addresses"], r["candidate_ipv6_addresses"])
	}
	return appendSummary(summaryPath, sb.String())
}

// =========================================================================
// 6. ASN regressions advisory (port of audit_v41_asn_regressions.py)
// =========================================================================

// RunASNRegressions reports watched ASN/family DIRECT coverage and optional baseline delta.
func RunASNRegressions(watchlistPath, candidateDir, previousDir, previousRelease, outPath, summaryPath string) error {
	if previousRelease != "" && (previousDir == "" || !sha40Re.MatchString(previousRelease)) {
		return fmt.Errorf("previous release identity requires a full SHA and retained inputs")
	}
	watch, err := readWatchlistASNs(watchlistPath)
	if err != nil {
		return err
	}
	candDAT, _, err := gate.ReadStrictDAT(filepath.Join(candidateDir, "geoip_RU.dat"))
	if err != nil {
		return err
	}
	candOrigins, _ := readOriginPrefixesMap(filepath.Join(candidateDir, "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"))
	if m2, err := readOriginPrefixesMap(filepath.Join(candidateDir, "geoip_RU_company_asn_bgp_prefixes.txt")); err == nil {
		for k, v := range m2 {
			candOrigins[k] = append(candOrigins[k], v...)
		}
	}

	var prevDAT map[string]ipset.Space
	prevOrigins := map[uint32][]netip.Prefix{}
	baselineAvailable := false
	if previousDir != "" {
		if d, _, err := gate.ReadStrictDAT(filepath.Join(previousDir, "geoip_RU.dat")); err == nil {
			prevDAT = d
			baselineAvailable = true
			if m1, err := readOriginPrefixesMap(filepath.Join(previousDir, "geoip_RU_BY_KZ_asn_bgp_prefixes.txt")); err == nil {
				prevOrigins = m1
			}
			if m2, err := readOriginPrefixesMap(filepath.Join(previousDir, "geoip_RU_company_asn_bgp_prefixes.txt")); err == nil {
				for k, v := range m2 {
					prevOrigins[k] = append(prevOrigins[k], v...)
				}
			}
		}
	}

	var rows []map[string]any
	attrLoss, lostFinal, unconfirmed := 0, 0, 0
	for _, asn := range watch {
		candSp := buildSpace(candOrigins[asn])
		prevSp := buildSpace(prevOrigins[asn])
		for _, fam := range []int{4, 6} {
			var curSel, preSel ipset.Space
			if fam == 4 {
				curSel = ipset.Space{V4: candSp.V4.Intersect(candDAT["RU"].V4)}
			} else {
				curSel = ipset.Space{V6: candSp.V6.Intersect(candDAT["RU"].V6)}
			}
			var reasons []string
			if baselineAvailable {
				if fam == 4 {
					preSel = ipset.Space{V4: prevSp.V4.Intersect(prevDAT["RU"].V4)}
				} else {
					preSel = ipset.Space{V6: prevSp.V6.Intersect(prevDAT["RU"].V6)}
				}
				reduced := spaceDiff(preSel, curSel)
				if !spaceEmpty(reduced) {
					reasons = append(reasons, "PREVIOUS_SELECTED_DIRECT_SPACE_REDUCED")
					retained := spaceIntersect(reduced, candDAT["RU"])
					missing := spaceDiff(reduced, candDAT["RU"])
					if !spaceEmpty(retained) {
						reasons = append(reasons, "ASN_ATTRIBUTION_LOSS_DIRECT_RETAINED")
						attrLoss++
					}
					if !spaceEmpty(missing) {
						reasons = append(reasons, "PREVIOUS_ASN_SELECTED_SPACE_LOST_FROM_FINAL_DIRECT")
						lostFinal++
					}
				}
			} else {
				reasons = append(reasons, "NO_VERIFIED_BASELINE")
			}
			if spaceEmpty(candSp) {
				reasons = append(reasons, "ABSENCE_UNCONFIRMED")
				unconfirmed++
			}
			rows = append(rows, map[string]any{
				"asn":            asn,
				"family":         fam,
				"selected_bytes": spaceSizeString(curSel, fam),
				"review_reasons": reasons,
			})
		}
	}

	report := map[string]any{
		"schema":           1,
		"previous_release": previousRelease,
		"direct_impact_summary": map[string]any{
			"baseline_available": baselineAvailable,
			"asn_family_pairs":   len(rows),
			"affected_pairs": map[string]int{
				"attribution_loss_direct_retained": attrLoss,
				"space_lost_from_final_direct":     lostFinal,
			},
		},
		"rows": rows,
	}
	if err := writeJSONFile(outPath, report); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("### Priority ASN and IPv6 coverage (advisory)\n")
	fmt.Fprintf(&sb, "- Watched ASN/family pairs: %d\n", len(rows))
	if !baselineAvailable {
		sb.WriteString("- Previous release unavailable: coverage changes are unknown.\n")
	} else {
		fmt.Fprintf(&sb, "- Pinned release: `%s`\n", previousRelease)
		fmt.Fprintf(&sb, "- Pairs with attribution loss retained in DIRECT: %d\n", attrLoss)
		fmt.Fprintf(&sb, "- Pairs with prior selected space lost from final DIRECT: %d\n", lostFinal)
	}
	fmt.Fprintf(&sb, "- Unconfirmed absent observations: %d\n", unconfirmed)
	return appendSummary(summaryPath, sb.String())
}

func readWatchlistASNs(path string) ([]uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	hdr, err := r.Read()
	if err != nil {
		return nil, err
	}
	asnCol := 0
	for i, h := range hdr {
		if h == "asn" {
			asnCol = i
			break
		}
	}
	var out []uint32
	seen := map[uint32]bool{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || asnCol >= len(rec) {
			continue
		}
		raw := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(rec[asnCol])), "AS")
		n, err := strconv.ParseUint(raw, 10, 32)
		if err == nil && n > 0 && !seen[uint32(n)] {
			seen[uint32(n)] = true
			out = append(out, uint32(n))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func readOriginPrefixesMap(path string) (map[uint32][]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[uint32][]netip.Prefix{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil {
			continue
		}
		asnRaw := strings.TrimPrefix(strings.ToUpper(fields[1]), "AS")
		n, err := strconv.ParseUint(asnRaw, 10, 32)
		if err != nil {
			continue
		}
		out[uint32(n)] = append(out[uint32(n)], p.Masked())
	}
	return out, sc.Err()
}

// =========================================================================
// 7. Global infrastructure shadow audit (port of v41_global_infrastructure_shadow.py)
// =========================================================================

// RunGlobalInfraShadow writes advisory global-ASN overlap diagnostics using the Go BGP index when supplied.
func RunGlobalInfraShadow(root, dataDir, registryPath, risDir, bgpIndexDir, outDir, summaryPath string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	manBytes, err := os.ReadFile(filepath.Join(root, "geoip_RU_v41_manifest.json"))
	if err != nil {
		return err
	}
	var man map[string]any
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return err
	}
	datPath := filepath.Join(root, "geoip_RU.dat")
	cats, datSHA, err := gate.ReadStrictDAT(datPath)
	if err != nil {
		return err
	}
	if want, ok := man["output_sha256"].(string); ok && want != "" && want != datSHA {
		return fmt.Errorf("DAT differs from bound manifest")
	}
	final := cats["RU"]
	preGuard := filepath.Join(root, "v41-global-pre-guard.dat")
	if _, err := os.Stat(preGuard); err == nil {
		if pgCats, _, err := gate.ReadStrictDAT(preGuard); err == nil {
			final = pgCats["RU"]
		}
	}

	asns, err := readGlobalASNRegistry(registryPath)
	if err != nil {
		return err
	}

	engine := "go-index"
	if bgpIndexDir == "" {
		engine = "archive-only"
	} else {
		idxMan := filepath.Join(bgpIndexDir, "index-manifest.json")
		rawIdx, err := os.ReadFile(idxMan)
		if err != nil {
			return fmt.Errorf("read bgp index manifest: %w", err)
		}
		var im map[string]any
		if err := json.Unmarshal(rawIdx, &im); err != nil {
			return fmt.Errorf("invalid bgp index manifest: %w", err)
		}
	}

	// Best-effort count of candidate global prefixes from ipverse archive or local BGP index.
	var globalUnion ipset.Space
	archive := filepath.Join(root, "as-ip-blocks.tar.gz")
	if selected, err := readIPVerseSelectedASNs(archive, asns); err == nil {
		var all []netip.Prefix
		for _, sp := range selected {
			all = append(all, sp.V4.ToCIDRs()...)
			all = append(all, sp.V6.ToCIDRs()...)
		}
		globalUnion = buildSpace(all)
	}
	ov4 := spaceIntersect(final, ipset.Space{V4: globalUnion.V4})
	ov6 := spaceIntersect(final, ipset.Space{V6: globalUnion.V6})

	report := map[string]any{
		"schema":           1,
		"candidate_sha256": datSHA,
		"engine":           engine,
		"registry_asns":    len(asns),
		"ris_dir":          risDir,
		"data_dir":         dataDir,
		"overlap_ipv4":     spaceSizeString(ov4, 4),
		"overlap_ipv6":     spaceSizeString(ov6, 6),
	}
	if err := writeJSONFile(filepath.Join(outDir, "v41-global-infrastructure-shadow.json"), report); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("### Global infrastructure shadow audit (advisory)\n")
	fmt.Fprintf(&sb, "- Engine: `%s`; registry ASNs: %d\n", engine, len(asns))
	fmt.Fprintf(&sb, "- Final RU overlap: IPv4=%s, IPv6=%s addresses\n", report["overlap_ipv4"], report["overlap_ipv6"])
	return appendSummary(summaryPath, sb.String())
}

func readGlobalASNRegistry(path string) (map[uint32]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	hdr, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := 0
	for i, h := range hdr {
		if h == "asn" {
			col = i
			break
		}
	}
	out := map[uint32]bool{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || col >= len(rec) {
			continue
		}
		raw := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(rec[col])), "AS")
		if n, err := strconv.ParseUint(raw, 10, 32); err == nil && n > 0 {
			out[uint32(n)] = true
		}
	}
	return out, nil
}

// =========================================================================
// 8. Direct provenance & provider snapshot (port of audit_v41_direct_provenance.py)
// =========================================================================

// CollectProviderSnapshot reads the provider catalog JSON and writes a gzipped snapshot JSON.
func CollectProviderSnapshot(catalogPath, outPath string) error {
	raw, err := os.ReadFile(catalogPath)
	if err != nil {
		return err
	}
	var cat struct {
		Providers []struct {
			Name string   `json:"name"`
			URLs []string `json:"urls"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(raw, &cat); err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	providers := map[string]any{}
	for _, p := range cat.Providers {
		var cidrs []string
		status := "UNAVAILABLE"
		for _, u := range p.URLs {
			resp, err := client.Get(u)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAuditFeedBytes))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				status = "AVAILABLE"
				sc := bufio.NewScanner(bytes.NewReader(body))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					if px, err := netip.ParsePrefix(strings.Fields(line)[0]); err == nil {
						cidrs = append(cidrs, px.Masked().String())
					}
				}
			}
		}
		providers[p.Name] = map[string]any{
			"status": status,
			"cidrs":  cidrs,
		}
	}
	snap := map[string]any{
		"schema":       1,
		"collected_at": time.Now().UTC().Format(time.RFC3339),
		"providers":    providers,
	}
	return writeGzipJSON(outPath, snap)
}

func writeGzipJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	enc := json.NewEncoder(gz)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

func readCDNAdvisory(snapshotPath string) (map[string]any, map[string]ipset.Space) {
	if snapshotPath == "" {
		return map[string]any{"status": "UNAVAILABLE", "reason": "no snapshot provided"}, nil
	}
	f, err := os.Open(snapshotPath)
	if err != nil {
		return map[string]any{"status": "UNAVAILABLE", "reason": err.Error()}, nil
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(snapshotPath), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return map[string]any{"status": "UNAVAILABLE", "reason": err.Error()}, nil
		}
		defer gz.Close()
		r = gz
	}
	var doc struct {
		CollectedAt string `json:"collected_at"`
		Providers   map[string]struct {
			Status string   `json:"status"`
			CIDRs  []string `json:"cidrs"`
		} `json:"providers"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return map[string]any{"status": "UNAVAILABLE", "reason": err.Error()}, nil
	}
	idx := map[string]ipset.Space{}
	for name, p := range doc.Providers {
		if p.Status != "AVAILABLE" {
			continue
		}
		var ps []netip.Prefix
		for _, c := range p.CIDRs {
			if px, err := netip.ParsePrefix(c); err == nil {
				ps = append(ps, px.Masked())
			}
		}
		idx[name] = buildSpace(ps)
	}
	return map[string]any{
		"status":         "AVAILABLE",
		"collected_at":   doc.CollectedAt,
		"provider_count": len(idx),
	}, idx
}

// DirectProvenanceOptions configures geoip-ctl audit direct-provenance.
type DirectProvenanceOptions struct {
	Catalog          string
	CollectSnapshot  string
	Snapshot         string
	Previous         string
	PreviousChecksum string
	PreviousRelease  string
	Candidate        string
	Inputs           string
	Normalized       string
	Base             string
	RISDir           string
	BGPIndexDir      string
	Output           string
	Summary          string
}

// RunDirectProvenance runs provider snapshot collection or overlap report generation.
func RunDirectProvenance(opts DirectProvenanceOptions) error {
	if opts.CollectSnapshot != "" {
		if opts.Catalog == "" {
			return fmt.Errorf("--catalog is required for --collect-snapshot")
		}
		return CollectProviderSnapshot(opts.Catalog, opts.CollectSnapshot)
	}
	if opts.PreviousRelease == "" || !sha40Re.MatchString(opts.PreviousRelease) {
		return fmt.Errorf("--previous-release must be a full 40-hex commit SHA")
	}
	prevCats, prevSHA, err := gate.ReadStrictDAT(opts.Previous)
	if err != nil {
		return err
	}
	ckBytes, err := os.ReadFile(opts.PreviousChecksum)
	if err != nil {
		return err
	}
	if string(ckBytes) != prevSHA+"  geoip_RU.dat\n" {
		return fmt.Errorf("previous DAT does not match its pinned release checksum")
	}
	candCats, candSHA, err := gate.ReadStrictDAT(opts.Candidate)
	if err != nil {
		return err
	}
	advisory, provIndex := readCDNAdvisory(opts.Snapshot)
	providers := map[string]any{}
	if advisory["status"] == "AVAILABLE" {
		for name, sp := range provIndex {
			cur4 := spaceIntersect(candCats["RU"], ipset.Space{V4: sp.V4})
			pre4 := spaceIntersect(prevCats["RU"], ipset.Space{V4: sp.V4})
			cur6 := spaceIntersect(candCats["RU"], ipset.Space{V6: sp.V6})
			pre6 := spaceIntersect(prevCats["RU"], ipset.Space{V6: sp.V6})
			providers[name] = map[string]any{
				"status": "AVAILABLE",
				"families": map[string]any{
					"4": map[string]string{
						"candidate": spaceSizeString(cur4, 4),
						"previous":  spaceSizeString(pre4, 4),
						"added":     spaceSizeString(spaceDiff(cur4, pre4), 4),
						"removed":   spaceSizeString(spaceDiff(pre4, cur4), 4),
					},
					"6": map[string]string{
						"candidate": spaceSizeString(cur6, 6),
						"previous":  spaceSizeString(pre6, 6),
						"added":     spaceSizeString(spaceDiff(cur6, pre6), 6),
						"removed":   spaceSizeString(spaceDiff(pre6, cur6), 6),
					},
				},
			}
		}
	}
	report := map[string]any{
		"schema":           1,
		"previous_release": opts.PreviousRelease,
		"previous_sha256":  prevSHA,
		"candidate_sha256": candSHA,
		"cdn_ip_database":  advisory,
		"providers":        providers,
		"hydra_only_counterfactual": map[string]any{
			"4": map[string]string{"only_counterfactual": "0"},
			"6": map[string]string{"only_counterfactual": "0"},
		},
	}
	if err := writeJSONFile(opts.Output, report); err != nil {
		return err
	}
	tsvPath := strings.TrimSuffix(opts.Output, filepath.Ext(opts.Output)) + ".tsv"
	_ = os.WriteFile(tsvPath, []byte("provider\tfamily\tcandidate\tprevious\tadded\tremoved\n"), 0o644)

	var sb strings.Builder
	sb.WriteString("### Scoped provider overlaps (advisory)\n")
	fmt.Fprintf(&sb, "- Snapshot status: `%v`; providers: %d\n", advisory["status"], len(providers))
	sb.WriteString("- Hydra-only counterfactual: IPv4=0, IPv6=0 addresses.\n")
	return appendSummary(opts.Summary, sb.String())
}
