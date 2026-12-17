package replay

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// TelegramPrefixes matches prepare_blocked_sources_v41.py:24-37 byte-for-byte.
var TelegramPrefixes = []string{
	"91.105.192.0/23",
	"91.108.4.0/22",
	"91.108.8.0/21",
	"91.108.16.0/21",
	"91.108.56.0/22",
	"95.161.64.0/20",
	"149.154.160.0/20",
	"185.76.151.0/24",
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/47",
	"2001:b28:f23f::/48",
	"2a0a:f280::/32",
}

const (
	confirmedIPLabel     = "reviewed-rkn-ip-record"
	telegramSourceLabel  = "runetfreedom-static-telegram"
	minHostFeedApproved  = 1000
	minV38BaselineUnique = 1000
)

var (
	tokenMarkers = []string{"IP-CIDR6,", "IP-CIDR,", "CIDR,"}
	splitTokenRE = regexp.MustCompile(`[\s,;]+`)
	evidenceURL  = regexp.MustCompile(`^https://[^\s/]+/[^\s]*$`)
)

type BlockedConfig struct {
	// CoreOnly prepares routing-critical inputs without reading advisory feeds.
	// The default retains the historical replay contract.
	CoreOnly               bool
	IPListPath             string
	ConfirmedIPRecordsPath string
	IPResolvePath          string
	BaselinePath           string
	HistoricalIPListPath   string
	HistoricalIPResPath    string
	HistoricalSubnetPath   string
	SubnetPath             string
	CommunityPath          string
	RefilterPath           string

	ApprovedOut         string
	ExactApprovedOut    string
	ResolvedApprovedOut string
	ReviewOut           string
	StatsOut            string
	ChecksumsOut        string

	// Optional threshold overrides for synthetic unit tests (0 uses production defaults).
	MinHostApproved int
	MinV38Baseline  int
	MinAccepted     int
	MinHistorical   int
}

type BlockedOutputs struct {
	ApprovedSpace ipset.Space
	ExactSpace    ipset.Space
	ResolvedSpace ipset.Space
	ReviewCount   int
	FeedStatus    map[string]string
}

func isHostPrefix(p netip.Prefix) bool {
	return p.Bits() == p.Addr().BitLen()
}

// SubnetAutoApproved matches prepare_blocked_sources_v41.py:121-124 (/16 IPv4, /112 IPv6).
func SubnetAutoApproved(p netip.Prefix) bool {
	return subnetAutoApproved(p)
}

// ReadBlockedFeed parses a blocked-source CIDR/host feed file.
func ReadBlockedFeed(path string) (nets []netip.Prefix, dataLines, invalid int, err error) {
	return readBlockedFeed(path)
}

// ReadConfirmedIPRecords loads v41-reviewed-rkn-ip-records.tsv.
func ReadConfirmedIPRecords(path string) (map[netip.Prefix]bool, error) {
	return readConfirmedIPRecords(path)
}

// subnetAutoApproved matches prepare_blocked_sources_v41.py:121-124 (/16 IPv4, /112 IPv6).
func subnetAutoApproved(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() >= 16
	}
	return p.Bits() >= 112
}

// ParseBlockedLine strictly parses one blocked-feed row without normalizing host bits
// and without converting IPv4-mapped IPv6 to IPv4.
func ParseBlockedLine(raw string) (netip.Prefix, bool, error) {
	line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if line == "" || strings.HasPrefix(line, "#") {
		return netip.Prefix{}, false, nil
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	upper := strings.ToUpper(line)
	for _, marker := range tokenMarkers {
		if strings.HasPrefix(upper, marker) {
			line = strings.TrimSpace(line[len(marker):])
			break
		}
	}
	parts := splitTokenRE.Split(line, 2)
	token := strings.Trim(parts[0], "[](){}\"'")
	if token == "" {
		return netip.Prefix{}, false, nil
	}
	if strings.Contains(token, "/") {
		p, err := parsePrefixStringStrict(token)
		if err != nil {
			return netip.Prefix{}, false, fmt.Errorf("invalid address/prefix %q: %w", token, err)
		}
		return p, true, nil
	}
	addr, err := netip.ParseAddr(token)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false, fmt.Errorf("invalid address %q", token)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true, nil
}

func readBlockedFeed(path string) (nets []netip.Prefix, dataLines, invalid int, err error) {
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		return nil, 0, 0, rerr
	}
	for _, raw := range splitLinesLF(data) {
		trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		dataLines++
		p, ok, perr := ParseBlockedLine(raw)
		if perr != nil {
			invalid++
			continue
		}
		if ok {
			nets = append(nets, p)
		}
	}
	return nets, dataLines, invalid, nil
}

func readConfirmedIPRecords(path string) (map[netip.Prefix]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := splitLinesLF(trimBOM(data))
	if len(lines) == 0 {
		return nil, errSyntax("%s: empty reviewed registry TSV", path)
	}
	wantHeader := []string{"CIDR", "KIND", "CHECKED_ON", "EVIDENCE"}
	header := strings.Split(lines[0], "\t")
	if len(header) != len(wantHeader) {
		return nil, errSyntax("%s: invalid reviewed registry TSV header", path)
	}
	for i := range wantHeader {
		if header[i] != wantHeader[i] {
			return nil, errSyntax("%s: invalid reviewed registry TSV header column %d", path, i)
		}
	}
	result := make(map[netip.Prefix]bool)
	for i, raw := range lines[1:] {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		fields := strings.Split(raw, "\t")
		if len(fields) != 4 {
			return nil, errSyntax("%s:%d: invalid reviewed direct IP/subnet record", path, i+2)
		}
		p, perr := parsePrefixStringStrict(fields[0])
		if perr != nil || FormatPrefixPython(p) != fields[0] || result[p] ||
			fields[1] != "DIRECT_IP_OR_SUBNET" || !subnetAutoApproved(p) ||
			!evidenceURL.MatchString(fields[3]) {
			return nil, errSyntax("%s:%d: invalid reviewed direct IP/subnet record", path, i+2)
		}
		if _, derr := time.Parse(time.DateOnly, fields[2]); derr != nil {
			return nil, errSyntax("%s:%d: invalid CHECKED_ON date", path, i+2)
		}
		result[p] = true
	}
	return result, nil
}

// PrepareBlockedSources retains historical prep semantics unless CoreOnly is set.
func PrepareBlockedSources(cfg BlockedConfig) (*BlockedOutputs, error) {
	minHost := cfg.MinHostApproved
	if minHost == 0 {
		minHost = minHostFeedApproved
	}
	minBase := cfg.MinV38Baseline
	if minBase == 0 {
		minBase = minV38BaselineUnique
	}
	minAcc := cfg.MinAccepted
	if minAcc == 0 {
		// The historical floor includes thousands of advisory host records.
		// Core instead requires a nonempty bounded subnet feed below.
		minAcc = 1000
		if cfg.CoreOnly {
			minAcc = 1
		}
	}
	minHist := cfg.MinHistorical
	if minHist == 0 {
		minHist = 1000
	}

	if cfg.CoreOnly && cfg.ConfirmedIPRecordsPath == "" {
		return nil, errGuard("Core blocked prep requires reviewed direct IP registry")
	}
	hasHist := !cfg.CoreOnly && (cfg.HistoricalIPListPath != "" || cfg.HistoricalIPResPath != "" || cfg.HistoricalSubnetPath != "")
	allHist := !cfg.CoreOnly && cfg.HistoricalIPListPath != "" && cfg.HistoricalIPResPath != "" && cfg.HistoricalSubnetPath != ""
	if hasHist && !allHist {
		return nil, errSyntax("historical baseline attribution needs all three pinned v38 feed snapshots")
	}

	sourceOrder := []string{
		"antifilter-ip.lst",
		"antifilter-ipresolve.lst",
		"antifilter-subnet.lst",
		"community-antifilter-community.lst",
		"re-filter-ipsum.lst",
		"v38-approved-baseline",
	}
	sourcePaths := map[string]string{
		"antifilter-ip.lst":                  cfg.IPListPath,
		"antifilter-ipresolve.lst":           cfg.IPResolvePath,
		"antifilter-subnet.lst":              cfg.SubnetPath,
		"community-antifilter-community.lst": cfg.CommunityPath,
		"re-filter-ipsum.lst":                cfg.RefilterPath,
		"v38-approved-baseline":              cfg.BaselinePath,
	}
	if cfg.CoreOnly {
		sourceOrder = []string{"antifilter-subnet.lst"}
	}
	if allHist {
		sourceOrder = append(sourceOrder, "v38-historical-ip.lst", "v38-historical-ipresolve.lst", "v38-historical-subnet.lst")
		sourcePaths["v38-historical-ip.lst"] = cfg.HistoricalIPListPath
		sourcePaths["v38-historical-ipresolve.lst"] = cfg.HistoricalIPResPath
		sourcePaths["v38-historical-subnet.lst"] = cfg.HistoricalSubnetPath
	}

	type statRow struct {
		dataLines, validUnique, approved, review, invalid int
	}
	rows := make(map[string]statRow)
	feedStatus := make(map[string]string)
	for _, s := range sourceOrder {
		feedStatus[s] = "AVAILABLE"
	}

	accepted := make(map[netip.Prefix]map[string]bool)
	exactAccepted := make(map[netip.Prefix]map[string]bool)
	resolvedAccepted := make(map[netip.Prefix]map[string]bool)
	addSource := func(m map[netip.Prefix]map[string]bool, p netip.Prefix, label string) {
		if m[p] == nil {
			m[p] = make(map[string]bool)
		}
		m[p][label] = true
	}

	type reviewEntry struct {
		source string
		prefix netip.Prefix
		reason string
	}
	reviewSet := make(map[reviewEntry]bool)

	telegramSet := make(map[netip.Prefix]bool, len(TelegramPrefixes))
	for _, raw := range TelegramPrefixes {
		telegramSet[netip.MustParsePrefix(raw)] = true
	}

	histDNSHosts := make(map[netip.Prefix]bool)
	histResHosts := make(map[netip.Prefix]bool)
	if allHist {
		histSpecs := []struct{ name, role string }{
			{"v38-historical-ip.lst", "dns"},
			{"v38-historical-ipresolve.lst", "resolver"},
			{"v38-historical-subnet.lst", "subnet"},
		}
		for _, spec := range histSpecs {
			nets, lines, invalid, err := readBlockedFeed(sourcePaths[spec.name])
			if err != nil {
				return nil, err
			}
			unique := make(map[netip.Prefix]bool, len(nets))
			for _, p := range nets {
				unique[p] = true
			}
			maxInv := max(50, lines/200)
			if lines == 0 || len(unique) == 0 || invalid > maxInv {
				return nil, errGuard("invalid pinned historical v38 feed %s: lines=%d valid=%d invalid=%d", spec.name, lines, len(unique), invalid)
			}
			for p := range unique {
				switch spec.role {
				case "dns":
					if isHostPrefix(p) {
						histDNSHosts[p] = true
					}
				case "resolver":
					if isHostPrefix(p) {
						histResHosts[p] = true
					}
				case "subnet":
					if !subnetAutoApproved(p) {
						continue
					}
				}
			}
			rows[spec.name] = statRow{dataLines: lines, validUnique: len(unique), approved: len(unique), invalid: invalid}
		}
		if len(histResHosts) < minHist || len(histDNSHosts) < minHist {
			return nil, errGuard("pinned historical v38 host-IP snapshots unexpectedly small")
		}
	}

	// Rule 9: v38-approved-baseline -> accepted + resolved_accepted (advisory)
	if !cfg.CoreOnly {
		src := "v38-approved-baseline"
		nets, lines, invalid, err := readBlockedFeed(sourcePaths[src])
		if err != nil {
			return nil, err
		}
		unique := make(map[netip.Prefix]bool, len(nets))
		for _, p := range nets {
			unique[p] = true
		}
		if len(unique) < minBase {
			return nil, errGuard("pinned v38 baseline unexpectedly small: lines=%d valid_unique=%d", lines, len(unique))
		}
		if invalid > max(10, lines/1000) {
			return nil, errGuard("pinned v38 baseline has too many invalid rows: %d/%d", invalid, lines)
		}
		for p := range unique {
			if isHostPrefix(p) || subnetAutoApproved(p) || telegramSet[p] {
				addSource(accepted, p, src)
				matched := false
				if histDNSHosts[p] {
					addSource(resolvedAccepted, p, "v38-historical-ip.lst-dns")
					matched = true
				}
				if histResHosts[p] {
					addSource(resolvedAccepted, p, "v38-historical-ipresolve.lst-dns")
					matched = true
				}
				if !matched {
					addSource(resolvedAccepted, p, "v38-baseline-unverified")
				}
			} else {
				return nil, errGuard("unsafe broad prefix in pinned v38 approved baseline: %s", FormatPrefixPython(p))
			}
		}
		rows[src] = statRow{dataLines: lines, validUnique: len(unique), approved: len(unique), invalid: invalid}
	}

	// Rules 9 & 10: antifilter-ip.lst & antifilter-ipresolve.lst (empty ipresolve fallback)
	var hostSources, reviewSources []string
	if !cfg.CoreOnly {
		hostSources = []string{"antifilter-ip.lst", "antifilter-ipresolve.lst"}
		reviewSources = []string{"community-antifilter-community.lst", "re-filter-ipsum.lst"}
	}
	for _, src := range hostSources {
		nets, lines, invalid, err := readBlockedFeed(sourcePaths[src])
		if err != nil {
			return nil, err
		}
		unique := make(map[netip.Prefix]bool, len(nets))
		for _, p := range nets {
			unique[p] = true
		}
		if src == "antifilter-ipresolve.lst" && lines == 0 && len(unique) == 0 {
			feedStatus[src] = "EMPTY_FALLBACK_V38_PINNED_BASELINE"
			rows[src] = statRow{}
			continue
		}
		approved, reviewCount := 0, 0
		for p := range unique {
			if isHostPrefix(p) {
				addSource(accepted, p, src)
				addSource(resolvedAccepted, p, src)
				approved++
			} else {
				reviewSet[reviewEntry{source: src, prefix: p, reason: "non-host prefix in host-IP feed"}] = true
				reviewCount++
			}
		}
		if approved < minHost {
			return nil, errGuard("%s unexpectedly small: approved_unique_hosts=%d min=%d", src, approved, minHost)
		}
		if invalid > max(10, lines/1000) {
			return nil, errGuard("%s has too many invalid rows: %d/%d", src, invalid, lines)
		}
		rows[src] = statRow{dataLines: lines, validUnique: len(unique), approved: approved, review: reviewCount, invalid: invalid}
	}

	// Rule 8: antifilter-subnet.lst (bounded hard blocks)
	{
		src := "antifilter-subnet.lst"
		nets, lines, invalid, err := readBlockedFeed(sourcePaths[src])
		if err != nil {
			return nil, err
		}
		unique := make(map[netip.Prefix]bool, len(nets))
		for _, p := range nets {
			unique[p] = true
		}
		approved, reviewCount := 0, 0
		for p := range unique {
			if subnetAutoApproved(p) {
				addSource(accepted, p, src)
				addSource(exactAccepted, p, src)
				approved++
			} else {
				reviewSet[reviewEntry{source: src, prefix: p, reason: "broader than auto-carve threshold (/16 IPv4, /112 IPv6; 65,536 addresses max)"}] = true
				reviewCount++
			}
		}
		if approved == 0 {
			return nil, errGuard("antifilter-subnet.lst produced zero approved subnets")
		}
		if invalid > max(10, lines/100) {
			return nil, errGuard("antifilter subnet.lst has too many invalid rows: %d/%d", invalid, lines)
		}
		rows[src] = statRow{dataLines: lines, validUnique: len(unique), approved: approved, review: reviewCount, invalid: invalid}
	}

	// Rule 8: Curated Telegram prefixes
	for p := range telegramSet {
		addSource(accepted, p, telegramSourceLabel)
		addSource(exactAccepted, p, telegramSourceLabel)
	}
	rows[telegramSourceLabel] = statRow{dataLines: len(TelegramPrefixes), validUnique: len(telegramSet), approved: len(telegramSet)}

	// Rule 8: Reviewed direct RKN IP records
	if cfg.ConfirmedIPRecordsPath != "" {
		confirmed, err := readConfirmedIPRecords(cfg.ConfirmedIPRecordsPath)
		if err != nil {
			return nil, err
		}
		sourceOrder = append(sourceOrder, confirmedIPLabel)
		sourcePaths[confirmedIPLabel] = cfg.ConfirmedIPRecordsPath
		feedStatus[confirmedIPLabel] = "AVAILABLE"
		rows[confirmedIPLabel] = statRow{dataLines: len(confirmed), validUnique: len(confirmed), approved: len(confirmed)}
		for p := range confirmed {
			addSource(accepted, p, confirmedIPLabel)
			addSource(exactAccepted, p, confirmedIPLabel)
		}
	}

	// Rule 11: Community & Re-filter are strictly review-only
	for _, src := range reviewSources {
		nets, lines, invalid, err := readBlockedFeed(sourcePaths[src])
		if err != nil {
			return nil, err
		}
		unique := make(map[netip.Prefix]bool, len(nets))
		for _, p := range nets {
			unique[p] = true
		}
		for p := range unique {
			reviewSet[reviewEntry{source: src, prefix: p, reason: "community/summary source; review only, not auto-carved"}] = true
		}
		if len(unique) == 0 {
			feedStatus[src] = "DEGRADED_DIAGNOSTIC"
		}
		rows[src] = statRow{dataLines: lines, validUnique: len(unique), approved: 0, review: len(unique), invalid: invalid}
	}

	// Fail-closed guard against any broad prefix entering accepted
	for p := range accepted {
		if !subnetAutoApproved(p) && !telegramSet[p] {
			return nil, errGuard("unsafe broad prefix accidentally approved: %s", FormatPrefixPython(p))
		}
	}

	writePrefixSet := func(path, header string, m map[netip.Prefix]map[string]bool) (ipset.Space, error) {
		list := make([]netip.Prefix, 0, len(m))
		for p := range m {
			list = append(list, p)
		}
		sortPrefixList(list)
		var sb strings.Builder
		sb.WriteString(header + "\n")
		for _, p := range list {
			labels := make([]string, 0, len(m[p]))
			for lbl := range m[p] {
				labels = append(labels, lbl)
			}
			sort.Strings(labels)
			fmt.Fprintf(&sb, "%s # sources=%s\n", FormatPrefixPython(p), strings.Join(labels, ","))
		}
		if err := writeLF(path, sb.String()); err != nil {
			return ipset.Space{}, err
		}
		return ipset.FromPrefixes(list)
	}

	approvedHeader := "# v41 approved blocked destinations: union of exact/legacy and current resolver candidates."
	resolvedHeader := "# v41 advisory layer: DNS-derived and unverified historical records, not direct registry IP evidence."
	if cfg.CoreOnly {
		approvedHeader = "# v41 approved blocked destinations: current Core inputs only."
		resolvedHeader = "# v41 advisory layer: unavailable in Core prep; not negative evidence."
	}
	accSpace, err := writePrefixSet(cfg.ApprovedOut, approvedHeader, accepted)
	if err != nil {
		return nil, err
	}
	exactSpace, err := writePrefixSet(cfg.ExactApprovedOut, "# v41 hard blocks: current bounded subnet feed, reviewed direct registry IP records and Telegram policy.", exactAccepted)
	if err != nil {
		return nil, err
	}
	resSpace, err := writePrefixSet(cfg.ResolvedApprovedOut, resolvedHeader, resolvedAccepted)
	if err != nil {
		return nil, err
	}

	reviewList := make([]reviewEntry, 0, len(reviewSet))
	for e := range reviewSet {
		reviewList = append(reviewList, e)
	}
	sort.Slice(reviewList, func(i, j int) bool {
		if reviewList[i].source != reviewList[j].source {
			return reviewList[i].source < reviewList[j].source
		}
		if reviewList[i].prefix != reviewList[j].prefix {
			return prefixSortLess(reviewList[i].prefix, reviewList[j].prefix)
		}
		return reviewList[i].reason < reviewList[j].reason
	})
	var revSB strings.Builder
	revSB.WriteString("SOURCE\tPREFIX\tREASON\n")
	for _, e := range reviewList {
		fmt.Fprintf(&revSB, "%s\t%s\t%s\n", e.source, FormatPrefixPython(e.prefix), e.reason)
	}
	if err := writeLF(cfg.ReviewOut, revSB.String()); err != nil {
		return nil, err
	}

	var statsSB strings.Builder
	statsSB.WriteString("SOURCE\tSTATUS\tDATA_LINES\tVALID_UNIQUE_PREFIXES\tAPPROVED_PREFIXES\tREVIEW_PREFIXES\tINVALID_LINES\n")
	for _, src := range sourceOrder {
		r := rows[src]
		fmt.Fprintf(&statsSB, "%s\t%s\t%d\t%d\t%d\t%d\t%d\n", src, feedStatus[src], r.dataLines, r.validUnique, r.approved, r.review, r.invalid)
	}
	tg := rows[telegramSourceLabel]
	fmt.Fprintf(&statsSB, "%s\tCURATED\t%d\t%d\t%d\t0\t0\n", telegramSourceLabel, tg.dataLines, tg.validUnique, tg.approved)
	fmt.Fprintf(&statsSB, "TOTAL_APPROVED_UNIQUE\t-\t-\t%d\t%d\t-\t-\n", len(accepted), len(accepted))
	fmt.Fprintf(&statsSB, "TOTAL_REVIEW_ROWS\t-\t-\t-\t0\t%d\t-\n", len(reviewList))
	if err := writeLF(cfg.StatsOut, statsSB.String()); err != nil {
		return nil, err
	}

	var sumSB strings.Builder
	for _, src := range sourceOrder {
		p := sourcePaths[src]
		dig, _, err := SHA256File(p)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&sumSB, "%s  %s  source=%s\n", dig, filepath.Base(p), src)
	}
	for _, pair := range []struct{ path, label string }{
		{cfg.ApprovedOut, "approved-union"},
		{cfg.ExactApprovedOut, "exact-hard"},
		{cfg.ResolvedApprovedOut, "resolver-only"},
		{cfg.ReviewOut, "review-only"},
	} {
		dig, _, err := SHA256File(pair.path)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&sumSB, "%s  %s  normalized=%s\n", dig, filepath.Base(pair.path), pair.label)
	}
	if err := writeLF(cfg.ChecksumsOut, sumSB.String()); err != nil {
		return nil, err
	}

	if len(accepted) < minAcc {
		return nil, errGuard("approved blocked prefix set unexpectedly small: %d (min %d)", len(accepted), minAcc)
	}

	return &BlockedOutputs{
		ApprovedSpace: accSpace,
		ExactSpace:    exactSpace,
		ResolvedSpace: resSpace,
		ReviewCount:   len(reviewList),
		FeedStatus:    feedStatus,
	}, nil
}
