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
	confirmedIPLabel    = "reviewed-rkn-ip-record"
	telegramSourceLabel = "runetfreedom-static-telegram"
)

var (
	tokenMarkers = []string{"IP-CIDR6,", "IP-CIDR,", "CIDR,"}
	splitTokenRE = regexp.MustCompile(`[\s,;]+`)
	evidenceURL  = regexp.MustCompile(`^https://[^\s/]+/[^\s]*$`)
)

type BlockedConfig struct {
	ConfirmedIPRecordsPath string
	SubnetPath             string
	ApprovedOut            string
	ExactApprovedOut       string
	ResolvedApprovedOut    string
	ReviewOut              string
	StatsOut               string
	ChecksumsOut           string
	MinAccepted            int
	hashCache              *FileHashCache
}
type BlockedOutputs struct {
	ApprovedSpace ipset.Space
	ExactSpace    ipset.Space
	ResolvedSpace ipset.Space
	ReviewCount   int
	FeedStatus    map[string]string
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
	return ParseBlockedFeed(data)
}

// ParseBlockedFeed parses a blocked-source snapshot.
func ParseBlockedFeed(data []byte) (nets []netip.Prefix, dataLines, invalid int, err error) {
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
	return ParseConfirmedIPRecords(path, data)
}

// ParseConfirmedIPRecords validates a reviewed registry snapshot.
func ParseConfirmedIPRecords(path string, data []byte) (map[netip.Prefix]bool, error) {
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

// PrepareBlockedSources constructs the bounded Core block inventory.
func PrepareBlockedSources(cfg BlockedConfig) (*BlockedOutputs, error) {
	minAcc := cfg.MinAccepted
	if minAcc == 0 {
		minAcc = 1
	}
	if cfg.ConfirmedIPRecordsPath == "" {
		return nil, errGuard("Core blocked prep requires reviewed direct IP registry")
	}
	sourceOrder := []string{"antifilter-subnet.lst"}
	sourcePaths := map[string]string{"antifilter-subnet.lst": cfg.SubnetPath}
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

	approvedHeader := "# v41 approved blocked destinations: current Core inputs only."
	resolvedHeader := "# v41 advisory layer: unavailable in Core prep; not negative evidence."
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
		dig, _, err := hashReplayFile(p, cfg.hashCache)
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
		dig, _, err := hashReplayFile(pair.path, cfg.hashCache)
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
