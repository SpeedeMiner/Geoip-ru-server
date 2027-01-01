package health

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// QualityAlertOptions configures quality audit issue reconciliation.
type QualityAlertOptions struct {
	Repo, DNSBGPPath, RPKIPath, OperatorOriginPath, ReviewSchedulePath   string
	DataDir, SummaryPath, TelegramCIDRPath, CDNLeakPath, RUBlockedFPPath string
	ResearchStatePath, PositiveDiscoveryPath                             string
	MaintenanceActionsStatePath                                          string
	ReviewDatesPath                                                      string
	RPKIAcknowledgementsPath, RUBlockedFPAcknowledgementsPath            string
	DryRun                                                               bool
	APIBaseURL                                                           string
	HTTPClient                                                           *http.Client
	Token                                                                string
}

func blockedAuthorizationFinding(path, kind string, optional bool) ([]QualityAlertFinding, error) {
	state, err := readJSONMap(path)
	if err != nil {
		if optional && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var items []string
	for _, key := range []string{"admission_batches", "batches"} {
		batches, _ := state[key].(map[string]any)
		for id, raw := range batches {
			batch, _ := raw.(map[string]any)
			if healthString(batch, "status") != "BLOCKED_AUTHORIZATION" {
				continue
			}
			batchID := healthString(batch, "batch_id")
			if batchID == "" {
				batchID = id
			}
			count := 0
			switch asns := batch["asns"].(type) {
			case []any:
				count = len(asns)
			case []string:
				count = len(asns)
			}
			item := fmt.Sprintf("%s batch_id=%s count=%d", kind, batchID, count)
			if reason := healthString(batch, "reason"); reason != "" {
				item += " reason=" + reason
			}
			items = append(items, item)
		}
	}
	if candidates, ok := state["candidates"].(map[string]any); ok {
		for id, raw := range candidates {
			candidate, _ := raw.(map[string]any)
			if healthString(candidate, "lifecycle_status") != "BLOCKED_AUTHORIZATION" {
				continue
			}
			item := fmt.Sprintf("%s candidate=%s count=1", kind, id)
			if reason := healthString(candidate, "reason"); reason != "" {
				item += " reason=" + reason
			}
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return nil, nil
	}
	sort.Strings(items)
	return []QualityAlertFinding{{Category: "Automation Auth", Detail: strings.Join(items, "; ")}}, nil
}

func ownerReviewQueueFindings(path string, optional bool) ([]QualityAlertFinding, error) {
	state, err := readJSONMap(path)
	if err != nil {
		if optional && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	queue, ok := state["owner_review_queue"].(map[string]any)
	if !ok || len(queue) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(queue))
	for k := range queue {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]QualityAlertFinding, 0, len(keys))
	for _, k := range keys {
		item, ok := queue[k].(map[string]any)
		if !ok {
			continue
		}
		detail := fmt.Sprintf("%s %s (%s): %s",
			healthString(item, "target_file"),
			healthString(item, "entry_key"),
			healthString(item, "class"),
			healthString(item, "summary"),
		)
		category := "Owner Review Required"
		if item["mandatory_hard_exclusion"] == true {
			category = "Mandatory Hard Exclusion Review"
		}
		out = append(out, QualityAlertFinding{Category: category, Detail: strings.TrimSpace(detail)})
	}
	return out, nil
}

func qualityRKNReviewFindings(report map[string]any) []QualityAlertFinding {
	rkn, ok := report["rkn_freshness"].(map[string]any)
	if !ok || rkn["snapshot_checked"] != true {
		return nil
	}
	candidates, ok := rkn["unblocked_candidates"].([]any)
	if !ok || len(candidates) == 0 {
		return nil
	}
	valid := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		candidate, ok := raw.(string)
		prefix, err := netip.ParsePrefix(candidate)
		if !ok || err != nil || prefix != prefix.Masked() {
			return nil
		}
		valid = append(valid, prefix.String())
	}
	sort.Strings(valid)
	return []QualityAlertFinding{{Category: "RKN review", Detail: fmt.Sprintf("%d previously reviewed address(es) are absent from the valid RKN snapshot: %s", len(valid), strings.Join(valid, ", "))}}
}

func qualityReviewAfterManualFindings(report map[string]any) []QualityAlertFinding {
	entries, ok := report["entries"].([]any)
	if !ok {
		return nil
	}
	var items []string
	for _, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok || healthString(entry, "status") != "NEEDS_MANUAL_REVIEW" {
			continue
		}
		item := fmt.Sprintf("%s row %d", healthString(entry, "file"), healthInt64(entry["row"]))
		if reason := healthString(entry, "reason"); reason != "" {
			item += ": " + reason
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil
	}
	sort.Strings(items)
	return []QualityAlertFinding{{Category: "Review-after manual review", Detail: strings.Join(items, "; ")}}
}

func qualityExpiringAcknowledgements(dataDir string, asOf time.Time, withinDays int) ([]QualityAlertFinding, error) {
	auditDir := filepath.Join(".github", "audits")
	if dataDir != "" {
		auditDir = filepath.Join(filepath.Dir(dataDir), "audits")
	}
	files := []struct{ name, header string }{
		{"rpki-invalid-acknowledgements.tsv", "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON"},
		{"ru-blocked-fp-acknowledgements.tsv", "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON"},
	}
	start := asOf.UTC().Truncate(24 * time.Hour)
	end := start.AddDate(0, 0, withinDays)
	var out []QualityAlertFinding
	for _, file := range files {
		path := filepath.Join(auditDir, file.name)
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		r := csv.NewReader(f)
		r.Comma = '\t'
		r.FieldsPerRecord = 5
		header, err := r.Read()
		if err != nil || strings.Join(header, "\t") != file.header {
			f.Close()
			return nil, fmt.Errorf("invalid acknowledgement header in %s", file.name)
		}
		for rowNum := 2; ; rowNum++ {
			row, readErr := r.Read()
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				f.Close()
				return nil, fmt.Errorf("%s row %d: %w", file.name, rowNum, readErr)
			}
			date, parseErr := time.Parse(time.DateOnly, row[4])
			if parseErr != nil || date.Format(time.DateOnly) != row[4] {
				f.Close()
				return nil, fmt.Errorf("%s row %d: invalid EXPIRES_ON", file.name, rowNum)
			}
			if !date.Before(start) && !date.After(end) {
				out = append(out, QualityAlertFinding{Category: "EXPIRING_ACKNOWLEDGEMENT", Detail: fmt.Sprintf("%s row %d expires on %s", file.name, rowNum, row[4])})
			}
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type QualityAlertFinding struct {
	Category string `json:"category"`
	Detail   string `json:"detail"`
}

type QualityAlertReport struct {
	Status                  string                       `json:"status"`
	Findings                []QualityAlertFinding        `json:"findings"`
	AcknowledgedInvalid     []RPKIAcknowledgement        `json:"acknowledged_invalid"`
	AcknowledgedRUBlockedFP []RUBlockedFPAcknowledgement `json:"acknowledged_ru_blocked_fp"`
	StateHash               string                       `json:"state_hash"`
	Body                    string                       `json:"body"`
}

// RPKIAcknowledgement records the exact observed invalid tuple and its expiry.
type RPKIAcknowledgement struct {
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
	ROAASN    uint32 `json:"roa_asn"`
	Reason    string `json:"reason"`
	ExpiresOn string `json:"expires_on"`
}

// RUBlockedFPAcknowledgement records a reviewed RU-BLOCKED leak tuple.
type RUBlockedFPAcknowledgement struct {
	Domain    string `json:"domain"`
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
	Reason    string `json:"reason"`
	ExpiresOn string `json:"expires_on"`
}

func readRUBlockedFPAcknowledgements(path string, today time.Time) ([]RUBlockedFPAcknowledgement, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	if !scanner.Scan() || scanner.Text() != "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON" {
		return nil, fmt.Errorf("invalid RU-BLOCKED FP acknowledgement header")
	}
	var out []RUBlockedFPAcknowledgement
	seen := map[string]bool{}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 5 {
			return nil, fmt.Errorf("invalid RU-BLOCKED FP acknowledgement row")
		}
		prefix, prefixErr := netip.ParsePrefix(parts[1])
		origin, originErr := strconv.ParseUint(parts[2], 10, 32)
		expires, dateErr := time.Parse("2006-01-02", parts[4])
		if !ruBlockedHost(parts[0]) || prefixErr != nil || prefix != prefix.Masked() || originErr != nil || origin == 0 || strings.TrimSpace(parts[3]) == "" || strings.TrimSpace(parts[3]) != parts[3] || dateErr != nil || expires.Format("2006-01-02") != parts[4] {
			return nil, fmt.Errorf("invalid RU-BLOCKED FP acknowledgement row")
		}
		key := fmt.Sprintf("%s/%s/%d", parts[0], prefix, origin)
		if seen[key] {
			return nil, fmt.Errorf("duplicate RU-BLOCKED FP acknowledgement tuple %s", key)
		}
		seen[key] = true
		if !expires.Before(today) {
			out = append(out, RUBlockedFPAcknowledgement{parts[0], prefix.String(), uint32(origin), parts[3], parts[4]})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func readRPKIAcknowledgements(path string, today time.Time) ([]RPKIAcknowledgement, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	if !scanner.Scan() || scanner.Text() != "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON" {
		return nil, fmt.Errorf("invalid RPKI acknowledgement header")
	}
	var out []RPKIAcknowledgement
	seen := map[string]bool{}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 5 {
			return nil, fmt.Errorf("invalid RPKI acknowledgement row")
		}
		prefix, err := netip.ParsePrefix(parts[0])
		origin, originErr := strconv.ParseUint(parts[1], 10, 32)
		roa, roaErr := strconv.ParseUint(parts[2], 10, 32)
		expires, dateErr := time.Parse("2006-01-02", parts[4])
		if err != nil || prefix != prefix.Masked() || originErr != nil || origin == 0 || roaErr != nil || roa == 0 || strings.TrimSpace(parts[3]) == "" || strings.TrimSpace(parts[3]) != parts[3] || dateErr != nil || expires.Format("2006-01-02") != parts[4] {
			return nil, fmt.Errorf("invalid RPKI acknowledgement row")
		}
		key := fmt.Sprintf("%s/%d/%d", prefix, origin, roa)
		if seen[key] {
			return nil, fmt.Errorf("duplicate RPKI acknowledgement tuple %s", key)
		}
		seen[key] = true
		if !expires.Before(today) {
			out = append(out, RPKIAcknowledgement{prefix.String(), uint32(origin), uint32(roa), parts[3], parts[4]})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type QualityAlertResult struct {
	QualityAlertReport
	Warnings    []string `json:"warnings,omitempty"`
	Action      string   `json:"action"`
	IssueNumber int      `json:"issue_number,omitempty"`
	Label       string   `json:"label"`
	DryRun      bool     `json:"dry_run"`
	Applied     bool     `json:"applied"`
}

func qualityRUBlockedFindings(report map[string]any) ([]QualityAlertFinding, bool) {
	findings, _, valid := qualityRUBlockedFindingsWithAcknowledgements(report, nil)
	return findings, valid
}

func qualityRUBlockedFindingsWithAcknowledgements(report map[string]any, acknowledgements []RUBlockedFPAcknowledgement) ([]QualityAlertFinding, []RUBlockedFPAcknowledgement, bool) {
	if healthString(report, "schema") != ruBlockedSchema || report["advisory_only"] != true {
		return nil, nil, false
	}
	leaks, ok := report["foreign_leaks"].([]any)
	if !ok {
		return nil, nil, false
	}
	switch healthString(report, "status") {
	case "PASS":
		return nil, nil, len(leaks) == 0
	case "REVIEW_REQUIRED":
		if len(leaks) == 0 {
			return nil, nil, false
		}
	default:
		return nil, nil, false
	}
	var findings []QualityAlertFinding
	var acknowledged []RUBlockedFPAcknowledgement
	for _, item := range leaks {
		leak, _ := item.(map[string]any)
		domain, ip := healthString(leak, "domain"), healthString(leak, "ip")
		asn := healthInt64(leak["origin_asn"])
		prefix, err := netip.ParsePrefix(healthString(leak, "prefix_in_dat"))
		addr, addrErr := netip.ParseAddr(ip)
		if !ruBlockedHost(domain) || asn <= 0 || asn > 4294967295 || err != nil || addrErr != nil || !prefix.Contains(addr) {
			return nil, nil, false
		}
		suppressed := false
		for _, ack := range acknowledgements {
			ackPrefix, parseErr := netip.ParsePrefix(ack.Prefix)
			if parseErr == nil && ack.Domain == domain && ackPrefix.Contains(addr) && int64(ack.OriginASN) == asn {
				acknowledged = append(acknowledged, ack)
				suppressed = true
				break
			}
		}
		if suppressed {
			continue
		}
		findings = append(findings, QualityAlertFinding{"RU-BLOCKED Foreign IP Leak", fmt.Sprintf("%s %s AS%d", domain, ip, asn)})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Detail < findings[j].Detail })
	if len(findings) > 20 {
		findings = findings[:20]
	}
	return findings, acknowledged, true
}

// The known shadow is produced by RunKnownIncrementalShadow. Its review_queue
// contains address sets already reduced by the release's RU, PRIVATE and policy
// masks. The separate PositiveDiscoveryReport contains aggregate counts only.
func qualityPositiveDiscoveryFindings(shadow map[string]any, dataDir string) ([]QualityAlertFinding, error) {
	if len(shadow) == 0 || healthString(shadow, "status") == "CLEAN" {
		return nil, nil
	}
	if shadow["mode"] != "advisory/shadow" || shadow["automatic_admission"] != false || shadow["production_registry_mutation"] != false {
		return nil, fmt.Errorf("invalid known discovery shadow")
	}
	queue, ok := shadow["review_queue"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid known discovery review queue")
	}
	if len(queue) == 0 {
		return nil, nil
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return nil, err
	}
	known := map[uint32]bool{}
	exclusions := map[uint32][]netip.Prefix{}
	for _, target := range targets {
		known[target.asn] = true
		for raw := range target.excluded {
			exclusions[target.asn] = append(exclusions[target.asn], netip.MustParsePrefix(raw))
		}
	}
	priority, err := readCAIDASeedProviders(filepath.Join(dataDir, "v41-priority-asns.txt"))
	if err != nil {
		return nil, err
	}
	// A row is useful only when the reported CIDRs reproduce both address
	// counts. This also handles IPv6 counts larger than machine integers.
	gaps := map[uint32]ipset.Space{}
	for _, raw := range queue {
		row, _ := raw.(map[string]any)
		asn, err := strconv.ParseUint(fmt.Sprint(row["asn"]), 10, 32)
		if err != nil || asn == 0 || row["global_guard"] != false || row["status"] != "REVIEW_NET_NEW" || guards[uint32(asn)] ||
			(!priority[uint32(asn)] && (row["known_asn"] != true || !known[uint32(asn)])) {
			continue
		}
		sources, _ := row["sources"].([]any)
		hasSource := false
		for _, source := range sources {
			if source == "ris" || source == "ipverse" {
				hasSource = true
			}
		}
		if !hasSource {
			continue
		}
		cidrs, ok := row["net_new_cidrs"].([]any)
		if !ok || len(cidrs) == 0 {
			continue
		}
		var prefixes []netip.Prefix
		for _, rawPrefix := range cidrs {
			value, _ := rawPrefix.(string)
			p, err := netip.ParsePrefix(value)
			if err != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
				prefixes = nil
				break
			}
			prefixes = append(prefixes, p)
		}
		if len(prefixes) == 0 {
			continue
		}
		space, err := ipset.FromPrefixes(prefixes)
		if err != nil || space.IsEmpty() || space.V4.Count() != fmt.Sprint(row["net_new_v4_ips"]) || space.V6.Count() != fmt.Sprint(row["net_new_v6_ips"]) {
			continue
		}
		mask, err := ipset.FromPrefixes(exclusions[uint32(asn)])
		if err != nil {
			return nil, err
		}
		space = space.Subtract(mask)
		if !space.IsEmpty() {
			gaps[uint32(asn)] = gaps[uint32(asn)].Union(space)
		}
	}
	asns := make([]uint32, 0, len(gaps))
	for asn := range gaps {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool {
		if priority[asns[i]] != priority[asns[j]] {
			return priority[asns[i]]
		}
		return asns[i] < asns[j]
	})
	var findings []QualityAlertFinding
	for _, asn := range asns[:min(len(asns), 15)] {
		space := gaps[asn]
		prefixes := space.ToCIDRs()
		samples := make([]string, 0, min(len(prefixes), 2))
		for _, p := range prefixes[:min(len(prefixes), 2)] {
			samples = append(samples, p.String())
		}
		detail := fmt.Sprintf("AS%d IPv4=%s IPv6=%s CIDRs=%d sample=%s", asn, space.V4.Count(), space.V6.Count(), len(prefixes), strings.Join(samples, ","))
		findings = append(findings, QualityAlertFinding{"Positive Discovery Gap", detail})
	}
	return findings, nil
}

// EvaluateQualityAlerts uses only report contents and the reviewed ASN policy.
// Nil reports represent absent optional inputs.
func EvaluateQualityAlerts(dns, rpki, operator, review map[string]any, policy map[uint32]string, telegram, cdnLeak, ruBlocked map[string]any, extra ...QualityAlertFinding) QualityAlertReport {
	return evaluateQualityAlerts(dns, rpki, operator, review, policy, telegram, cdnLeak, ruBlocked, nil, extra...)
}

func evaluateQualityAlerts(dns, rpki, operator, review map[string]any, policy map[uint32]string, telegram, cdnLeak, ruBlocked map[string]any, acknowledgements []RPKIAcknowledgement, extra ...QualityAlertFinding) QualityAlertReport {
	return evaluateQualityAlertsWithRUBlockedAcknowledgements(dns, rpki, operator, review, policy, telegram, cdnLeak, ruBlocked, acknowledgements, nil, extra...)
}

func evaluateQualityAlertsWithRUBlockedAcknowledgements(dns, rpki, operator, review map[string]any, policy map[uint32]string, telegram, cdnLeak, ruBlocked map[string]any, acknowledgements []RPKIAcknowledgement, ruBlockedAcknowledgements []RUBlockedFPAcknowledgement, extra ...QualityAlertFinding) QualityAlertReport {
	findings := []QualityAlertFinding{}
	acknowledged := []RPKIAcknowledgement{}
	acknowledgedRUBlocked := []RUBlockedFPAcknowledgement{}
	add := func(category, detail string) { findings = append(findings, QualityAlertFinding{category, detail}) }
	if healthString(dns, "status") == "REVIEW_REQUIRED" {
		items, _ := dns["findings"].([]any)
		for _, item := range items {
			m, _ := item.(map[string]any)
			outcome := healthString(m, "outcome")
			if outcome == "FN" || outcome == "FP" {
				add("DNS/BGP", strings.Join([]string{healthString(m, "domain"), healthString(m, "family"), outcome}, " "))
			}
		}
	}
	for _, family := range []struct {
		name  string
		limit float64
	}{{"ipv4", 0.02}, {"ipv6", 0.03}} {
		m, _ := rpki[family.name].(map[string]any)
		ratio, _ := m["invalid_ratio"].(float64)
		if ratio > family.limit {
			add("RPKI", fmt.Sprintf("%s invalid_ratio=%s", family.name, strconv.FormatFloat(ratio, 'g', -1, 64)))
		}
	}
	items, _ := rpki["invalid_findings"].([]any)
	for _, item := range items {
		m, _ := item.(map[string]any)
		asn := uint32(healthInt64(m["origin_asn"]))
		class := policy[asn]
		if healthString(m, "status") == "INVALID_ASN" && (class == "CORE_CORPORATE" || class == "LOCAL_CLOUD") {
			prefix := healthString(m, "prefix")
			roaSet := map[uint32]bool{}
			if values, ok := m["roa_asns"].([]any); ok {
				for _, value := range values {
					roaSet[uint32(healthInt64(value))] = true
				}
			}
			matched := false
			findingPrefix, prefixErr := netip.ParsePrefix(prefix)
			for _, ack := range acknowledgements {
				ackPrefix, ackErr := netip.ParsePrefix(ack.Prefix)
				if prefixErr == nil && ackErr == nil && ackPrefix.Contains(findingPrefix.Addr()) && findingPrefix.Bits() >= ackPrefix.Bits() && ack.OriginASN == asn && roaSet[ack.ROAASN] {
					acknowledged = append(acknowledged, ack)
					matched = true
				}
			}
			if !matched {
				add("RPKI", fmt.Sprintf("%s AS%d %s", prefix, asn, class))
			}
		}
	}
	items, _ = operator["findings"].([]any)
	for _, item := range items {
		m, _ := item.(map[string]any)
		if healthString(m, "kind") == "ORIGIN_CHANGED" {
			origins, _ := json.Marshal(m["observed_origins"])
			add("Operator origins", fmt.Sprintf("%s AS%d %s %s", healthString(m, "prefix"), healthInt64(m["expected_asn"]), healthString(m, "source"), origins))
		}
	}
	counts, _ := review["counts"].(map[string]any)
	if n := healthInt64(counts["OVERDUE"]); n > 0 {
		add("Review schedule", fmt.Sprintf("OVERDUE=%d", n))
	}
	if status := healthString(telegram, "status"); status == "DRIFT" || status == "DRIFT_DETECTED" {
		for _, key := range []string{"added_upstream", "removed_upstream", "dat_overlap_cidrs"} {
			b, _ := json.Marshal(telegram[key])
			add("Telegram CIDR", fmt.Sprintf("%s=%s", key, b))
		}
	}
	if healthString(cdnLeak, "status") == "LEAK_DETECTED" {
		providers, _ := cdnLeak["providers"].([]any)
		for _, item := range providers {
			p, _ := item.(map[string]any)
			if healthInt64(p["overlap_count"]) > 0 {
				samples, _ := json.Marshal(p["overlap_cidrs"])
				add("CDN leak", fmt.Sprintf("%s overlap_count=%d samples=%s", healthString(p, "name"), healthInt64(p["overlap_count"]), samples))
			}
		}
	}
	ruFindings, acknowledgedRUBlocked, _ := qualityRUBlockedFindingsWithAcknowledgements(ruBlocked, ruBlockedAcknowledgements)
	findings = append(findings, ruFindings...)
	findings = append(findings, extra...)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].Detail < findings[j].Detail
	})
	unique := findings[:0]
	for _, f := range findings {
		if len(unique) == 0 || unique[len(unique)-1] != f {
			unique = append(unique, f)
		}
	}
	findings = unique
	raw, _ := json.Marshal(findings)
	hash := healthDigest(raw)
	status := "CLEAN"
	if len(findings) > 0 {
		status = "ALERT"
	}
	var body strings.Builder
	fmt.Fprintf(&body, "## Quality audit: %s\n\n", status)
	for _, f := range findings {
		fmt.Fprintf(&body, "- **%s** — %s\n", f.Category, strings.NewReplacer("\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;").Replace(f.Detail))
	}
	fmt.Fprintf(&body, "\n<!-- quality-audit-state-hash:%s -->\n", hash)
	sort.Slice(acknowledged, func(i, j int) bool {
		if acknowledged[i].Prefix != acknowledged[j].Prefix {
			return acknowledged[i].Prefix < acknowledged[j].Prefix
		}
		if acknowledged[i].OriginASN != acknowledged[j].OriginASN {
			return acknowledged[i].OriginASN < acknowledged[j].OriginASN
		}
		return acknowledged[i].ROAASN < acknowledged[j].ROAASN
	})
	sort.Slice(acknowledgedRUBlocked, func(i, j int) bool {
		if acknowledgedRUBlocked[i].Domain != acknowledgedRUBlocked[j].Domain {
			return acknowledgedRUBlocked[i].Domain < acknowledgedRUBlocked[j].Domain
		}
		if acknowledgedRUBlocked[i].Prefix != acknowledgedRUBlocked[j].Prefix {
			return acknowledgedRUBlocked[i].Prefix < acknowledgedRUBlocked[j].Prefix
		}
		return acknowledgedRUBlocked[i].OriginASN < acknowledgedRUBlocked[j].OriginASN
	})
	return QualityAlertReport{Status: status, Findings: findings, AcknowledgedInvalid: acknowledged, AcknowledgedRUBlockedFP: acknowledgedRUBlocked, StateHash: hash, Body: body.String()}
}

// Read the reviewed exclusions as literal TSV and compare complete address sets.
func qualityGeofeedFindings(state map[string]any, dataDir string) ([]QualityAlertFinding, error) {
	f, err := os.Open(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if !scanner.Scan() || strings.TrimSuffix(scanner.Text(), "\r") != "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on" {
		return nil, fmt.Errorf("invalid regional exclusions header")
	}
	var prefixes []netip.Prefix
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		row := strings.Split(scanner.Text(), "\t")
		p, err := netip.ParsePrefix(row[0])
		if err != nil || p != p.Masked() || len(row) < 4 {
			return nil, fmt.Errorf("invalid regional exclusion prefix")
		}
		prefixes = append(prefixes, p)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	excluded, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return nil, err
	}
	entries, ok := state["candidates"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid research candidates")
	}
	var findings []QualityAlertFinding
	for key, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		evidence, _ := entry["research_evidence"].(map[string]any)
		if evidence["geofeed_foreign_prefixes"] == nil {
			continue
		}
		country := researchText(evidence["registration_country"])
		if !geofeedRegional(country) {
			country = researchText(entry["regional_affiliation"])
		}
		if !geofeedRegional(country) {
			continue
		}
		asn, err := strconv.ParseUint(strings.TrimPrefix(key, "AS"), 10, 32)
		if err != nil || asn == 0 {
			return nil, fmt.Errorf("invalid research ASN %q", key)
		}
		rows, err := planningDecode[[]geofeedForeignPrefix](evidence["geofeed_foreign_prefixes"])
		if err != nil {
			return nil, fmt.Errorf("invalid Geofeed findings for AS%d: %w", asn, err)
		}
		for _, row := range rows {
			p, err := netip.ParsePrefix(row.Prefix)
			if err != nil || p != p.Masked() || len(row.Country) != 2 || row.Country[0] < 'A' || row.Country[0] > 'Z' || row.Country[1] < 'A' || row.Country[1] > 'Z' || geofeedRegional(row.Country) {
				continue
			}
			space, err := ipset.FromPrefixes([]netip.Prefix{p})
			if err != nil {
				continue
			}
			if space.Subtract(excluded).IsEmpty() {
				continue
			}
			findings = append(findings, QualityAlertFinding{"Geofeed Foreign Prefix", fmt.Sprintf("%s\t%s\t%s\tAS%d", p, country, row.Country, asn)})
		}
	}
	return findings, nil
}

// qualityIXPFindings reports only unregistered, actively routed IXP candidates.
// Read the current registries on every run so a reviewed entry clears its alert.
func qualityIXPFindings(state map[string]any, dataDir string) ([]QualityAlertFinding, error) {
	entries, ok := state["candidates"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid research candidates")
	}
	hasIXP := false
	for _, raw := range entries {
		entry, _ := raw.(map[string]any)
		if entry["lifecycle_status"] == "MANUAL_REVIEW" && len(ixpDiscoverySources(entry)) > 0 {
			hasIXP = true
			break
		}
	}
	if !hasIXP {
		return nil, nil
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return nil, err
	}
	excluded := map[uint32]bool{}
	for _, target := range targets {
		excluded[target.asn] = true
	}
	keys := make([]uint32, 0, len(entries))
	for key := range entries {
		n, err := strconv.ParseUint(key, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != key {
			return nil, fmt.Errorf("invalid research ASN %q", key)
		}
		keys = append(keys, uint32(n))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	countPrefixes := func(raw any, ipv4 bool) int {
		values, err := planningDecode[[]string](raw)
		if err != nil {
			return 0
		}
		seen := map[string]bool{}
		for _, value := range values {
			p, err := netip.ParsePrefix(value)
			if err == nil && p == p.Masked() && p.Bits() > 0 && p.Addr().Is4() == ipv4 {
				seen[p.String()] = true
			}
		}
		return len(seen)
	}
	cleanName := func(s string) string {
		s = strings.Join(strings.Fields(s), " ")
		s = strings.NewReplacer("`", "'", "[", "(", "]", ")", "<", "(", ">", ")", "*", "", "_", " ").Replace(s)
		r := []rune(s)
		if len(r) > 120 {
			s = string(r[:120])
		}
		return s
	}
	findings := []QualityAlertFinding{}
	for _, asn := range keys {
		entry, ok := entries[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		if !ok || excluded[asn] || guards[asn] || entry["lifecycle_status"] != "MANUAL_REVIEW" {
			continue
		}
		sources := ixpDiscoverySources(entry)
		country := researchCountry(researchText(entry["registration_country"]))
		if len(sources) == 0 || country == "" || ixpRegionalCountry(country) {
			continue
		}
		v4 := countPrefixes(entry["active_ipv4_prefixes"], true)
		v6 := countPrefixes(entry["active_ipv6_prefixes"], false)
		if v4+v6 == 0 {
			continue
		}
		ixps := make([]string, 0, len(sources))
		for _, source := range sources {
			ixps = append(ixps, cleanName(strings.TrimPrefix(source, "peeringdb:ixp:")))
		}
		detail := fmt.Sprintf("AS%d — %s (registration_country=%s, IXP=%s, IPv4=%d, IPv6=%d)", asn, cleanName(researchText(entry["organization"])), country, strings.Join(ixps, ", "), v4, v6)
		findings = append(findings, QualityAlertFinding{"IXP Overlay Candidate", detail})
		if len(findings) == 15 {
			break
		}
	}
	return findings, nil
}

func qualityPolicy(dir string) (map[uint32]string, error) {
	f, err := os.Open(filepath.Join(dir, "geoip_RU_company_asn_policy.tsv"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The policy is a literal TSV. Quotes in company names are ordinary data,
	// as in replay.ReadCompanyASNPolicy, and do not delimit CSV fields.
	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("empty ASN policy")
	}
	header := strings.Split(scanner.Text(), "\t")
	if len(header) < 2 || header[0] != "ASN" || header[1] != "EXCEPTION_CLASS" {
		return nil, fmt.Errorf("invalid ASN policy header")
	}
	out := map[uint32]string{}
	for scanner.Scan() {
		if scanner.Text() == "" {
			continue
		}
		row := strings.Split(scanner.Text(), "\t")
		if len(row) < 2 {
			return nil, fmt.Errorf("invalid ASN policy row")
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(row[0], "AS"), 10, 32)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid policy ASN")
		}
		out[uint32(n)] = row[1]
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func RunQualityAlert(opts QualityAlertOptions) (QualityAlertResult, error) {
	const label = "quality-audit"
	res := QualityAlertResult{Label: label, DryRun: opts.DryRun}
	if !opts.DryRun && !validAdmissionRepo(opts.Repo) {
		return res, fmt.Errorf("valid --repo required")
	}
	if opts.Repo != "" && !validAdmissionRepo(opts.Repo) {
		return res, fmt.Errorf("invalid repository")
	}
	paths := []string{opts.DNSBGPPath, opts.RPKIPath, opts.OperatorOriginPath, opts.ReviewSchedulePath, opts.TelegramCIDRPath, opts.CDNLeakPath}
	docs := make([]map[string]any, len(paths))
	incompleteAudit := false
	for i, path := range paths {
		if path == "" {
			continue
		}
		doc, err := readJSONMap(path)
		if os.IsNotExist(err) {
			incompleteAudit = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("Quality audit report missing: %s", path))
			continue
		}
		if err != nil {
			return res, fmt.Errorf("read quality report %s: %w", path, err)
		}
		docs[i] = doc
	}
	policy := map[uint32]string{}
	var acknowledgements []RPKIAcknowledgement
	if docs[1] != nil {
		items, _ := docs[1]["invalid_findings"].([]any)
		for _, item := range items {
			m, _ := item.(map[string]any)
			if healthString(m, "status") == "INVALID_ASN" {
				dir := opts.DataDir
				if dir == "" {
					dir = ".github/data"
				}
				var err error
				policy, err = qualityPolicy(dir)
				if err != nil {
					return res, fmt.Errorf("read ASN policy: %w", err)
				}
				break
			}
		}
		ackPath := opts.RPKIAcknowledgementsPath
		if ackPath == "" {
			ackPath = filepath.Join(".github", "audits", "rpki-invalid-acknowledgements.tsv")
		}
		var err error
		acknowledgements, err = readRPKIAcknowledgements(ackPath, time.Now().UTC())
		if err != nil {
			return res, fmt.Errorf("read RPKI acknowledgements: %w", err)
		}
	}
	var additionalFindings []QualityAlertFinding
	if opts.ReviewDatesPath != "" {
		reviewDates, err := readJSONMap(opts.ReviewDatesPath)
		if err != nil {
			incompleteAudit = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("Review date verification unavailable: %v", err))
		} else {
			additionalFindings = append(additionalFindings, qualityRKNReviewFindings(reviewDates)...)
			additionalFindings = append(additionalFindings, qualityReviewAfterManualFindings(reviewDates)...)
		}
	}
	expiring, err := qualityExpiringAcknowledgements(opts.DataDir, time.Now().UTC(), 14)
	if err != nil {
		return res, fmt.Errorf("check acknowledgement expiry: %w", err)
	}
	additionalFindings = append(additionalFindings, expiring...)
	var ruBlocked map[string]any
	ruBlockedUnavailable := false
	if opts.RUBlockedFPPath != "" {
		var err error
		ruBlocked, err = readJSONMap(opts.RUBlockedFPPath)
		_, valid := qualityRUBlockedFindings(ruBlocked)
		if err != nil || !valid {
			ruBlockedUnavailable = true
			res.Warnings = append(res.Warnings, "RU-BLOCKED FP audit unavailable or incomplete")
			ruBlocked = nil
		}
	}
	if opts.ResearchStatePath != "" {
		state, err := readJSONMap(opts.ResearchStatePath)
		if err != nil {
			return res, fmt.Errorf("read research state: %w", err)
		}
		dir := opts.DataDir
		if dir == "" {
			dir = ".github/data"
		}
		geofeedFindings, err := qualityGeofeedFindings(state, dir)
		if err != nil {
			return res, fmt.Errorf("evaluate Geofeed findings: %w", err)
		}
		additionalFindings = append(additionalFindings, geofeedFindings...)
		ixpFindings, err := qualityIXPFindings(state, dir)
		if err != nil {
			return res, fmt.Errorf("evaluate IXP findings: %w", err)
		}
		additionalFindings = append(additionalFindings, ixpFindings...)
	}
	for _, source := range []struct {
		path, kind string
		optional   bool
	}{
		{opts.ResearchStatePath, "research", false},
		{opts.MaintenanceActionsStatePath, "maintenance", true},
	} {
		if source.path == "" {
			continue
		}
		findings, err := blockedAuthorizationFinding(source.path, source.kind, source.optional)
		if err != nil {
			return res, fmt.Errorf("read %s state for authorization alerts: %w", source.kind, err)
		}
		additionalFindings = append(additionalFindings, findings...)
	}
	if opts.MaintenanceActionsStatePath != "" {
		ownerReviews, err := ownerReviewQueueFindings(opts.MaintenanceActionsStatePath, true)
		if err != nil {
			return res, fmt.Errorf("read maintenance state for owner review queue: %w", err)
		}
		additionalFindings = append(additionalFindings, ownerReviews...)
	}
	if opts.PositiveDiscoveryPath != "" {
		shadow, err := readJSONMap(opts.PositiveDiscoveryPath)
		if err == nil {
			dir := opts.DataDir
			if dir == "" {
				dir = ".github/data"
			}
			var gaps []QualityAlertFinding
			gaps, err = qualityPositiveDiscoveryFindings(shadow, dir)
			additionalFindings = append(additionalFindings, gaps...)
		}
		// An unavailable or invalid shadow must not
		// prevent reporting other findings, but cannot establish a clean audit.
		if err != nil {
			incompleteAudit = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("Positive discovery unavailable: %v", err))
		}
	}
	ruAckPath := opts.RUBlockedFPAcknowledgementsPath
	if ruAckPath == "" {
		ruAckPath = filepath.Join(".github", "audits", "ru-blocked-fp-acknowledgements.tsv")
	}
	ruBlockedAcknowledgements, ruAckErr := readRUBlockedFPAcknowledgements(ruAckPath, time.Now().UTC())
	if ruAckErr != nil && !(opts.RUBlockedFPAcknowledgementsPath == "" && os.IsNotExist(ruAckErr)) {
		return res, fmt.Errorf("read RU-BLOCKED FP acknowledgements: %w", ruAckErr)
	}
	res.QualityAlertReport = evaluateQualityAlertsWithRUBlockedAcknowledgements(docs[0], docs[1], docs[2], docs[3], policy, docs[4], docs[5], ruBlocked, acknowledgements, ruBlockedAcknowledgements, additionalFindings...)
	for _, warning := range res.Warnings {
		if err := appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Quality audit warning\n\n%s\n\n", warning)); err != nil {
			return res, err
		}
	}
	if opts.DryRun && opts.Repo == "" {
		res.Action = "NOOP"
		if res.Status == "ALERT" {
			res.Action = "CREATE"
		}
		return res, appendSummaryText(opts.SummaryPath, res.Body)
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	if token == "" && opts.APIBaseURL == "" {
		return res, fmt.Errorf("GH_TOKEN required for quality alerting")
	}
	client := opts.HTTPClient
	if client == nil {
		client = admissionGitHubClient()
	}
	request := func(method, path string, payload, dest any) (int, error) {
		return healthGitHubRequest(client, opts.APIBaseURL, method, opts.Repo, path, token, payload, dest)
	}
	var issues []map[string]any
	for page := 1; ; page++ {
		var batch []map[string]any
		if _, err := request(http.MethodGet, fmt.Sprintf("/issues?state=open&labels=%s&per_page=100&page=%d", label, page), nil, &batch); err != nil {
			return res, err
		}
		for _, issue := range batch {
			if _, pr := issue["pull_request"]; !pr {
				issues = append(issues, issue)
			}
		}
		if len(batch) < 100 {
			break
		}
	}
	sort.Slice(issues, func(i, j int) bool { return healthInt64(issues[i]["number"]) < healthInt64(issues[j]["number"]) })
	if len(issues) > 0 {
		res.IssueNumber = int(healthInt64(issues[0]["number"]))
		if res.IssueNumber <= 0 {
			return res, fmt.Errorf("invalid issue number")
		}
	}
	switch {
	case res.Status == "CLEAN" && res.IssueNumber == 0:
		res.Action = "NOOP"
	case res.Status == "CLEAN" && (incompleteAudit || (ruBlockedUnavailable && len(issues) > 0 && issueHasCategory(issues[0], "RU-BLOCKED"))):
		// An unavailable optional audit cannot prove an existing alert clean.
		res.Action = "NOOP"
	case res.Status == "CLEAN":
		res.Action = "CLOSE"
	case res.IssueNumber == 0:
		res.Action = "CREATE"
	default:
		latest := healthString(issues[0], "body")
		for page := 1; ; page++ {
			var comments []map[string]any
			if _, err := request(http.MethodGet, fmt.Sprintf("/issues/%d/comments?per_page=100&page=%d", res.IssueNumber, page), nil, &comments); err != nil {
				return res, err
			}
			for _, c := range comments {
				b := healthString(c, "body")
				if strings.Contains(b, "quality-audit-state-hash:") {
					latest = b
				}
			}
			if len(comments) < 100 {
				break
			}
		}
		res.Action = "COMMENT"
		if strings.Contains(latest, "<!-- quality-audit-state-hash:"+res.StateHash+" -->") {
			res.Action = "NOOP"
		}
	}
	if opts.DryRun {
		return res, appendSummaryText(opts.SummaryPath, res.Body)
	}
	switch res.Action {
	case "CREATE":
		code, err := request(http.MethodPost, "/labels", map[string]any{"name": label, "color": "D93F0B", "description": "GeoIP v42 quality audit regression alerts"}, nil)
		if err != nil && code != 422 {
			return res, fmt.Errorf("ensure quality label: %w", err)
		}
		cats := []string{}
		seen := map[string]bool{}
		for _, f := range res.Findings {
			if !seen[f.Category] {
				cats = append(cats, f.Category)
				seen[f.Category] = true
			}
		}
		var created map[string]any
		if _, err := request(http.MethodPost, "/issues", map[string]any{"title": "Quality Audit Alert: " + strings.Join(cats, ", "), "labels": []string{label}, "body": res.Body}, &created); err != nil {
			return res, err
		}
		res.IssueNumber = int(healthInt64(created["number"]))
		res.Applied = true
	case "COMMENT":
		cats := []string{}
		seen := map[string]bool{}
		for _, f := range res.Findings {
			if !seen[f.Category] {
				cats = append(cats, f.Category)
				seen[f.Category] = true
			}
		}
		wantTitle := "Quality Audit Alert: " + strings.Join(cats, ", ")
		if healthString(issues[0], "title") != wantTitle {
			if _, err := request(http.MethodPatch, fmt.Sprintf("/issues/%d", res.IssueNumber), map[string]any{"title": wantTitle}, nil); err != nil {
				return res, err
			}
		}
		if _, err := request(http.MethodPost, fmt.Sprintf("/issues/%d/comments", res.IssueNumber), map[string]any{"body": res.Body}, nil); err != nil {
			return res, err
		}
		for _, duplicate := range issues[1:] {
			number := int(healthInt64(duplicate["number"]))
			if number <= 0 {
				return res, fmt.Errorf("invalid duplicate issue number")
			}
			if _, err := request(http.MethodPatch, fmt.Sprintf("/issues/%d", number), map[string]any{"state": "closed"}, nil); err != nil {
				return res, err
			}
		}
		res.Applied = true
	case "CLOSE":
		for _, issue := range issues {
			number := int(healthInt64(issue["number"]))
			if number <= 0 {
				return res, fmt.Errorf("invalid issue number")
			}
			if _, err := request(http.MethodPost, fmt.Sprintf("/issues/%d/comments", number), map[string]any{"body": "Quality audit verified clean. Closing alert issue."}, nil); err != nil {
				return res, err
			}
			if _, err := request(http.MethodPatch, fmt.Sprintf("/issues/%d", number), map[string]any{"state": "closed"}, nil); err != nil {
				return res, err
			}
		}
		res.Applied = true
	}
	return res, appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Quality alert\n\nAction: %s, status: %s, state hash: %s\n", res.Action, res.Status, res.StateHash))
}

func issueHasCategory(issue map[string]any, category string) bool {
	if issue == nil || strings.TrimSpace(category) == "" {
		return false
	}
	needle := strings.ToUpper(category)
	return strings.Contains(strings.ToUpper(healthString(issue, "title")), needle) ||
		strings.Contains(strings.ToUpper(healthString(issue, "body")), needle)
}
