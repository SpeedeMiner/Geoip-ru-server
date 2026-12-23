package maint

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// QualityAlertOptions configures quality audit issue reconciliation.
type QualityAlertOptions struct {
	Repo, DNSBGPPath, RPKIPath, OperatorOriginPath, ReviewSchedulePath string
	DataDir, SummaryPath, TelegramCIDRPath, CDNLeakPath                string
	ResearchStatePath                                                  string
	DryRun                                                             bool
	APIBaseURL                                                         string
	HTTPClient                                                         *http.Client
	Token                                                              string
}

type QualityAlertFinding struct {
	Category string `json:"category"`
	Detail   string `json:"detail"`
}

type QualityAlertReport struct {
	Status    string                `json:"status"`
	Findings  []QualityAlertFinding `json:"findings"`
	StateHash string                `json:"state_hash"`
	Body      string                `json:"body"`
}

type QualityAlertResult struct {
	QualityAlertReport
	Action      string `json:"action"`
	IssueNumber int    `json:"issue_number,omitempty"`
	Label       string `json:"label"`
	DryRun      bool   `json:"dry_run"`
	Applied     bool   `json:"applied"`
}

// EvaluateQualityAlerts uses only report contents and the reviewed ASN policy.
// Nil reports represent absent optional inputs.
func EvaluateQualityAlerts(dns, rpki, operator, review map[string]any, policy map[uint32]string, telegram, cdnLeak map[string]any, extra ...QualityAlertFinding) QualityAlertReport {
	findings := []QualityAlertFinding{}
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
			add("RPKI", fmt.Sprintf("%s AS%d %s", healthString(m, "prefix"), asn, class))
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
	return QualityAlertReport{status, findings, hash, body.String()}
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
	for i, path := range paths {
		if path == "" {
			continue
		}
		doc, err := readJSONMap(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return res, fmt.Errorf("read quality report %s: %w", path, err)
		}
		docs[i] = doc
	}
	policy := map[uint32]string{}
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
	}
	var geofeedFindings []QualityAlertFinding
	if opts.ResearchStatePath != "" {
		state, err := readJSONMap(opts.ResearchStatePath)
		if err != nil {
			return res, fmt.Errorf("read research state: %w", err)
		}
		dir := opts.DataDir
		if dir == "" {
			dir = ".github/data"
		}
		geofeedFindings, err = qualityGeofeedFindings(state, dir)
		if err != nil {
			return res, fmt.Errorf("evaluate Geofeed findings: %w", err)
		}
		ixpFindings, err := qualityIXPFindings(state, dir)
		if err != nil {
			return res, fmt.Errorf("evaluate IXP findings: %w", err)
		}
		geofeedFindings = append(geofeedFindings, ixpFindings...)
	}
	res.QualityAlertReport = EvaluateQualityAlerts(docs[0], docs[1], docs[2], docs[3], policy, docs[4], docs[5], geofeedFindings...)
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
		if _, err := request(http.MethodPost, fmt.Sprintf("/issues/%d/comments", res.IssueNumber), map[string]any{"body": res.Body}, nil); err != nil {
			return res, err
		}
		res.Applied = true
	case "CLOSE":
		if _, err := request(http.MethodPost, fmt.Sprintf("/issues/%d/comments", res.IssueNumber), map[string]any{"body": "Quality audit verified clean. Closing alert issue."}, nil); err != nil {
			return res, err
		}
		if _, err := request(http.MethodPatch, fmt.Sprintf("/issues/%d", res.IssueNumber), map[string]any{"state": "closed"}, nil); err != nil {
			return res, err
		}
		res.Applied = true
	}
	return res, appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Quality alert\n\nAction: %s, status: %s, state hash: %s\n", res.Action, res.Status, res.StateHash))
}
