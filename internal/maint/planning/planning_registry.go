package planning

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// Python text semantics used by the pinned maintenance row transformations.

func planningIsPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

func planningPyStrip(s string) string { return strings.TrimFunc(s, planningIsPySpace) }

func planningPyLstrip(s string) string { return strings.TrimLeftFunc(s, planningIsPySpace) }

// str.split() followed by " ".join(): the pinned _sanitize_tsv_field.
func sanitizePlanningField(s string) string {
	return strings.Join(strings.FieldsFunc(s, planningIsPySpace), " ")
}

// planningSplitLines mirrors str.splitlines(keepends).
func planningSplitLines(s string, keepEnds bool) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		end := i + n
		switch r {
		case '\r':
			if end < len(s) && s[end] == '\n' {
				end++
			}
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		default:
			i = end
			continue
		}
		cut := i
		if keepEnds {
			cut = end
		}
		out = append(out, s[start:cut])
		start, i = end, end
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// planningScalar renders the scalar JSON values that Python str() would write
// to a TSV cell. Null is never rendered as the literal "None" and composite
// values are refused instead of being written as Python repr text.
func planningScalar(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", nil
	case string:
		return x, nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10), nil
		}
		return strconv.FormatFloat(x, 'g', -1, 64), nil
	case json.Number:
		return x.String(), nil
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer, reflect.Interface:
		return "", fmt.Errorf("non-scalar registry value")
	}
	return fmt.Sprint(v), nil
}

// "as0064512" -> "AS64512"; anything that is not AS<digits> is not an ASN.
func planningNormalizeASNText(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(planningPyStrip(s)), "AS")
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ""
		}
	}
	if s = strings.TrimLeft(s, "0"); s == "" {
		s = "0"
	}
	return "AS" + s
}

// Column lookup is case-insensitive like the pinned _row_identity.
func planningLookup(rec map[string]any, col string) (any, bool) {
	if v, ok := rec[col]; ok {
		return v, true
	}
	keys := []string{}
	for k := range rec {
		if strings.EqualFold(k, col) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, false
	}
	sort.Strings(keys)
	return rec[keys[0]], true
}

var planningPolicyAliases = [][2]string{{"ASN", "asn"}, {"EXCEPTION_CLASS", "policy_class"}, {"COMPANY_GROUP", "group"}, {"POLICY_NOTE", "note"}}

// planningCanonicalRecord mirrors _canonical_map: every value is sanitized and
// the policy header aliases are accepted in both spellings. Null cells are
// omitted so that a null proposal can never overwrite an existing value.
func planningCanonicalRecord(rec map[string]any) (map[string]string, error) {
	keys := make([]string, 0, len(rec))
	for k := range rec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		if rec[k] == nil {
			continue
		}
		s, err := planningScalar(rec[k])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		out[k] = sanitizePlanningField(s)
	}
	for _, alias := range planningPolicyAliases {
		if v, ok := out[alias[0]]; ok {
			if _, has := out[alias[1]]; !has {
				out[alias[1]] = v
			}
		}
	}
	return out, nil
}

func planningAnyRecord(rec map[string]string) map[string]any {
	out := make(map[string]any, len(rec))
	for k, v := range rec {
		out[k] = v
	}
	return out
}

var planningActionTypes = map[string]bool{
	"ADD_ASN": true, "UPDATE_CORPORATE_GROUP": true, "RECLASSIFY_POLICY_CLASS": true, "ADD_LOCAL_CLOUD": true,
	"REMOVE_LOCAL_CLOUD": true, "UPDATE_OVERLAY_EXCLUSIONS": true, "RENEW_REVIEW_DATE": true,
	"ADJUST_STATIC_OVERRIDE": true, "UPDATE_VERIFIED_PREFIXES": true, "REMOVE_STALE_RULE": true,
	"SYNC_TELEGRAM_OFFICIAL_CIDRS": true,
}

var planningImmutableFiles = map[string]bool{
	"v41-global-infrastructure-asns.tsv": true, "v41-reviewed-rkn-ip-records.tsv": true,
}

const (
	planningStaticFile    = "v41-static-overrides.tsv"
	planningOperatorFile  = "v41-reviewed-operator-prefixes.tsv"
	planningRetentionFile = "v41-temporary-release-retention.tsv"
	planningBYOIPFile     = "v41-reviewed-corporate-byoip.tsv"
	planningCDNFile       = "v41-reviewed-reachable-cdn.tsv"
	planningUnreachFile   = "v41-reviewed-unreachable.tsv"
	planningRoutingFile   = "v41-routing-fixtures.tsv"
	planningRegionalFile  = "v41-regional-admission-exclusions.tsv"
	planningIPv6ExclFile  = "v41-reviewed-ipv6-admission-exclusions.tsv"
)

// Registries read by the class-aware coverage model (routing fixtures carry no
// coverage operand and are only structurally validated).
var planningModeledFiles = []string{planningStaticFile, planningRetentionFile, planningBYOIPFile, planningCDNFile, planningUnreachFile, planningRegionalFile, planningIPv6ExclFile}

type planningRegistrySpec struct {
	required []string
	// operand names the class-aware coverage operand; coverage is its address column.
	operand, coverage string
	check             func(row map[string]string, now time.Time, strict bool) error
}

var (
	planningHoldRef      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	planningDNSLabel     = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	planningCountryRe    = regexp.MustCompile(`^[A-Z]{2}$`)
	planningRegionalCtry = map[string]bool{"RU": true, "BY": true, "KZ": true}
	planningFec0         = netip.MustParsePrefix("fec0::/10")
)

func planningCleanField(v string) bool {
	return v != "" && strings.TrimSpace(v) == v && strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func planningISODate(v string) (time.Time, bool) {
	d, err := time.Parse(time.DateOnly, v)
	return d, err == nil && d.Format(time.DateOnly) == v
}

func planningCanonicalASN(v string) bool {
	n, err := strconv.ParseUint(strings.TrimPrefix(v, "AS"), 10, 32)
	return strings.HasPrefix(v, "AS") && err == nil && n > 0 && fmt.Sprintf("AS%d", n) == v
}

func planningCanonicalPrefix(v string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(v)
	return p, err == nil && p == p.Masked() && p.String() == v && p.Bits() > 0 && !p.Addr().Is4In6()
}

// A structural mirror of the production evidence URL rule.
func planningEvidenceURL(v string) bool {
	if !planningCleanField(v) {
		return false
	}
	ref, err := url.Parse(v)
	if err != nil || ref.Scheme != "https" || ref.User != nil || strings.Trim(ref.Path, "/") == "" || ref.Fragment != "" || strings.ContainsAny(ref.Host, `\%`) {
		return false
	}
	host := ref.Hostname()
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6()
	}
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !planningDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// review_after must not have expired in a state that would be built.
func planningDates(row map[string]string, now time.Time, strict bool, past, review string) error {
	today := now.UTC().Truncate(24 * time.Hour)
	var checked time.Time
	if past != "" {
		d, ok := planningISODate(row[past])
		if !ok || d.After(today) {
			return fmt.Errorf("invalid or future %s", past)
		}
		checked = d
	}
	if review != "" {
		d, ok := planningISODate(row[review])
		if !ok || (past != "" && d.Before(checked)) || (strict && d.Before(today)) {
			return fmt.Errorf("invalid or expired %s", review)
		}
	}
	return nil
}

func planningUnreachableProof(row map[string]string) error {
	var proof map[string]any
	dec := json.NewDecoder(strings.NewReader(row["evidence"]))
	if err := dec.Decode(&proof); err != nil || dec.More() {
		return fmt.Errorf("unreachable evidence is not one JSON object")
	}
	reviewed, err := time.Parse(time.RFC3339Nano, researchText(proof["reviewed_at"]))
	kind := row["kind"]
	if proof["schema"] != "v42-ip-layer-review-v1" || proof["cidr"] != row["cidr"] || proof["kind"] != kind ||
		(kind != "IP_LAYER_BLOCK" && kind != "INBOUND_GEO_IP_BLOCK") || err != nil || reviewed.UTC().Format(time.DateOnly) != row["verified_on"] {
		return fmt.Errorf("unreachable evidence does not bind this row")
	}
	return nil
}

var planningRegistrySpecs = map[string]planningRegistrySpec{
	planningOperatorFile: {required: []string{"country", "prefix", "origin_asn"}, operand: "operator", coverage: "prefix",
		check: func(row map[string]string, now time.Time, strict bool) error {
			if _, ok := planningCanonicalPrefix(row["prefix"]); !ok || !planningRegionalCtry[row["country"]] || !planningCanonicalASN(row["origin_asn"]) {
				return fmt.Errorf("invalid reviewed operator prefix row")
			}
			if row["checked_on"] != "" || row["review_after"] != "" {
				if err := planningDates(row, now, strict, "checked_on", "review_after"); err != nil {
					return err
				}
			}
			if row["evidence_url"] != "" && !planningEvidenceURL(row["evidence_url"]) {
				return fmt.Errorf("invalid reviewed operator evidence URL")
			}
			return nil
		}},
	planningRetentionFile: {required: []string{"prefix", "previous_release", "review_on"}, operand: "hold", coverage: "prefix",
		check: func(row map[string]string, now time.Time, strict bool) error {
			p, ok := planningCanonicalPrefix(row["prefix"])
			if _, dated := planningISODate(row["review_on"]); !ok || !dated || !p.Addr().Is4() || p.Bits() != 24 || !planningHoldRef.MatchString(row["previous_release"]) {
				return fmt.Errorf("invalid exact release retention")
			}
			return nil
		}},
	planningBYOIPFile: {required: []string{"prefix", "company", "evidence_url", "checked_on", "review_after"}, operand: "byoip", coverage: "prefix",
		check: func(row map[string]string, now time.Time, strict bool) error {
			ref, err := url.Parse(row["evidence_url"])
			if _, ok := planningCanonicalPrefix(row["prefix"]); !ok || !planningCleanField(row["company"]) || err != nil || ref.Scheme != "https" ||
				ref.Hostname() == "" || ref.User != nil || ref.Fragment != "" {
				return fmt.Errorf("invalid corporate BYOIP row")
			}
			// Expiry is not enforced here: production only requires an ordered pair.
			return planningDates(row, now, false, "checked_on", "review_after")
		}},
	planningCDNFile: {required: []string{"address", "provider", "provider_evidence", "ru_asn", "ru_measurement", "verified_on", "review_after"}, operand: "cdn", coverage: "address",
		check: func(row map[string]string, now time.Time, strict bool) error {
			addr, err := netip.ParseAddr(row["address"])
			if err != nil || addr.String() != row["address"] || addr.Is4In6() || !planningCleanField(row["provider"]) || !planningCanonicalASN(row["ru_asn"]) ||
				!planningEvidenceURL(row["provider_evidence"]) || !planningEvidenceURL(row["ru_measurement"]) || row["provider_evidence"] == row["ru_measurement"] {
				return fmt.Errorf("invalid reviewed CDN row")
			}
			return planningDates(row, now, strict, "verified_on", "review_after")
		}},
	planningUnreachFile: {required: []string{"cidr", "kind", "evidence", "verified_on", "review_after"}, operand: "unreachable", coverage: "cidr",
		check: func(row map[string]string, now time.Time, strict bool) error {
			if _, ok := planningCanonicalPrefix(row["cidr"]); !ok {
				return fmt.Errorf("invalid reviewed unreachable prefix")
			}
			if err := planningDates(row, now, strict, "verified_on", "review_after"); err != nil {
				return err
			}
			return planningUnreachableProof(row)
		}},
	planningRoutingFile: {required: []string{"service", "address", "expected", "evidence_type", "evidence_url", "verified_date", "review_after"},
		check: func(row map[string]string, now time.Time, strict bool) error {
			addr, err := netip.ParseAddr(row["address"])
			for _, col := range []string{"service", "expected", "evidence_type"} {
				if !planningCleanField(row[col]) {
					return fmt.Errorf("invalid routing fixture field %s", col)
				}
			}
			if err != nil || addr.String() != row["address"] || !planningEvidenceURL(row["evidence_url"]) {
				return fmt.Errorf("invalid routing fixture row")
			}
			return planningDates(row, now, false, "verified_date", "review_after")
		}},
	planningRegionalFile: {required: []string{"prefix", "delegated_country", "assignment_country", "origin_asn", "checked_on"}, operand: "geo", coverage: "prefix",
		check: func(row map[string]string, now time.Time, strict bool) error {
			p, ok := planningCanonicalPrefix(row["prefix"])
			if !ok || !p.Addr().Is4() || p.Bits() < 16 || !planningRegionalCtry[row["delegated_country"]] || !planningCountryRe.MatchString(row["assignment_country"]) ||
				planningRegionalCtry[row["assignment_country"]] || !planningCanonicalASN(row["origin_asn"]) {
				return fmt.Errorf("invalid regional admission exclusion")
			}
			return planningDates(row, now, false, "checked_on", "")
		}},
	planningIPv6ExclFile: {required: []string{"prefix", "assignment_country", "origin_asn", "basis", "checked_on", "rdap_url", "geofeed_url"}, operand: "geo", coverage: "prefix",
		check: func(row map[string]string, now time.Time, strict bool) error {
			p, ok := planningCanonicalPrefix(row["prefix"])
			if !ok || !p.Addr().Is6() || p.Bits() != 48 || (planningFec0.Bits() <= p.Bits() && planningFec0.Contains(p.Addr())) ||
				!planningCountryRe.MatchString(row["assignment_country"]) || planningRegionalCtry[row["assignment_country"]] || !planningCanonicalASN(row["origin_asn"]) ||
				row["basis"] != "selected_origin_ASN" || row["rdap_url"] != "https://rdap.db.ripe.net/ip/"+row["prefix"] || !planningEvidenceURL(row["geofeed_url"]) {
				return fmt.Errorf("invalid reviewed IPv6 admission exclusion")
			}
			return planningDates(row, now, false, "checked_on", "")
		}},
}

// Python parse_overrides, applied to bytes instead of a file.
func planningParseStatic(content string) ([]map[string]string, error) {
	header := []string{"cidr", "asn", "reason", "added_date", "review_after"}
	lines := strings.Split(content, "\n")
	if len(lines) == 0 || strings.TrimSuffix(lines[0], "\r") != strings.Join(header, "\t") {
		return nil, fmt.Errorf("unexpected override schema")
	}
	rows := []map[string]string{}
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if strings.ContainsRune(line, '\r') {
			return nil, fmt.Errorf("malformed override TSV")
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(header) {
			return nil, fmt.Errorf("missing or extra override field")
		}
		row := map[string]string{}
		for i, h := range header {
			if fields[i] == "" || strings.HasPrefix(fields[i], `"`) {
				return nil, fmt.Errorf("missing or quoted override field")
			}
			row[h] = fields[i]
		}
		if _, ok := planningCanonicalPrefix(row["cidr"]); !ok {
			return nil, fmt.Errorf("noncanonical or default route override")
		}
		if !planningCanonicalASN(row["asn"]) {
			return nil, fmt.Errorf("invalid override ASN")
		}
		added, ok1 := planningISODate(row["added_date"])
		review, ok2 := planningISODate(row["review_after"])
		if !ok1 || !ok2 || review.Before(added) || strings.TrimSpace(row["reason"]) == "" || row["reason"] != strings.TrimSpace(row["reason"]) {
			return nil, fmt.Errorf("invalid override review metadata")
		}
		if seen[row["cidr"]] {
			return nil, fmt.Errorf("duplicate override prefix")
		}
		seen[row["cidr"]] = true
		rows = append(rows, row)
	}
	return rows, nil
}

// planningParseRegistry validates one modeled registry the way the production
// readers do (required columns by name, rectangular rows, per-row rules) and
// returns its rows. strict additionally refuses expired review dates.
func planningParseRegistry(target, content string, now time.Time, strict bool) ([]map[string]string, error) {
	if target == planningStaticFile {
		rows, err := planningParseStatic(content)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", target, err)
		}
		return rows, nil
	}
	spec, ok := planningRegistrySpecs[target]
	if !ok {
		return nil, fmt.Errorf("registry %s has no validator", target)
	}
	lines := planningSplitLines(strings.TrimPrefix(content, "\ufeff"), false)
	if len(lines) == 0 {
		return nil, fmt.Errorf("%s: empty registry", target)
	}
	header := strings.Split(lines[0], "\t")
	for _, col := range spec.required {
		count := 0
		for _, h := range header {
			if h == col {
				count++
			}
		}
		if count != 1 {
			return nil, fmt.Errorf("%s: missing or repeated column %s", target, col)
		}
	}
	rows := []map[string]string{}
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		if planningPyStrip(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(header) {
			return nil, fmt.Errorf("%s: invalid registry row", target)
		}
		row := map[string]string{}
		for i, h := range header {
			row[h] = fields[i]
		}
		if err := spec.check(row, now, strict); err != nil {
			return nil, fmt.Errorf("%s: %w", target, err)
		}
		id := planningRowID(target, planningAnyRecord(row))
		if id == "" || seen[id] {
			return nil, fmt.Errorf("%s: invalid or duplicate row", target)
		}
		seen[id] = true
		rows = append(rows, row)
	}
	if target == planningRegionalFile {
		for i, left := range rows {
			a, _ := netip.ParsePrefix(left["prefix"])
			for _, right := range rows[i+1:] {
				if b, _ := netip.ParsePrefix(right["prefix"]); a.Overlaps(b) {
					return nil, fmt.Errorf("%s: overlapping regional exclusions", target)
				}
			}
		}
	}
	return rows, nil
}

// planningCanonicalCompanyRegistry validates and preserves the canonical TSV
// bytes. Callers use this value for the root TXT mirror so a stale or missing
// mirror can never influence the plan.
func planningCanonicalCompanyRegistry(content string) (string, error) {
	if content == "" || strings.Contains(content, "\r") || !utf8.ValidString(content) {
		return "", fmt.Errorf("invalid company registry format")
	}
	records := 0
	for _, line := range planningSplitLines(content, false) {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !planningCanonicalASN(fields[0]) {
			return "", fmt.Errorf("invalid company registry format")
		}
		for _, field := range fields[1:] {
			if !planningCleanField(field) {
				return "", fmt.Errorf("invalid company registry format")
			}
		}
		records++
	}
	if records == 0 {
		return "", fmt.Errorf("invalid company registry format")
	}
	return content, nil
}

func planningRegistryRowsSpace(target string, rows []map[string]string) (ipset.Space, error) {
	column := "cidr"
	if spec, ok := planningRegistrySpecs[target]; ok {
		column = spec.coverage
	}
	prefixes := make([]netip.Prefix, 0, len(rows))
	for _, row := range rows {
		if addr, err := netip.ParseAddr(row[column]); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(row[column])
		if err != nil {
			return ipset.Space{}, fmt.Errorf("%s: invalid coverage value", target)
		}
		prefixes = append(prefixes, p)
	}
	return ipset.FromPrefixes(prefixes)
}

// planningRegistryUnvalidated lists the changes whose production proof cannot
// be recomputed offline. They are reported, never folded into a PASS.
func planningRegistryUnvalidated(target, before, after string, now time.Time) ([]map[string]any, error) {
	if before == after {
		return nil, nil
	}
	var reason string
	var proofCols []string
	switch target {
	case planningRoutingFile:
		reason, proofCols = "routing_fixture_assertions_not_evaluated", []string{"service", "address", "expected", "evidence_type", "evidence_url"}
	case planningUnreachFile:
		reason, proofCols = "ip_layer_proof_independence_not_revalidated", []string{"kind", "evidence", "verified_on", "review_after"}
	default:
		return nil, nil
	}
	oldRows, err := planningParseRegistry(target, before, now, false)
	if err != nil {
		return nil, err
	}
	newRows, err := planningParseRegistry(target, after, now, false)
	if err != nil {
		return nil, err
	}
	index := func(rows []map[string]string) map[string]map[string]string {
		out := map[string]map[string]string{}
		for _, row := range rows {
			out[planningRowID(target, planningAnyRecord(row))] = row
		}
		return out
	}
	oldIdx, newIdx := index(oldRows), index(newRows)
	flagged := len(oldIdx) != len(newIdx) && target == planningRoutingFile
	for id, row := range newIdx {
		prev, ok := oldIdx[id]
		if !ok {
			flagged = true
			continue
		}
		for _, col := range proofCols {
			if row[col] != prev[col] {
				flagged = true
			}
		}
	}
	for id := range oldIdx {
		if _, ok := newIdx[id]; !ok && target == planningRoutingFile {
			flagged = true
		}
	}
	if !flagged {
		return nil, nil
	}
	return []map[string]any{{"target": target, "reason": reason}}, nil
}
