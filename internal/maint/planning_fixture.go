package maint

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// A planning fixture is read-only and all its inputs are local to the fixture directory.
// Its output is stdout only; it cannot be consumed as a production writer plan.
type planningFixture struct {
	AsOf             string                 `json:"as_of"`
	BaseSHA          string                 `json:"base_sha"`
	DataDir          string                 `json:"data_dir"`
	CompanyTXT       string                 `json:"company_txt"`
	ResearchState    string                 `json:"research_state"`
	MaintenanceState string                 `json:"maintenance_state"`
	FindingsState    string                 `json:"findings_state"`
	ReviewState      string                 `json:"review_state"`
	ReviewReport     string                 `json:"review_report"`
	Locks            map[string]any         `json:"locks"`
	Preflight        map[string]any         `json:"preflight"`
	Masks            map[string][]string    `json:"coverage_masks"`
	FixedCoverage    *planningFixedCoverage `json:"fixed_coverage"`
}

func planningFixturePath(root, name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || !filepath.IsLocal(name) {
		return "", fmt.Errorf("fixture input must be a relative local path")
	}
	path, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("fixture input outside fixture directory")
	}
	return path, nil
}

func planningFixtureMasks(rows map[string][]string) (researchCoverageMasks, error) {
	masks := researchCoverageMasks{datSHA: "fixture-only"}
	for _, field := range []struct {
		key string
		dst **ipset.Space
	}{{"ru", &masks.ru}, {"private", &masks.private}, {"effective", &masks.effective}, {"mandatory", &masks.mandatory}, {"admission", &masks.admission}} {
		raw, ok := rows[field.key]
		if !ok || raw == nil {
			return masks, fmt.Errorf("missing fixture mask %s (use [] for an explicitly empty set)", field.key)
		}
		prefixes := []netip.Prefix{}
		for _, value := range raw {
			p, err := netip.ParsePrefix(value)
			if err != nil || p != p.Masked() {
				return masks, fmt.Errorf("invalid fixture prefix in %s", field.key)
			}
			prefixes = append(prefixes, p)
		}
		space, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			return masks, err
		}
		*field.dst = &space
	}
	return masks, nil
}

func RunPlanningFixture(mode, path string, stdout io.Writer) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return err
	}
	file, err := os.Open(abs)
	if err != nil {
		return err
	}
	defer file.Close()
	var fixture planningFixture
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fixture); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing fixture data")
	}
	now, err := time.Parse(time.RFC3339Nano, fixture.AsOf)
	if err != nil || len(fixture.BaseSHA) != 40 || strings.Trim(fixture.BaseSHA, "0123456789abcdef") != "" {
		return fmt.Errorf("fixture requires exact as_of and base_sha")
	}
	dataDir, err := planningFixturePath(root, fixture.DataDir)
	if err != nil {
		return err
	}
	researchPath, err := planningFixturePath(root, fixture.ResearchState)
	if err != nil {
		return err
	}
	research, err := loadResearchProgress(researchPath)
	if err != nil {
		return err
	}
	maintenancePath, err := planningFixturePath(root, fixture.MaintenanceState)
	if err != nil {
		return err
	}
	maintenance, err := readJSONMap(maintenancePath)
	if err != nil {
		return err
	}
	if maintenance["schema"] != "v42-maintenance-actions-v1" {
		return fmt.Errorf("invalid maintenance state schema")
	}
	blockers, err := planningBlockers(research, maintenance, fixture.Locks, fixture.Preflight)
	if err != nil {
		return err
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	known := map[uint32]bool{}
	for _, target := range targets {
		known[target.asn] = true
	}
	var plan map[string]any
	switch mode {
	case "admission":
		masks, err := planningFixtureMasks(fixture.Masks)
		if err != nil {
			return err
		}
		if !masks.ru.Intersect(masks.private.Union(*masks.mandatory)).IsEmpty() {
			return fmt.Errorf("fixture RU overlaps PRIVATE or mandatory hard exclusions")
		}
		plan, err = planAdmissionReview(research, known, guards, masks, blockers, now)
		if err != nil {
			return err
		}
	case "maintenance":
		findingsPath, err := planningFixturePath(root, fixture.FindingsState)
		if err != nil {
			return err
		}
		findings, err := loadFindingsProgress(findingsPath)
		if err != nil {
			return err
		}
		reviewStatePath, err := planningFixturePath(root, fixture.ReviewState)
		if err != nil {
			return err
		}
		reviewPath, err := planningFixturePath(root, fixture.ReviewReport)
		if err != nil {
			return err
		}
		report, err := readJSONMap(reviewPath)
		if err != nil {
			return err
		}
		if report["schema"] != "v42-review-schedule-v3" {
			return fmt.Errorf("invalid review report schema")
		}
		actions, err := planningDecode[[]map[string]any](report["proposed_maintenance_actions"])
		if err != nil || actions == nil {
			return fmt.Errorf("invalid proposed maintenance actions")
		}
		files := map[string]bool{companyPlanFile: true, policyPlanFile: true, overlayPlanFile: true}
		for _, action := range actions {
			if target := researchText(action["target_file"]); planningRowKeys[target] != "" {
				files[target] = true
			}
		}
		registries := map[string]map[string]map[string]any{}
		keys := make([]string, 0, len(files))
		for target := range files {
			keys = append(keys, target)
		}
		sort.Strings(keys)
		for _, target := range keys {
			rows, err := planningRows(dataDir, target)
			if err != nil {
				return err
			}
			registries[target] = rows
		}
		actions = append(actions, findingsPlanningActions(findings, registries)...)
		plan = planMaintenanceReview(actions, registries, guards, blockers, now)
		schedule, err := buildReviewSchedule(dataDir, reviewStatePath, now)
		if err != nil {
			return err
		}
		plan["review_schedule_status"] = schedule["status"]
		plan["due_items"], plan["deferred_due_items"] = selectDueReviewItems(schedule["due_items"].([]reviewItem), now)
	default:
		return fmt.Errorf("unknown planning fixture mode")
	}
	companyTXT := fixture.CompanyTXT
	if companyTXT == "" {
		companyTXT = "geoip_RU_company_asns.txt"
	}
	txtPath, err := planningFixturePath(root, companyTXT)
	if err != nil {
		return err
	}
	preview, err := planningRegistryPreview(mode, dataDir, txtPath, plan, guards, now, fixture.Masks, fixture.FixedCoverage)
	if err != nil {
		return err
	}
	plan["preview"] = preview
	plan["base_sha"], plan["as_of"], plan["fixture_only"] = fixture.BaseSHA, now.UTC().Format(time.RFC3339Nano), true
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

const companyTXTPlanFile = "geoip_RU_company_asns.txt"

func sanitizePlanningField(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Preserve the pinned Python append semantics, including original comments
// and order. No registry bytes are written by a dry-run.
func appendPlanningLines(original string, additions []string) string {
	if len(additions) == 0 {
		return original
	}
	return strings.TrimRight(original, "\r\n") + "\n" + strings.Join(additions, "\n") + "\n"
}

func planningAdmissionContents(before map[string]string, entries []map[string]any) map[string]string {
	company, policy := []string{}, []string{}
	for _, entry := range entries {
		asn, _ := planningASN(entry["asn"])
		id := fmt.Sprintf("AS%d", asn)
		group, org := researchText(entry["proposed_group"]), researchText(entry["organization"])
		if group == "" {
			group = id
		}
		if org == "" {
			org = id
		}
		group, org = sanitizePlanningField(group), sanitizePlanningField(org)
		dec, _ := entry["decision_record"].(map[string]any)
		sources, _ := planningDecode[[]string](dec["sources"])
		evidence := "https://stat.ripe.net/" + id
		if containsPlanningString(sources, "rdap:ripe-autnum") {
			evidence = fmt.Sprintf("https://rdap.db.ripe.net/autnum/%d", asn)
		}
		class, note := "SHARED_INFRA", sharedPlanNote
		switch entry["recommended_class"] {
		case "CORE_CORPORATE":
			class, note = "CORE_CORPORATE", "Dedicated corporate/first-party origin"
		case "LOCAL_CLOUD":
			note += "; LOCAL_CLOUD"
		}
		company = append(company, strings.Join([]string{id, group, org, evidence}, "\t"))
		policy = append(policy, strings.Join([]string{id, class, group, note}, "\t"))
	}
	return map[string]string{
		companyPlanFile:    appendPlanningLines(before[companyPlanFile], company),
		companyTXTPlanFile: appendPlanningLines(before[companyTXTPlanFile], company),
		policyPlanFile:     appendPlanningLines(before[policyPlanFile], policy),
	}
}

func applyPlanningActions(target, original string, actions []map[string]any) (string, error) {
	lines := strings.Split(strings.ReplaceAll(original, "\r\n", "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", fmt.Errorf("empty registry %s", target)
	}
	headers := []string{"asn", "group", "entity", "evidence"}
	prefix := []string{}
	if target != companyPlanFile {
		headers = strings.Split(lines[0], "\t")
		prefix, lines = append(prefix, lines[0]), lines[1:]
	}
	if target == policyPlanFile {
		headers = []string{"asn", "policy_class", "group", "note"}
	}
	rows := []map[string]any{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if target == companyPlanFile && strings.HasPrefix(strings.TrimSpace(line), "#") {
			prefix = append(prefix, line)
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(headers) {
			return "", fmt.Errorf("invalid registry row in %s", target)
		}
		row := map[string]any{}
		for i, h := range headers {
			row[h] = fields[i]
		}
		rows = append(rows, row)
	}
	for _, action := range actions {
		if action["action_type"] == "ADD_ASN" {
			return "", fmt.Errorf("maintenance cannot add ASN")
		}
		orig, _ := action["original_record"].(map[string]any)
		prop, _ := action["proposed_record"].(map[string]any)
		id := planningRowID(target, orig)
		found := false
		for i, row := range rows {
			if planningRowID(target, row) != id {
				continue
			}
			found = true
			if action["action_type"] == "REMOVE_STALE_RULE" {
				rows = append(rows[:i], rows[i+1:]...)
			} else {
				for _, h := range headers {
					if value, ok := prop[h]; ok && value != nil {
						if s := sanitizePlanningField(fmt.Sprint(value)); s != "" {
							row[h] = s
						}
					}
				}
			}
			break
		}
		if !found {
			return "", fmt.Errorf("missing target %s:%s", target, id)
		}
	}
	for _, row := range rows {
		fields := make([]string, len(headers))
		for i, h := range headers {
			fields[i] = sanitizePlanningField(researchText(row[h]))
		}
		prefix = append(prefix, strings.Join(fields, "\t"))
	}
	result := strings.Join(prefix, "\n") + "\n"
	if _, err := planningRowsFromText(target, result); err != nil {
		return "", err
	}
	return result, nil
}

func validatePlanningRegistryContents(contents map[string]string, guards map[uint32]bool, now time.Time) error {
	company, err := planningRowsFromText(companyPlanFile, contents[companyPlanFile])
	if err != nil {
		return err
	}
	txt, err := planningRowsFromText(companyPlanFile, contents[companyTXTPlanFile])
	if err != nil {
		return err
	}
	if planningHash(company) != planningHash(txt) {
		return fmt.Errorf("company TSV/TXT synchronization mismatch")
	}
	policy, err := planningRowsFromText(policyPlanFile, contents[policyPlanFile])
	if err != nil {
		return err
	}
	if len(company) == 0 || len(company) != len(policy) {
		return fmt.Errorf("company/policy membership mismatch")
	}
	for id, row := range company {
		asn, ok := planningASN(row["asn"])
		p := policy[id]
		if !ok || guards[asn] || p == nil || p["group"] != row["group"] {
			return fmt.Errorf("invalid company/policy binding %s", id)
		}
		for _, field := range []string{"group", "entity", "evidence"} {
			if sanitizePlanningField(researchText(row[field])) == "" {
				return fmt.Errorf("empty company field %s:%s", id, field)
			}
		}
		if p["policy_class"] != "CORE_CORPORATE" && p["policy_class"] != "SHARED_INFRA" {
			return fmt.Errorf("invalid policy class %s", id)
		}
	}
	overlay, err := planningRowsFromText(overlayPlanFile, contents[overlayPlanFile])
	if err != nil {
		return err
	}
	if len(overlay) == 0 || !strings.HasPrefix(contents[overlayPlanFile], "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes") {
		return fmt.Errorf("invalid overlay registry")
	}
	for id, row := range overlay {
		asn, ok := planningASN(row["asn"])
		if !ok || guards[asn] {
			return fmt.Errorf("invalid overlay ASN %s", id)
		}
		for _, key := range []string{"service", "country", "reason", "source_evidence", "reviewed_at"} {
			if sanitizePlanningField(researchText(row[key])) == "" {
				return fmt.Errorf("empty overlay field %s:%s", id, key)
			}
		}
		country := researchText(row["country"])
		if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' || country == "RU" || country == "BY" || country == "KZ" {
			return fmt.Errorf("invalid foreign overlay country %s", id)
		}
		reviewed, err := time.Parse(time.DateOnly, researchText(row["reviewed_at"]))
		if err != nil || reviewed.After(now.UTC().Truncate(24*time.Hour)) {
			return fmt.Errorf("invalid overlay review date %s", id)
		}
		evidence, err := url.Parse(researchText(row["source_evidence"]))
		if err != nil || evidence.Scheme != "https" || evidence.Host == "" || evidence.Path == "" {
			return fmt.Errorf("invalid overlay evidence %s", id)
		}
		if raw := researchText(row["excluded_prefixes"]); raw != "-" {
			seen := map[netip.Prefix]bool{}
			for _, part := range strings.Split(raw, ",") {
				token := strings.TrimSpace(part)
				p, err := netip.ParsePrefix(token)
				if err != nil || p != p.Masked() || p.String() != token || p.Bits() == 0 || seen[p] {
					return fmt.Errorf("invalid overlay exclusion %s", id)
				}
				seen[p] = true
			}
		}
	}
	return nil
}

// A deterministic unified diff with full context in one hunk. The fixture
// preview is not a patch to be applied by a writer.
func planningUnifiedDiff(path, before, after string) string {
	if before == after {
		return ""
	}
	split := func(s string) []string {
		lines := strings.SplitAfter(s, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		return lines
	}
	old, next := split(before), split(after)
	start := 0
	for start < len(old) && start < len(next) && old[start] == next[start] {
		start++
	}
	end := 0
	for end < len(old)-start && end < len(next)-start && old[len(old)-1-end] == next[len(next)-1-end] {
		end++
	}
	lo := max(0, start-3)
	oldEnd, nextEnd := len(old)-end, len(next)-end
	context := min(3, end)
	var out strings.Builder
	rangeText := func(start, count int) string {
		if count == 0 {
			return fmt.Sprintf("%d,0", start)
		}
		if count == 1 {
			return fmt.Sprint(start + 1)
		}
		return fmt.Sprintf("%d,%d", start+1, count)
	}
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n@@ -%s +%s @@\n", path, path, rangeText(lo, oldEnd+context-lo), rangeText(lo, nextEnd+context-lo))
	line := func(mark, s string) {
		out.WriteString(mark + s)
		if !strings.HasSuffix(s, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
	}
	for _, s := range old[lo:start] {
		line(" ", s)
	}
	for _, s := range old[start:oldEnd] {
		line("-", s)
	}
	for _, s := range next[start:nextEnd] {
		line("+", s)
	}
	for _, s := range old[oldEnd : oldEnd+context] {
		line(" ", s)
	}
	return out.String()
}

func planningRegistryPreview(mode, dataDir, txtPath string, plan map[string]any, guards map[uint32]bool, now time.Time, maskRows map[string][]string, fixed *planningFixedCoverage) (map[string]any, error) {
	before, after := map[string]string{}, map[string]string{}
	files := map[string]bool{companyPlanFile: true, policyPlanFile: true, overlayPlanFile: true, companyTXTPlanFile: true}
	actionsByFile := map[string][]map[string]any{}
	if mode == "maintenance" {
		for _, action := range plan["selected_actions"].([]map[string]any) {
			target := researchText(action["target_file"])
			files[target] = true
			actionsByFile[target] = append(actionsByFile[target], action)
		}
	}
	keys := make([]string, 0, len(files))
	for name := range files {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		path := txtPath
		if name != companyTXTPlanFile {
			var err error
			path, err = planningFixturePath(dataDir, name)
			if err != nil {
				return nil, err
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		before[name], after[name] = string(b), string(b)
	}
	// Input sync is checked before any edit; maintenance cannot conceal an
	// existing mismatch by overwriting the TXT copy.
	company, err := planningRowsFromText(companyPlanFile, before[companyPlanFile])
	if err != nil {
		return nil, err
	}
	txt, err := planningRowsFromText(companyPlanFile, before[companyTXTPlanFile])
	if err != nil || planningHash(company) != planningHash(txt) {
		return nil, fmt.Errorf("input company TSV/TXT mismatch")
	}
	if mode == "admission" {
		for name, content := range planningAdmissionContents(before, plan["selected_entries"].([]map[string]any)) {
			after[name] = content
		}
	} else {
		for _, name := range keys {
			if acts := actionsByFile[name]; len(acts) != 0 {
				after[name], err = applyPlanningActions(name, before[name], acts)
				if err != nil {
					return nil, err
				}
			}
		}
		if len(actionsByFile[companyPlanFile]) != 0 {
			after[companyTXTPlanFile] = after[companyPlanFile]
		}
	}
	diffs, updated := map[string]string{}, map[string]string{}
	digests := map[string]map[string]string{}
	touched := []string{}
	for _, name := range keys {
		if before[name] == after[name] {
			continue
		}
		path := name
		if mode == "maintenance" && name != companyTXTPlanFile {
			path = ".github/data/" + name
		}
		diffs[name] = planningUnifiedDiff(path, before[name], after[name])
		updated[name] = after[name]
		digests[name] = map[string]string{"before": fmt.Sprintf("%x", sha256.Sum256([]byte(before[name]))), "after": fmt.Sprintf("%x", sha256.Sum256([]byte(after[name])))}
		touched = append(touched, path)
	}
	fp, batchID := "", ""
	if len(touched) != 0 {
		if err := validatePlanningRegistryContents(after, guards, now); err != nil {
			return nil, err
		}
		fp = researchText(plan["review_fingerprint"])
		kind := "adm"
		if mode == "maintenance" {
			kind = "mnt"
		}
		batchID = kind + "-" + now.UTC().Format("20060102T150405Z") + "-" + fp[:12]
	}
	coverage := map[string]any{"status": "NO_CHANGES"}
	if len(touched) != 0 {
		if mode == "admission" {
			coverage = map[string]any{"status": "ADMISSION_POTENTIAL_ONLY", "added_v4_ips": plan["potential_direct_v4_ips"], "added_v6_ips": plan["potential_direct_v6_ips"]}
		} else {
			coverage, err = comparePlanningCoverage(before, after, plan["selected_actions"].([]map[string]any), guards, maskRows, fixed)
			if err != nil {
				return nil, err
			}
		}
	}
	return map[string]any{"fixture_only": true, "decision": "MANUAL_REVIEW", "has_preview_changes": len(touched) != 0, "batch_id": batchID, "evidence_fingerprint": fp, "touched_files": touched, "updated_contents": updated, "diffs": diffs, "content_sha256": digests, "fixed_input_comparison": coverage}, nil
}

/*
Fixed coverage is an explicitly isolated interval model, not the production
builder. Unchanged sources enter as independent operands. Any change outside
the modeled registries stays unvalidated, never a production PASS.
*/
type planningFixedCoverage struct {
	Origins        map[string][]string `json:"asn_prefixes"`
	OtherDirect    []string            `json:"other_direct"`
	OtherProtected []string            `json:"other_protected"`
	BGPLossDirect  []string            `json:"bgp_loss_direct"`
}

func planningPrefixSpace(values []string) (ipset.Space, error) {
	if values == nil {
		return ipset.Space{}, fmt.Errorf("missing explicit fixed-input prefix list")
	}
	prefixes := []netip.Prefix{}
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p != p.Masked() || p.Bits() == 0 {
			return ipset.Space{}, fmt.Errorf("invalid fixed-input prefix %q", value)
		}
		prefixes = append(prefixes, p)
	}
	return ipset.FromPrefixes(prefixes)
}

func planningStaticRetention(contents map[string]string) (ipset.Space, error) {
	var combined ipset.Space
	for _, target := range []string{"v41-static-overrides.tsv", "v41-temporary-release-retention.tsv"} {
		content, exists := contents[target]
		if !exists {
			continue
		}
		rows, err := planningRowsFromText(target, content)
		if err != nil {
			return combined, err
		}
		field := "prefix"
		if target == "v41-static-overrides.tsv" {
			field = "cidr"
			if strings.Split(content, "\n")[0] != "cidr\tasn\treason\tadded_date\treview_after" {
				return combined, fmt.Errorf("invalid static override header")
			}
		}
		values := []string{}
		seen := map[string]bool{}
		for _, row := range rows {
			value := researchText(row[field])
			if seen[value] {
				return combined, fmt.Errorf("duplicate prefix in %s", target)
			}
			seen[value] = true
			if target == "v41-static-overrides.tsv" {
				added, e1 := time.Parse(time.DateOnly, researchText(row["added_date"]))
				review, e2 := time.Parse(time.DateOnly, researchText(row["review_after"]))
				asn, ok := planningASN(row["asn"])
				if !ok || row["asn"] != fmt.Sprintf("AS%d", asn) || e1 != nil || e2 != nil || review.Before(added) || researchText(row["reason"]) == "" {
					return combined, fmt.Errorf("invalid static override metadata")
				}
			}
			values = append(values, value)
		}
		space, err := planningPrefixSpace(values)
		if err != nil {
			return combined, err
		}
		combined = combined.Union(space)
	}
	return combined, nil
}

func planningProtectedSpace(contents map[string]string, fixed *planningFixedCoverage, guards map[uint32]bool) (ipset.Space, error) {
	var result ipset.Space
	for _, target := range []string{policyPlanFile, overlayPlanFile} {
		rows, err := planningRowsFromText(target, contents[target])
		if err != nil {
			return result, err
		}
		for id, row := range rows {
			asn, ok := planningASN(row["asn"])
			if !ok {
				return result, fmt.Errorf("invalid protected ASN")
			}
			if guards[asn] {
				continue
			}
			if target == policyPlanFile && row["policy_class"] != "CORE_CORPORATE" && !strings.Contains(researchText(row["note"]), "LOCAL_CLOUD") {
				continue
			}
			space, err := planningPrefixSpace(fixed.Origins[id])
			if err != nil {
				return result, fmt.Errorf("missing or invalid fixed origins for %s: %w", id, err)
			}
			if target == overlayPlanFile && row["excluded_prefixes"] != "-" {
				raw := strings.Split(researchText(row["excluded_prefixes"]), ",")
				for i := range raw {
					raw[i] = strings.TrimSpace(raw[i])
				}
				excluded, err := planningPrefixSpace(raw)
				if err != nil {
					return result, err
				}
				space = space.Subtract(excluded)
			}
			result = result.Union(space)
		}
	}
	return result, nil
}

func comparePlanningCoverage(before, after map[string]string, actions []map[string]any, guards map[uint32]bool, maskRows map[string][]string, fixed *planningFixedCoverage) (map[string]any, error) {
	// Do not infer a production eligibility change from a registry row alone.
	names := make([]string, 0, len(after))
	for name := range after {
		names = append(names, name)
	}
	sort.Strings(names)
	unsupported := []string{}
	modeledChange := false
	for _, name := range names {
		if before[name] == after[name] {
			continue
		}
		switch name {
		case companyPlanFile, companyTXTPlanFile, policyPlanFile, overlayPlanFile, "v41-static-overrides.tsv", "v41-temporary-release-retention.tsv":
			modeledChange = true
		default:
			unsupported = append(unsupported, name)
		}
	}
	if !modeledChange && len(unsupported) != 0 {
		return map[string]any{"status": "UNVALIDATED", "reason": "registry_not_modeled", "targets": unsupported}, nil
	}
	if fixed == nil {
		return nil, fmt.Errorf("maintenance preview requires explicit fixed_coverage")
	}
	masks, err := planningFixtureMasks(maskRows)
	if err != nil {
		return nil, err
	}
	denied := masks.private.Union(*masks.mandatory).Union(*masks.effective).Union(*masks.admission)
	otherDirect, err := planningPrefixSpace(fixed.OtherDirect)
	if err != nil {
		return nil, err
	}
	otherProtected, err := planningPrefixSpace(fixed.OtherProtected)
	if err != nil {
		return nil, err
	}
	oldProtected, err := planningProtectedSpace(before, fixed, guards)
	if err != nil {
		return nil, err
	}
	newProtected, err := planningProtectedSpace(after, fixed, guards)
	if err != nil {
		return nil, err
	}
	oldStatic, err := planningStaticRetention(before)
	if err != nil {
		return nil, err
	}
	newStatic, err := planningStaticRetention(after)
	if err != nil {
		return nil, err
	}
	oldProtectedRaw := oldProtected.Union(otherProtected)
	oldProtected = oldProtectedRaw.Subtract(denied)
	newProtected = newProtected.Union(otherProtected).Subtract(denied)
	oldDirect := otherDirect.Union(oldProtected).Union(oldStatic).Subtract(denied)
	newDirect := otherDirect.Union(newProtected).Union(newStatic).Subtract(denied)
	if !oldDirect.Equal(*masks.ru) {
		return nil, fmt.Errorf("fixed-input baseline does not reproduce fixture RU coverage")
	}
	for _, action := range actions {
		target := researchText(action["target_file"])
		if action["action_type"] != "REMOVE_STALE_RULE" {
			continue
		}
		switch target {
		case companyPlanFile, policyPlanFile, overlayPlanFile:
			// A mandatory partial overlap never authorizes removing the whole ASN.
			orig, _ := action["original_record"].(map[string]any)
			asn, ok := planningASN(orig["asn"])
			if !ok {
				return nil, fmt.Errorf("missing ASN for removal")
			}
			if guards[asn] {
				continue
			}
			id := fmt.Sprintf("AS%d", asn)
			raw, err := planningPrefixSpace(fixed.Origins[id])
			if err != nil {
				return nil, err
			}
			if !raw.Intersect(*masks.mandatory).IsEmpty() && !raw.Subtract(masks.private.Union(*masks.mandatory)).Intersect(oldProtectedRaw).IsEmpty() {
				return nil, fmt.Errorf("partial hard overlap requires interval correction, not whole-ASN removal: %s", id)
			}
		case "v41-static-overrides.tsv":
			withoutBGP, err := planningPrefixSpace(fixed.BGPLossDirect)
			if err != nil {
				return nil, err
			}
			orig, _ := action["original_record"].(map[string]any)
			removed, err := planningPrefixSpace([]string{researchText(orig["cidr"])})
			if err != nil {
				return nil, err
			}
			staticOnly, err := planningStaticRetention(map[string]string{"v41-static-overrides.tsv": after["v41-static-overrides.tsv"]})
			if err != nil {
				return nil, err
			}
			if !removed.Subtract(denied).Subtract(withoutBGP.Union(staticOnly)).IsEmpty() {
				return nil, fmt.Errorf("fixed-input BGP-loss resilience not demonstrated")
			}
		}
	}
	added, removed := newDirect.Diff(oldDirect)
	lost := oldProtected.Subtract(newDirect)
	if !added.IsEmpty() || !lost.IsEmpty() {
		return nil, fmt.Errorf("unsupported DIRECT expansion or loss of protected fixture coverage (added v4/v6=%s/%s; lost v4/v6=%s/%s)", added.V4.Count(), added.V6.Count(), lost.V4.Count(), lost.V6.Count())
	}
	result := map[string]any{
		"status": "FIXTURE_INTERVAL_CHECK", "production_parity": false,
		"added_v4_ips": added.V4.Count(), "added_v6_ips": added.V6.Count(),
		"removed_v4_ips": removed.V4.Count(), "removed_v6_ips": removed.V6.Count(),
		"protected_lost_v4_ips": lost.V4.Count(), "protected_lost_v6_ips": lost.V6.Count(),
	}
	if len(unsupported) != 0 {
		result["status"], result["reason"], result["targets"] = "UNVALIDATED", "registry_not_modeled", unsupported
	}
	return result, nil
}
