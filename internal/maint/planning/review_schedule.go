package planning

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ReviewSpec struct {
	File, DateCol, Identifiers, Required string
	Advisory, NonEmpty                   bool
}
type ReviewItem struct {
	File          string            `json:"file"`
	Entry         string            `json:"entry"`
	DateField     string            `json:"date_field"`
	Date          string            `json:"date"`
	Status        string            `json:"status"`
	AdvisoryOnly  bool              `json:"advisory_only"`
	DaysDelta     int               `json:"days_delta"`
	Investigation any               `json:"last_investigation"`
	Row           map[string]string `json:"-"`
}
type reviewSpec struct {
	file, dateCol, identifiers, required string
	advisory, nonEmpty                   bool
}

var reviewSpecs = []reviewSpec{
	{"v41-reviewed-operator-prefixes.tsv", "review_after", "prefix origin_asn", "country prefix origin_asn", true, true},
	{"v41-legacy-retention.tsv", "review_on", "prefix", "prefix previous_release review_on", true, true},
	{"v41-temporary-release-retention.tsv", "review_on", "prefix", "prefix previous_release review_on", false, false},
	{"v41-static-overrides.tsv", "review_after", "cidr asn", "cidr asn reason added_date review_after", false, false},
	{"v41-reviewed-corporate-byoip.tsv", "review_after", "prefix company", "prefix company evidence_url checked_on review_after", false, false},
	{"v41-reviewed-reachable-cdn.tsv", "review_after", "address provider", "address provider provider_evidence ru_asn ru_measurement verified_on review_after", false, false},
	{"v41-reviewed-unreachable.tsv", "review_after", "cidr kind", "cidr kind evidence verified_on review_after", false, false},
	{"v41-routing-fixtures.tsv", "review_after", "service address", "service address expected evidence_type evidence_url verified_date review_after", false, true},
	{"v41-regional-admission-exclusions.tsv", "checked_on", "prefix origin_asn", "prefix delegated_country assignment_country origin_asn checked_on", true, true},
	{"v41-reviewed-ipv6-admission-exclusions.tsv", "checked_on", "prefix origin_asn", "prefix origin_asn assignment_country basis checked_on rdap_url geofeed_url", true, true},
	{"v42-verified-service-overlay.tsv", "reviewed_at", "asn service", "asn service country reason reviewed_at source_evidence", true, true},
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for k := range values {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func reviewDateStatus(date, today time.Time, checked bool) string {
	if checked {
		if today.Sub(date) > 90*24*time.Hour {
			return "AGED"
		}
		return "OK"
	}
	if !date.After(today) {
		return "OVERDUE"
	}
	if !date.After(today.AddDate(0, 0, 14)) {
		return "DUE_SOON"
	}
	return "OK"
}

func reviewDaysDelta(date, today time.Time) int {
	if date.IsZero() {
		return 0
	}
	return int(date.Sub(today).Hours() / 24)
}

func readReviewRegistry(path string, spec reviewSpec, today time.Time, entries map[string]any) ([]ReviewItem, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, 0, err
	}
	header[0] = strings.TrimPrefix(header[0], "\ufeff")
	columns := make(map[string]int)
	for i, name := range header {
		if _, ok := columns[name]; ok {
			return nil, 0, fmt.Errorf("duplicate registry column")
		}
		columns[name] = i
	}
	for _, name := range strings.Fields(spec.required) {
		if _, ok := columns[name]; !ok {
			return nil, 0, fmt.Errorf("missing column %s", name)
		}
	}
	items := []ReviewItem{}
	count := 0
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		nonEmpty := false
		for i := range row {
			row[i] = strings.TrimSpace(row[i])
			nonEmpty = nonEmpty || row[i] != ""
		}
		if !nonEmpty {
			continue
		}
		dateValue := ""
		if index, ok := columns[spec.dateCol]; ok {
			dateValue = row[index]
		}
		var date time.Time
		if dateValue != "" {
			date, err = time.Parse(time.DateOnly, dateValue)
			if err != nil {
				return nil, 0, fmt.Errorf("invalid date in %s", spec.file)
			}
		} else if spec.file != "v41-reviewed-operator-prefixes.tsv" {
			return nil, 0, fmt.Errorf("missing date in %s", spec.file)
		}
		var labels []string
		for _, name := range strings.Fields(spec.identifiers) {
			if value := row[columns[name]]; value != "" {
				labels = append(labels, value)
			}
		}
		if len(labels) == 0 {
			return nil, 0, fmt.Errorf("missing review identifier")
		}
		label := strings.Join(labels, " | ")
		previous := entries[spec.file+":"+label]
		status := "UNDATED"
		if !date.IsZero() {
			status = reviewDateStatus(date, today, spec.dateCol == "checked_on" || spec.dateCol == "reviewed_at")
		}
		if prev, ok := previous.(map[string]any); ok && spec.file == "v41-legacy-retention.tsv" && prev["status"] == "HISTORICAL_REVIEW_COMPLETED" {
			status = "HISTORICAL_COMPLETED"
		}
		rowMap := make(map[string]string, len(header))
		for col, idx := range columns {
			if idx < len(row) {
				rowMap[col] = row[idx]
			}
		}
		items = append(items, ReviewItem{
			File: spec.file, Entry: label, DateField: spec.dateCol,
			Date: dateValue, Status: status, AdvisoryOnly: spec.advisory,
			DaysDelta: reviewDaysDelta(date, today), Investigation: previous,
			Row: rowMap,
		})
		count++
	}
	return items, count, nil
}

func buildReviewSchedule(dataDir, statePath string, now time.Time) (map[string]any, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	entries := map[string]any{}
	if statePath != "" {
		state, err := readJSONMap(statePath)
		if err == nil {
			var ok bool
			entries, ok = state["entries"].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("review state has no valid entries object")
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	counts := map[string]int{"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0, "UNDATED": 0, "MISSING_FILE": 0, "CORRUPTED_FILE": 0, "INCOMPLETE_REGISTRY": 0, "DEFERRED_BUDGET": 0}
	due := []ReviewItem{}
	files := []map[string]any{}
	incomplete, mandatoryOverdue, mandatoryDue := false, false, false
	for _, spec := range reviewSpecs {
		items, rows, err := readReviewRegistry(filepath.Join(dataDir, spec.file), spec, today, entries)
		status := "PASS"
		switch {
		case os.IsNotExist(err):
			status = "MISSING_FILE"
		case err != nil:
			status = "CORRUPTED_FILE"
		case rows == 0 && spec.nonEmpty:
			status = "INCOMPLETE_REGISTRY"
		}
		if status != "PASS" {
			incomplete = true
			counts[status]++
			files = append(files, map[string]any{"file": spec.file, "status": status, "rows": rows})
			continue
		}
		fc := map[string]int{"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0}
		for _, item := range items {
			counts[item.Status]++
			fc[item.Status]++
			if item.Status != "OK" && item.Status != "HISTORICAL_COMPLETED" {
				due = append(due, item)
				if !item.AdvisoryOnly {
					mandatoryDue = true
					mandatoryOverdue = mandatoryOverdue || item.Status == "OVERDUE"
				}
			}
		}
		if fc["OVERDUE"] > 0 && !spec.advisory {
			status = "REVIEW_DUE"
		} else if fc["OVERDUE"]+fc["DUE_SOON"]+fc["AGED"] > 0 {
			status = "ADVISORY"
		}
		files = append(files, map[string]any{"file": spec.file, "status": status, "rows": rows, "counts": fc})
	}
	priority := func(item ReviewItem) int {
		switch {
		case !item.AdvisoryOnly && item.Status == "OVERDUE":
			return 0
		case !item.AdvisoryOnly && item.Status == "DUE_SOON":
			return 1
		case item.Status == "OVERDUE":
			return 2
		case item.Status == "AGED":
			return 3
		default:
			return 4
		}
	}
	sort.Slice(due, func(i, j int) bool {
		a, b := due[i], due[j]
		if priority(a) != priority(b) {
			return priority(a) < priority(b)
		}
		if a.DaysDelta != b.DaysDelta {
			return a.DaysDelta < b.DaysDelta
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Entry < b.Entry
	})
	status := "PASS"
	switch {
	case incomplete:
		status = "INCOMPLETE"
	case mandatoryOverdue:
		status = "REVIEW_DUE"
	case mandatoryDue:
		status = "INCOMPLETE"
	case len(due) > 0:
		status = "ADVISORY"
	}
	// Date inspection alone is not evidence of ownership, reachability or
	// admission. Do not synthesize maintenance actions from elapsed dates.
	return map[string]any{
		"schema": "v42-review-schedule-v3", "as_of": today.Format(time.DateOnly),
		"effective_as_of": now.UTC().Format(time.RFC3339), "soon_days": 14,
		"status": status, "counts": counts, "files": files,
		"due_count": len(due), "due_items": due, "actionable_items": due,
		"investigations": []any{}, "proposed_maintenance_actions": []any{},
		"investigation_status": "NOT_PERFORMED",
	}, nil
}

func BuildReviewSchedule(dataDir, statePath string, now time.Time) (map[string]any, error) {
	return buildReviewSchedule(dataDir, statePath, now)
}
func ReviewDateStatus(date, today time.Time, checked bool) string {
	return reviewDateStatus(date, today, checked)
}
func ReadReviewRegistry(path string, spec ReviewSpec, today time.Time, entries map[string]any) ([]ReviewItem, int, error) {
	return readReviewRegistry(path, reviewSpec{file: spec.File, dateCol: spec.DateCol, identifiers: spec.Identifiers, required: spec.Required, advisory: spec.Advisory, nonEmpty: spec.NonEmpty}, today, entries)
}
