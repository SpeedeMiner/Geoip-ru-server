package maint

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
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
	AsOf             string              `json:"as_of"`
	BaseSHA          string              `json:"base_sha"`
	DataDir          string              `json:"data_dir"`
	ResearchState    string              `json:"research_state"`
	MaintenanceState string              `json:"maintenance_state"`
	FindingsState    string              `json:"findings_state"`
	ReviewState      string              `json:"review_state"`
	ReviewReport     string              `json:"review_report"`
	Locks            map[string]any      `json:"locks"`
	Preflight        map[string]any      `json:"preflight"`
	Masks            map[string][]string `json:"coverage_masks"`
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
	plan["base_sha"], plan["as_of"], plan["fixture_only"] = fixture.BaseSHA, now.UTC().Format(time.RFC3339Nano), true
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}
