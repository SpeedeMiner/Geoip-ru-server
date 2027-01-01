package ciguard

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProductionBuildIsolatedFromStalenessCleanupAndResearch(t *testing.T) {
	root := repoRoot(t)

	// 1. Verify geoip-v41.yml remains strictly isolated from staleness cleanup and research/maint APIs.
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	prodWorkflow := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"staleness_cleanup",
		"staleness-cleanup",
		"auto-cleanup",
		"owner_review_queue",
		"geoip-ctl maint ",
		"stat.ripe.net",
		"peeringdb",
		"rdap.db.ripe.net",
	} {
		if strings.Contains(prodWorkflow, forbidden) {
			t.Errorf("production workflow geoip-v41.yml must remain strictly isolated from %q", forbidden)
		}
	}

	// 2. Verify no production Go package imports internal/maint/cleanup or any internal/maint package.
	prodPackages := []string{
		"internal/policy",
		"internal/replay",
		"internal/gate",
		"internal/emit",
		"internal/bgpindex",
		"internal/ipset",
		"internal/sourcehealth",
		"internal/upstream",
		"internal/pubgen",
		"internal/geoipproto",
		"internal/fileutil",
	}
	fset := token.NewFileSet()
	for _, pkgDir := range prodPackages {
		absDir := filepath.Join(root, filepath.FromSlash(pkgDir))
		err := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range file.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(impPath, "/internal/maint") {
					t.Errorf("production file %s must not import maintenance/cleanup package %q", path, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgDir, err)
		}
	}

	// 3. Verify staleness cleanup uses the existing v42-daily-maintenance.yml workflow without adding a new workflow.
	wfBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-daily-maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wfSrc := string(wfBytes)
	if strings.ContainsRune(wfSrc, '\r') {
		t.Error("v42-daily-maintenance.yml must use LF line endings")
	}
	if !strings.Contains(wfSrc, "--review-dates") {
		t.Error("v42-daily-maintenance.yml must wire --review-dates into maint actions from-reports")
	}
	for _, disallowed := range []string{"v42-auto-cleanup.yml", "v42-staleness-cleanup.yml"} {
		if _, statErr := os.Stat(filepath.Join(root, ".github", "workflows", disallowed)); !os.IsNotExist(statErr) {
			t.Errorf("must not create a separate workflow %s for staleness cleanup", disallowed)
		}
	}
}
