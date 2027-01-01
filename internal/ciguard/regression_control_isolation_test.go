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

func TestProductionBuildIsolatedFromRegressionControl(t *testing.T) {
	root := repoRoot(t)

	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	prodWorkflow := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"regression-fixtures",
		"localize-regression",
		"dns-bgp-audit",
		"geoip-ctl maint ",
		"dns.google",
		"stat.ripe.net",
		"peeringdb",
	} {
		if strings.Contains(prodWorkflow, forbidden) {
			t.Errorf("production workflow geoip-v41.yml must remain isolated from %q", forbidden)
		}
	}

	// Ensure production packages never import internal/maint.
	fset := token.NewFileSet()
	for _, pkgDir := range []string{
		"internal/policy",
		"internal/replay",
		"internal/gate",
		"internal/golden",
		"internal/cas",
		"internal/emit",
		"internal/bgpindex",
		"internal/ipset",
		"internal/sourcehealth",
		"internal/upstream",
		"internal/pubgen",
		"internal/geoipproto",
		"internal/fileutil",
	} {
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
					t.Errorf("file %s must not import %q", path, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgDir, err)
		}
	}

	for _, disallowed := range []string{"v42-regression-control.yml", "v42-regression.yml", "v42-localize-regression.yml"} {
		if _, statErr := os.Stat(filepath.Join(root, ".github", "workflows", disallowed)); !os.IsNotExist(statErr) {
			t.Errorf("must not create a separate workflow %s for step 7", disallowed)
		}
	}
}
