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

func TestProductionBuildIsolatedFromIPv6ResearchAndProbes(t *testing.T) {
	root := repoRoot(t)

	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	prodWorkflow := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"dns-bgp-audit",
		"dns.google",
		"missing_aaaa",
		"more_specifics",
		"routing-status",
		"network-info",
		"stat.ripe.net",
		"peeringdb",
		"rdap.db.ripe.net",
		"geoip-ctl maint ",
	} {
		if strings.Contains(prodWorkflow, forbidden) {
			t.Errorf("production workflow geoip-v41.yml must remain strictly isolated from %q", forbidden)
		}
	}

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
					t.Errorf("production file %s must not import research/maint package %q", path, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgDir, err)
		}
	}

	for _, disallowed := range []string{"v42-ipv6-parity.yml", "v42-ipv6-audit.yml", "v42-aaaa-discovery.yml"} {
		if _, statErr := os.Stat(filepath.Join(root, ".github", "workflows", disallowed)); !os.IsNotExist(statErr) {
			t.Errorf("must not create a separate workflow %s for IPv6 parity", disallowed)
		}
	}
}
