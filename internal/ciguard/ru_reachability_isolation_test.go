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

func TestProductionBuildIsolatedFromRUReachabilityProbes(t *testing.T) {
	root := repoRoot(t)

	// 1. Verify geoip-v41.yml never invokes RU reachability probes or research APIs.
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	prodWorkflow := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"globalping",
		"vpngate",
		"obratno",
		"cheburcheck",
		"rkntest",
		"ru-reachability",
		"ru_reachability",
		"ru-probe-max-targets",
		"ru-vpn-tunnel",
		"vpn_netns_exec.sh",
		"geoip-ctl maint ",
	} {
		if strings.Contains(prodWorkflow, forbidden) {
			t.Errorf("production workflow geoip-v41.yml must remain strictly isolated from %q", forbidden)
		}
	}

	// 2. Verify no production Go package imports internal/maint or internal/maint/reachability.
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
					t.Errorf("production file %s must not import maintenance/probe package %q", path, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgDir, err)
		}
	}

	// 3. Verify advisory workflows keep RU reachability probing bounded and inside maint commands.
	for _, wfName := range []string{"v42-quality-audit.yml", "v42-daily-maintenance.yml"} {
		wfBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", wfName))
		if err != nil {
			t.Fatal(err)
		}
		src := string(wfBytes)
		if strings.ContainsRune(src, '\r') {
			t.Errorf("%s must use LF line endings", wfName)
		}
		if !strings.Contains(src, "--ru-reachability") || !strings.Contains(src, "--ru-probe-max-targets") {
			t.Errorf("%s must wire bounded --ru-reachability and --ru-probe-max-targets", wfName)
		}
	}
}
