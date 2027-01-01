package pr

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func writeTestReleaseArtifacts(
	t *testing.T,
	releaseDir string,
	sourceCommit string,
	ruCIDRs []string,
	policyManifest map[string]any,
) {
	t.Helper()
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var prefixes []netip.Prefix
	for _, c := range ruCIDRs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	ruSpace, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	privSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fc00::/7"),
	})
	if err != nil {
		t.Fatal(err)
	}
	datDigest, _, err := emit.WriteDAT(releaseDir, privSpace, ruSpace)
	if err != nil {
		t.Fatal(err)
	}
	if policyManifest == nil {
		policyManifest = map[string]any{}
	}
	policyManifest["output_sha256"] = datDigest.SHA256
	pmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	if err := writeJSON(pmPath, policyManifest); err != nil {
		t.Fatal(err)
	}

	assets := map[string]replay.ReleaseAsset{}
	dummy := replay.ReleaseAsset{Bytes: 1, SHA256: strings.Repeat("a", 64)}
	for _, name := range replay.SnapshotAssets {
		assets[name] = dummy
	}
	datAsset, err := replay.DescribeAsset(filepath.Join(releaseDir, "geoip_RU.dat"), replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	pmAsset, err := replay.DescribeAsset(pmPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	assets["geoip_RU.dat"] = datAsset
	assets["geoip_RU_v41_manifest.json"] = pmAsset

	relMan := map[string]any{
		"schema":        replay.SchemaV2,
		"source_commit": sourceCommit,
		"workflow_run":  "https://github.com/owner/repo/actions/runs/1",
		"run_attempt":   1,
		"assets":        assets,
	}
	if err := writeJSON(filepath.Join(releaseDir, replay.ReleaseManifestName), relMan); err != nil {
		t.Fatal(err)
	}
}

func sha256FileForTest(t *testing.T, path string) string {
	t.Helper()
	sha, _, err := replay.SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha
}

func TestRunAdmissionPRReconcileWithReleaseDir_Admission(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	companyContent := "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64701\tCorp\tCorp LLC\thttps://stat.ripe.net/AS64701\nAS64702\tShared\tShared Host\thttps://stat.ripe.net/AS64702\n"
	policyContent := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64701\tCORE_CORPORATE\tCorp\tCore\nAS64702\tSHARED_INFRA\tShared\tShared\n"
	guardContent := "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare\thttps://example.com\n"
	companyPath := filepath.Join(dataDir, companyPlanFile)
	policyPath := filepath.Join(dataDir, policyPlanFile)
	if err := os.WriteFile(companyPath, []byte(companyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte(policyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	overlayContent := "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64497\tOverlaySvc\tRU\tOverlay test\t2026-12-01\thttps://stat.ripe.net/AS64497\t-\n"
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte(guardContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, overlayPlanFile), []byte(overlayContent), 0o644); err != nil {
		t.Fatal(err)
	}

	companySHA := sha256FileForTest(t, companyPath)
	policySHA := sha256FileForTest(t, policyPath)

	prsPath := filepath.Join(root, "prs.json")
	if err := writeJSON(prsPath, []any{}); err != nil {
		t.Fatal(err)
	}

	t.Run("CORE_CORPORATE waits for prefix in geoip_RU.dat", func(t *testing.T) {
		statePath := filepath.Join(root, "adm-core-state.json")
		outPath := filepath.Join(root, "adm-core-out.json")
		relDir := filepath.Join(root, "rel-core")
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-asn-research-state-v1",
			"state_version": 1,
			"candidates": map[string]any{
				"64701": map[string]any{
					"asn":                  64701,
					"recommended_class":    "CORE_CORPORATE",
					"lifecycle_status":     "PUBLICATION_PENDING",
					"active_ipv4_prefixes": []any{"198.51.100.0/24"},
				},
			},
			"admission_batches": map[string]any{
				"b-core": map[string]any{
					"batch_id":  "b-core",
					"asns":      []any{64701},
					"status":    "PUBLICATION_PENDING",
					"merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Missing prefix in geoip_RU.dat -> stays PUBLICATION_PENDING.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:             "reconcile",
			StatePath:        statePath,
			PRsJSONPath:      prsPath,
			DataDir:          dataDir,
			ReleaseDir:       relDir,
			ReleaseConfirmed: true,
			OutPath:          outPath,
			Now:              func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile (missing prefix): %v", err)
		}
		st, err := readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if got := st["admission_batches"].(map[string]any)["b-core"].(map[string]any)["status"]; got != "PUBLICATION_PENDING" {
			t.Fatalf("expected PUBLICATION_PENDING when prefix missing, got %v", got)
		}

		// 2. Prefix present in geoip_RU.dat -> transitions to PUBLISHED.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:             "reconcile",
			StatePath:        statePath,
			PRsJSONPath:      prsPath,
			DataDir:          dataDir,
			ReleaseDir:       relDir,
			ReleaseConfirmed: true,
			OutPath:          outPath,
			Now:              func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile (prefix present): %v", err)
		}
		st, err = readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if got := st["admission_batches"].(map[string]any)["b-core"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED once prefix is in geoip_RU.dat, got %v", got)
		}
	})

	t.Run("SHARED_INFRA verified via classification-only manifest", func(t *testing.T) {
		statePath := filepath.Join(root, "adm-shared-state.json")
		outPath := filepath.Join(root, "adm-shared-out.json")
		relDir := filepath.Join(root, "rel-shared")
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-asn-research-state-v1",
			"state_version": 1,
			"candidates": map[string]any{
				"64702": map[string]any{
					"asn":                  64702,
					"recommended_class":    "SHARED_INFRA",
					"lifecycle_status":     "PUBLICATION_PENDING",
					"active_ipv4_prefixes": []any{"203.0.113.0/24"},
				},
			},
			"admission_batches": map[string]any{
				"b-shared": map[string]any{
					"batch_id":  "b-shared",
					"asns":      []any{64702},
					"status":    "PUBLICATION_PENDING",
					"merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Policy SHA mismatch -> stays PUBLICATION_PENDING.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, map[string]any{
			"shared_infra_admission": map[string]any{
				"role": "classification-only-v1",
				"input_sha256": map[string]string{
					"company_policy":   strings.Repeat("0", 64),
					"company_registry": companySHA,
				},
			},
		})
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:             "reconcile",
			StatePath:        statePath,
			PRsJSONPath:      prsPath,
			DataDir:          dataDir,
			ReleaseDir:       relDir,
			ReleaseConfirmed: true,
			OutPath:          outPath,
			Now:              func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile (policy mismatch): %v", err)
		}
		st, err := readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if got := st["admission_batches"].(map[string]any)["b-shared"].(map[string]any)["status"]; got != "PUBLICATION_PENDING" {
			t.Fatalf("expected PUBLICATION_PENDING on manifest mismatch, got %v", got)
		}

		// 2. Policy SHA matches (prefix NOT in RU) -> transitions to PUBLISHED.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, map[string]any{
			"shared_infra_admission": map[string]any{
				"role": "classification-only-v1",
				"input_sha256": map[string]string{
					"company_policy":   policySHA,
					"company_registry": companySHA,
				},
			},
		})
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:             "reconcile",
			StatePath:        statePath,
			PRsJSONPath:      prsPath,
			DataDir:          dataDir,
			ReleaseDir:       relDir,
			ReleaseConfirmed: true,
			OutPath:          outPath,
			Now:              func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile (policy matched): %v", err)
		}
		st, err = readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if got := st["admission_batches"].(map[string]any)["b-shared"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED for SHARED_INFRA via manifest, got %v", got)
		}
	})

	t.Run("missing artifact in release-dir fails safe", func(t *testing.T) {
		statePath := filepath.Join(root, "adm-missing-state.json")
		outPath := filepath.Join(root, "adm-missing-out.json")
		relDir := filepath.Join(root, "rel-missing")
		if err := os.MkdirAll(relDir, 0o755); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(root, "rel-missing-manifest.json")
		if err := writeJSON(manifestPath, map[string]any{"source_commit": testSHAMerge1}); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-asn-research-state-v1",
			"state_version": 1,
			"candidates": map[string]any{
				"64701": map[string]any{
					"asn":                  64701,
					"recommended_class":    "CORE_CORPORATE",
					"lifecycle_status":     "PUBLICATION_PENDING",
					"active_ipv4_prefixes": []any{"198.51.100.0/24"},
				},
			},
			"admission_batches": map[string]any{
				"b-miss": map[string]any{
					"batch_id":  "b-miss",
					"asns":      []any{64701},
					"status":    "PUBLICATION_PENDING",
					"merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:             "reconcile",
			StatePath:        statePath,
			PRsJSONPath:      prsPath,
			DataDir:          dataDir,
			ManifestPath:     manifestPath,
			ReleaseDir:       relDir,
			ReleaseConfirmed: true,
			OutPath:          outPath,
			Now:              func() time.Time { return now },
		}); err != nil {
			t.Fatalf("expected fail-safe without error, got: %v", err)
		}
		st, err := readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if got := st["admission_batches"].(map[string]any)["b-miss"].(map[string]any)["status"]; got != "PUBLICATION_PENDING" {
			t.Fatalf("expected PUBLICATION_PENDING when release-dir missing geoip_RU.dat, got %v", got)
		}
	})
}

func TestRunAdmissionPRReconcileWithReleaseDir_Maintenance(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	byoipPath := filepath.Join(dataDir, planningBYOIPFile)
	if err := os.WriteFile(byoipPath, []byte("prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.51.100.0/24\tExample\thttps://example.org\t2026-01-01\t2027-06-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	byoipSHA := sha256FileForTest(t, byoipPath)
	prsPath := filepath.Join(root, "prs.json")
	if err := writeJSON(prsPath, []any{}); err != nil {
		t.Fatal(err)
	}

	t.Run("REMOVE_STALE_RULE global guard overlap auto-closes finding only after DB fix", func(t *testing.T) {
		findingKey := "AS64599:GLOBAL_GUARD_OVERLAP"
		statePath := filepath.Join(root, "mnt-gg-state.json")
		findingsPath := filepath.Join(root, "mnt-gg-findings.json")
		outPath := filepath.Join(root, "mnt-gg-out.json")
		relDir := filepath.Join(root, "rel-gg")

		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"state_version": 1,
			"actions": map[string]any{
				"act-gg": map[string]any{
					"action_id":        "act-gg",
					"action_type":      "REMOVE_STALE_RULE",
					"source":           "findings",
					"source_key":       findingKey,
					"target_file":      ".github/data/" + companyPlanFile,
					"reason":           "Remove AS64599 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
					"execution_status": "APPLIED",
				},
			},
			"batches": map[string]any{
				"mb-gg": map[string]any{
					"batch_id":   "mb-gg",
					"action_ids": []any{"act-gg"},
					"status":     "APPLIED",
					"merge_sha":  testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(findingsPath, map[string]any{
			"schema":        "v42-findings-state-v1",
			"rules_version": "v42-auto-research-v3-lineage-go-advisory",
			"state_version": 1,
			"findings": map[string]any{
				findingKey: map[string]any{
					"key":                findingKey,
					"asn":                64599,
					"subject":            "AS64599",
					"type":               "GLOBAL_GUARD_OVERLAP",
					"status":             "POLICY_VIOLATION",
					"recommended_action": "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
					"first_seen":         "2026-12-20T00:00:00Z",
					"last_seen":          "2026-12-26T00:00:00Z",
					"last_researched":    "2026-12-26T00:00:00Z",
					"next_recheck":       "2026-12-27T00:00:00Z",
					"attempts":           1,
					"fingerprint":        "0123456789abcdef",
					"overlap_prefixes":   []any{"203.0.113.0/24"},
				},
			},
			"corrective_actions": map[string]any{
				findingKey: map[string]any{"key": findingKey, "status": "OPEN"},
			},
			"incidents": []any{},
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Conflicting prefix still in geoip_RU.dat -> stays APPLIED, finding open.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "203.0.113.0/24", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:              "reconcile-maintenance",
			StatePath:         statePath,
			FindingsStatePath: findingsPath,
			PRsJSONPath:       prsPath,
			DataDir:           dataDir,
			ReleaseDir:        relDir,
			ReleaseConfirmed:  true,
			OutPath:           outPath,
			Now:               func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile-maintenance (overlap still present): %v", err)
		}
		st, _ := readJSONMap(statePath)
		fSt, _ := readJSONMap(findingsPath)
		if got := st["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"]; got != "APPLIED" {
			t.Fatalf("expected APPLIED while overlap present, got %v", got)
		}
		if got := fSt["findings"].(map[string]any)[findingKey].(map[string]any)["status"]; got != "POLICY_VIOLATION" {
			t.Fatalf("expected finding to remain open, got %v", got)
		}

		// 2. Conflicting prefix removed from geoip_RU.dat -> PUBLISHED and finding auto-closed.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode:              "reconcile-maintenance",
			StatePath:         statePath,
			FindingsStatePath: findingsPath,
			PRsJSONPath:       prsPath,
			DataDir:           dataDir,
			ReleaseDir:        relDir,
			ReleaseConfirmed:  true,
			OutPath:           outPath,
			Now:               func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile-maintenance (overlap removed): %v", err)
		}
		st, _ = readJSONMap(statePath)
		fSt, _ = readJSONMap(findingsPath)
		outDoc, _ := readJSONMap(outPath)
		if got := st["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED after overlap removed, got %v", got)
		}
		fEntry := fSt["findings"].(map[string]any)[findingKey].(map[string]any)
		if fEntry["status"] != "RESOLVED" || fEntry["sub_status"] != "PUBLISHED_FIX_CONFIRMED" {
			t.Fatalf("expected RESOLVED/PUBLISHED_FIX_CONFIRMED finding, got %+v", fEntry)
		}
		if closed := toStringSlice(outDoc["auto_closed_findings"]); !reflect.DeepEqual(closed, []string{findingKey}) {
			t.Fatalf("expected auto_closed_findings=[%s], got %v", findingKey, closed)
		}
	})

	t.Run("SYNC_TELEGRAM_OFFICIAL_CIDRS checks exclusion from RU", func(t *testing.T) {
		statePath := filepath.Join(root, "mnt-tg-state.json")
		outPath := filepath.Join(root, "mnt-tg-out.json")
		relDir := filepath.Join(root, "rel-tg")
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"state_version": 1,
			"actions": map[string]any{
				"act-tg": map[string]any{
					"action_id":        "act-tg",
					"action_type":      "SYNC_TELEGRAM_OFFICIAL_CIDRS",
					"target_file":      telegramPlanFile,
					"proposed_record":  map[string]any{"cidrs": []any{"91.108.4.0/22"}},
					"execution_status": "APPLIED",
				},
			},
			"batches": map[string]any{
				"mb-tg": map[string]any{
					"batch_id": "mb-tg", "action_ids": []any{"act-tg"}, "status": "APPLIED", "merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// Telegram CIDR still inside RU -> APPLIED.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "91.108.4.0/22", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ReleaseDir: relDir, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ := readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-tg"].(map[string]any)["status"]; got != "APPLIED" {
			t.Fatalf("expected APPLIED when Telegram CIDR overlaps RU, got %v", got)
		}

		// Telegram CIDR excluded from RU -> PUBLISHED.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, nil)
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ReleaseDir: relDir, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ = readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-tg"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED once Telegram CIDR excluded, got %v", got)
		}
	})

	t.Run("UPDATE_VERIFIED_PREFIXES checks inclusion in RU", func(t *testing.T) {
		statePath := filepath.Join(root, "mnt-up-state.json")
		outPath := filepath.Join(root, "mnt-up-out.json")
		relDir := filepath.Join(root, "rel-up")
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"state_version": 1,
			"actions": map[string]any{
				"act-up": map[string]any{
					"action_id":        "act-up",
					"action_type":      "UPDATE_VERIFIED_PREFIXES",
					"target_file":      ".github/data/" + planningBYOIPFile,
					"proposed_record":  map[string]any{"prefixes": []any{"198.51.100.0/24"}},
					"execution_status": "APPLIED",
				},
			},
			"batches": map[string]any{
				"mb-up": map[string]any{
					"batch_id": "mb-up", "action_ids": []any{"act-up"}, "status": "APPLIED", "merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, map[string]any{
			"input_sha256": map[string]string{"reviewed_corporate_byoip": byoipSHA},
		})
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ReleaseDir: relDir, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ := readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-up"].(map[string]any)["status"]; got != "APPLIED" {
			t.Fatalf("expected APPLIED while prefix missing, got %v", got)
		}

		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"}, map[string]any{
			"input_sha256": map[string]string{"reviewed_corporate_byoip": byoipSHA},
		})
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ReleaseDir: relDir, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ = readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-up"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED after prefix added, got %v", got)
		}
	})

	t.Run("RENEW_REVIEW_DATE checks source_commit and readable manifest", func(t *testing.T) {
		statePath := filepath.Join(root, "mnt-rn-state.json")
		outPath := filepath.Join(root, "mnt-rn-out.json")
		relDir := filepath.Join(root, "rel-rn")
		emptyRel := filepath.Join(root, "rel-rn-empty")
		if err := os.MkdirAll(emptyRel, 0o755); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(root, "rel-rn-manifest.json")
		if err := writeJSON(manifestPath, map[string]any{"source_commit": testSHAMerge1}); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"state_version": 1,
			"actions": map[string]any{
				"act-rn": map[string]any{
					"action_id":        "act-rn",
					"action_type":      "RENEW_REVIEW_DATE",
					"target_file":      ".github/data/" + planningBYOIPFile,
					"execution_status": "APPLIED",
				},
			},
			"batches": map[string]any{
				"mb-rn": map[string]any{
					"batch_id": "mb-rn", "action_ids": []any{"act-rn"}, "status": "APPLIED", "merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		// Missing manifest inside release-dir -> fail-safe stays APPLIED.
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ManifestPath: manifestPath, ReleaseDir: emptyRel, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ := readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-rn"].(map[string]any)["status"]; got != "APPLIED" {
			t.Fatalf("expected APPLIED when release-dir manifest missing, got %v", got)
		}

		// Valid artifacts with matching source_commit -> PUBLISHED.
		writeTestReleaseArtifacts(t, relDir, testSHAMerge1, []string{"192.0.2.0/24", "2001:db8:1::/48"}, map[string]any{
			"input_sha256": map[string]string{"reviewed_corporate_byoip": byoipSHA},
		})
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			DataDir: dataDir, ReleaseDir: relDir, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ = readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-rn"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED after manifest confirmed, got %v", got)
		}
	})

	t.Run("omitted release-dir preserves backward compatibility", func(t *testing.T) {
		statePath := filepath.Join(root, "mnt-compat-state.json")
		outPath := filepath.Join(root, "mnt-compat-out.json")
		manifestPath := filepath.Join(root, "mnt-compat-manifest.json")
		if err := writeJSON(manifestPath, map[string]any{"source_commit": testSHAMerge1}); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(statePath, map[string]any{
			"schema":        "v42-maintenance-actions-v1",
			"state_version": 1,
			"actions": map[string]any{
				"act-c": map[string]any{
					"action_id": "act-c", "action_type": "RENEW_REVIEW_DATE",
					"target_file": ".github/data/" + planningBYOIPFile, "execution_status": "APPLIED",
				},
			},
			"batches": map[string]any{
				"mb-c": map[string]any{
					"batch_id": "mb-c", "action_ids": []any{"act-c"}, "status": "APPLIED", "merge_sha": testSHAMerge1,
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
			Mode: "reconcile-maintenance", StatePath: statePath, PRsJSONPath: prsPath,
			ManifestPath: manifestPath, ReleaseConfirmed: true, OutPath: outPath,
			Now: func() time.Time { return now },
		}); err != nil {
			t.Fatalf("expected backward-compatible reconcile without release-dir, got: %v", err)
		}
		st, _ := readJSONMap(statePath)
		if got := st["batches"].(map[string]any)["mb-c"].(map[string]any)["status"]; got != "PUBLISHED" {
			t.Fatalf("expected PUBLISHED without release-dir, got %v", got)
		}
	})
}
