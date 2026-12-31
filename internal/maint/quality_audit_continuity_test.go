package maint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func setupQualityAuditFixtures(t *testing.T) (dataDir, releaseDir string) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, "data")
	releaseDir = filepath.Join(root, "release")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeText := func(dir, name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	writeText(dataDir, "v41-global-infrastructure-asns.tsv", "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.invalid\n")
	writeText(dataDir, "geoip_RU_company_asns.tsv", "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64512\tAlpha\tAlpha Corp\tORG-ALPHA-RIPE\nAS64513\tBeta\tBeta Corp\tBETA-MNT\n")
	writeText(dataDir, "geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tAlpha\tDedicated corporate/first-party origin\nAS64513\tCORE_CORPORATE\tBeta\tDedicated corporate/first-party origin\n")
	writeText(dataDir, "v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tSvc\tRU\tVerified\t2026-12-01\thttps://example.invalid\t-\n")
	writeText(dataDir, "v42-dns-audit-domains.tsv", "domain\tcategory\texpected_policy\tnotes\ndirect.example\tfixture\tDIRECT_REQUIRED\t-\nproxy.example\tfixture\tPROXY_REQUIRED\t-\n")
	tgPath := writeText(dataDir, "v41-telegram-official-cidrs.txt", "91.108.4.0/22\n")
	writeText(dataDir, "v41-reviewed-rkn-ip-records.tsv", "cidr\tsource\tverified_on\n198.51.100.128/25\trkn\t2026-12-01\n")
	regPath := writeText(dataDir, "v41-regional-admission-exclusions.tsv", "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n203.0.113.0/24\tRU\tDE\tAS64599\t2026-12-01\n")
	v6Path := writeText(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv", "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n2001:db8:ffff::/48\tAS64599\tDE\tRDAP\t2026-12-01\thttps://rdap.db.ripe.net/ip/2001:db8:ffff::/48\t-\n")
	writeText(dataDir, "v41-reviewed-unreachable.tsv", "cidr\tkind\tevidence\tverified_on\treview_after\n198.18.0.0/24\tunreachable\tprobe\t2026-12-01\t2027-06-01\n")

	ruSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	})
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

	effPath := writeText(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt", "198.51.100.128/25 # sources=reviewed-rkn-ip-record\n")
	effSHA := sha256HexFile(t, effPath)
	writeText(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum", effSHA+"  geoip_RU_v41_blocked_ip_exclusions.txt\n")
	hardPath := writeText(releaseDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "198.51.100.128/25 # sources=reviewed-rkn-ip-record\n")

	dataManifest := map[string]any{
		"schema":        2,
		"output_sha256": datDigest.SHA256,
		// The previous published manifest may carry these retired v41/v38 fields.
		"diagnostic_sources": map[string]any{
			"hxehex-mobile-hosts": map[string]any{"status": "RETIRED"},
		},
		"safety": map[string]any{
			"legacy_v38_reclassification_preserves_approved_union": false,
			"ipsum_24_auto_carved":                                 false,
		},
		"blocked": map[string]any{"ipsum_auto_carved": false, "ipsum_sha256": "legacy"},
		"input_sha256": map[string]string{
			"blocked_exact_and_legacy":           sha256HexFile(t, hardPath),
			"regional_admission_exclusions":      sha256HexFile(t, regPath),
			"reviewed_ipv6_admission_exclusions": sha256HexFile(t, v6Path),
			"antifilter_ipsum":                   "legacy",
		},
		"telegram_official": map[string]any{
			"input_sha256": sha256HexFile(t, tgPath),
		},
		"regional_admission_exclusions": map[string]any{
			"role":    "admission_exclusion",
			"records": []any{},
		},
		"reviewed_ipv6_admission_exclusions": map[string]any{
			"role":    "admission_exclusion",
			"records": []any{},
		},
	}
	dmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	if err := writeJSON(dmPath, dataManifest); err != nil {
		t.Fatal(err)
	}
	dmAsset, err := replay.DescribeAsset(dmPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	datAsset, err := replay.DescribeAsset(filepath.Join(releaseDir, "geoip_RU.dat"), replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := replay.ExpectedInventory(replay.SchemaRIS, false)
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string]replay.ReleaseAsset{
		"geoip_RU.dat":               datAsset,
		"geoip_RU_v41_manifest.json": dmAsset,
	}
	for _, name := range inv {
		if _, ok := assets[name]; ok {
			continue
		}
		p := filepath.Join(releaseDir, name)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
		assets[name] = a
	}
	relManifest := replay.ReleaseManifest{
		Schema:       replay.SchemaRIS,
		SourceCommit: strings.Repeat("a", 40),
		RunAttempt:   1,
		WorkflowRun:  "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/1",
		Assets:       assets,
	}
	if err := writeJSON(filepath.Join(releaseDir, replay.ReleaseManifestName), relManifest); err != nil {
		t.Fatal(err)
	}
	return dataDir, releaseDir
}

func snapshotDirHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out[e.Name()] = sha256HexFile(t, filepath.Join(dir, e.Name()))
	}
	return out
}

func TestQualityAuditMultiRunContinuity(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	dataBefore := snapshotDirHashes(t, dataDir)

	bareRemote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v (%s)", err, string(out))
	}

	phase := 1
	mockObject := func(asn uint32, attr, handle, name string) map[string]any {
		return map[string]any{
			"type": "aut-num",
			"primary-key": map[string]any{
				"attribute": []any{map[string]any{"name": "aut-num", "value": fmt.Sprintf("AS%d", asn)}},
			},
			"attributes": map[string]any{
				"attribute": []any{
					map[string]any{"name": attr, "value": handle},
					map[string]any{"name": "as-name", "value": name},
				},
			},
		}
	}

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if phase == 3 {
				return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "outage"}), nil
			}
			u := req.URL
			switch {
			case u.Host == "stat.ripe.net" && strings.Contains(u.Path, "/as-overview/"):
				res := u.Query().Get("resource")
				holder := "Alpha Bank RU"
				if res == "AS64512" && phase == 2 {
					holder = "Alpha Renamed Corp"
				} else if res == "AS64513" {
					holder = "Beta Corp RU"
				} else if res == "AS64514" {
					holder = "Service Overlay RU"
				} else if res == "AS64520" {
					holder = "Cand Twenty RU"
				} else if res == "AS64521" {
					holder = "Cand TwentyOne RU"
				}
				return jsonResponse(200, map[string]any{
					"status": "ok",
					"data":   map[string]any{"resource": res, "holder": holder, "country": "RU", "announced": true},
				}), nil

			case u.Host == "stat.ripe.net" && strings.Contains(u.Path, "/announced-prefixes/"):
				res := u.Query().Get("resource")
				prefixes := []any{map[string]any{"prefix": "192.0.2.0/24"}}
				if res == "AS64512" {
					prefixes = append(prefixes, map[string]any{"prefix": "198.51.100.128/25"})
				}
				return jsonResponse(200, map[string]any{
					"status": "ok",
					"data":   map[string]any{"resource": res, "prefixes": prefixes},
				}), nil

			case u.Host == "stat.ripe.net" && strings.Contains(u.Path, "/rir-stats-country/"):
				res := u.Query().Get("resource")
				return jsonResponse(200, map[string]any{
					"status": "ok",
					"data": map[string]any{
						"resource":          res,
						"located_resources": []any{map[string]any{"location": "RU"}},
					},
				}), nil

			case u.Host == "stat.ripe.net" && strings.Contains(u.Path, "/network-info/"):
				return jsonResponse(200, map[string]any{
					"status": "ok",
					"data":   map[string]any{"asns": []any{"64512"}},
				}), nil

			case u.Host == "stat.ripe.net" && strings.Contains(u.Path, "/whois/"):
				res := u.Query().Get("resource")
				return jsonResponse(200, map[string]any{
					"status": "ok",
					"data": map[string]any{
						"resource": res,
						"records": []any{
							[]any{
								map[string]any{"key": "country", "value": "RU"},
								map[string]any{"key": "org-name", "value": "Candidate Org LLC"},
							},
						},
					},
				}), nil

			case u.Host == "rest.db.ripe.net" && strings.HasPrefix(u.Path, "/search.json"):
				handle := u.Query().Get("query-string")
				attr := u.Query().Get("inverse-attribute")
				if handle == "BETA-MNT" {
					if phase == 1 {
						return jsonResponse(http.StatusBadGateway, map[string]any{"error": "temporary"}), nil
					}
					return jsonResponse(200, map[string]any{
						"objects": map[string]any{"object": []any{mockObject(64521, attr, handle, "CAND-21")}},
					}), nil
				}
				return jsonResponse(200, map[string]any{
					"objects": map[string]any{"object": []any{mockObject(64520, attr, handle, "CAND-20")}},
				}), nil

			case u.Host == "dns.google" && u.Path == "/resolve":
				name := u.Query().Get("name")
				typ := u.Query().Get("type")
				if typ == "AAAA" {
					return jsonResponse(200, map[string]any{"Status": 0, "Answer": []any{}}), nil
				}
				ip := "192.0.2.10"
				if name == "proxy.example" {
					ip = "198.51.100.10"
					if phase == 2 {
						ip = "192.0.2.20" // flips proxy.example from TN -> FP in run 2
					}
				}
				return jsonResponse(200, map[string]any{
					"Status": 0,
					"Answer": []any{map[string]any{"type": 1, "data": ip}},
				}), nil

			default:
				return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
			}
		}),
	}

	// -------- RUN 1: initial run -> state-sync diff -> state-sync push --------
	t1 := time.Date(2026, 12, 10, 3, 17, 0, 0, time.UTC)
	stateDir1 := filepath.Join(t.TempDir(), "state1")
	beforeDir1 := filepath.Join(t.TempDir(), "before1")
	outDir1 := filepath.Join(t.TempDir(), "out1")
	_ = os.MkdirAll(stateDir1, 0o755)
	_ = os.MkdirAll(beforeDir1, 0o755)

	if err := RunASNAuditWithOptions(ASNAuditOptions{
		StatePath:           filepath.Join(stateDir1, "v42-asn-research-state.json"),
		FindingsStatePath:   filepath.Join(stateDir1, "v42-findings-state.json"),
		PreviousReportPath:  filepath.Join(stateDir1, "asn_audit_prev.json"),
		UpdateBaselinePath:  filepath.Join(stateDir1, "asn_audit_prev.json"),
		ReleaseDir:          releaseDir,
		DataDir:             dataDir,
		OutPath:             filepath.Join(outDir1, "asn_audit.json"),
		MaxDiscoveryQueries: 2,
		SetMaxDiscovery:     true,
		MaxResearch:         5,
		BudgetSeconds:       60,
		HTTPClient:          client,
		Now:                 func() time.Time { return t1 },
	}); err != nil {
		t.Fatalf("run 1 asn-audit failed: %v", err)
	}
	if err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		ReleaseDir:         releaseDir,
		PreviousPath:       filepath.Join(stateDir1, "dns_bgp_audit_prev.json"),
		UpdateBaselinePath: filepath.Join(stateDir1, "dns_bgp_audit_prev.json"),
		DomainsPath:        filepath.Join(dataDir, "v42-dns-audit-domains.tsv"),
		OutPath:            filepath.Join(outDir1, "dns_bgp_audit.json"),
		HTTPClient:         client,
		Now:                func() time.Time { return t1 },
	}); err != nil {
		t.Fatalf("run 1 dns-bgp-audit failed: %v", err)
	}

	var diffBuf1 bytes.Buffer
	if err := RunStateDiff(beforeDir1, stateDir1, &diffBuf1); err != nil {
		t.Fatalf("run 1 state-sync diff failed: %v", err)
	}
	var diff1 StateDiffResult
	if err := json.Unmarshal(diffBuf1.Bytes(), &diff1); err != nil {
		t.Fatal(err)
	}
	if !diff1.StateChanged || len(diff1.ChangedFiles) != 4 {
		t.Fatalf("expected 4 changed managed state files in run 1, got %+v", diff1)
	}

	// Verify run 1 report & state details
	rep1, err := readJSONMap(filepath.Join(outDir1, "asn_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep1["status"] == "INCOMPLETE_MIGRATION" || rep1["baseline_status"] != "MISSING_OR_EXPIRED" || rep1["automatic_admission"] != false {
		t.Fatalf("unexpected run 1 report metadata: status=%v baseline=%v", rep1["status"], rep1["baseline_status"])
	}
	resState1, err := readJSONMap(filepath.Join(stateDir1, "v42-asn-research-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	hs1 := resState1["handle_states"].(map[string]any)
	if hs1["BETA-MNT"].(map[string]any)["status"] != "retry" || hs1["ORG-ALPHA-RIPE"].(map[string]any)["status"] != "completed" {
		t.Fatalf("unexpected run 1 handle_states: %+v", hs1)
	}
	if _, ok := resState1["candidates"].(map[string]any)["64520"]; !ok {
		t.Fatalf("expected candidate 64520 persisted in run 1 research state")
	}

	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		Branch:       "v42-maintenance-state",
		StateDir:     stateDir1,
		Workflow:     "v42-quality-audit",
		RemoteURL:    bareRemote,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("run 1 state-sync push failed: %v", err)
	}

	// -------- RUN 2: fresh dir -> pull -> run 2 -> diff -> push --------
	phase = 2
	t2 := t1.Add(7 * 24 * time.Hour)
	stateDir2 := filepath.Join(t.TempDir(), "state2")
	beforeDir2 := filepath.Join(t.TempDir(), "before2")
	outDir2 := filepath.Join(t.TempDir(), "out2")
	_ = os.MkdirAll(stateDir2, 0o755)
	_ = os.MkdirAll(beforeDir2, 0o755)

	if err := RunStateSync(StateSyncOptions{
		Mode:      "pull",
		Repo:      "SpeedeMiner/Geoip-ru-server",
		Branch:    "v42-maintenance-state",
		StateDir:  stateDir2,
		Workflow:  "v42-quality-audit",
		RemoteURL: bareRemote,
	}); err != nil {
		t.Fatalf("run 2 state-sync pull failed: %v", err)
	}
	if err := copyManagedState(stateDir2, beforeDir2, StateFiles); err != nil {
		t.Fatal(err)
	}

	if err := RunASNAuditWithOptions(ASNAuditOptions{
		StatePath:           filepath.Join(stateDir2, "v42-asn-research-state.json"),
		FindingsStatePath:   filepath.Join(stateDir2, "v42-findings-state.json"),
		PreviousReportPath:  filepath.Join(stateDir2, "asn_audit_prev.json"),
		UpdateBaselinePath:  filepath.Join(stateDir2, "asn_audit_prev.json"),
		ReleaseDir:          releaseDir,
		DataDir:             dataDir,
		OutPath:             filepath.Join(outDir2, "asn_audit.json"),
		MaxDiscoveryQueries: 2,
		SetMaxDiscovery:     true,
		MaxResearch:         5,
		BudgetSeconds:       60,
		HTTPClient:          client,
		Now:                 func() time.Time { return t2 },
	}); err != nil {
		t.Fatalf("run 2 asn-audit failed: %v", err)
	}
	if err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		ReleaseDir:         releaseDir,
		PreviousPath:       filepath.Join(stateDir2, "dns_bgp_audit_prev.json"),
		UpdateBaselinePath: filepath.Join(stateDir2, "dns_bgp_audit_prev.json"),
		DomainsPath:        filepath.Join(dataDir, "v42-dns-audit-domains.tsv"),
		OutPath:            filepath.Join(outDir2, "dns_bgp_audit.json"),
		HTTPClient:         client,
		Now:                func() time.Time { return t2 },
	}); err != nil {
		t.Fatalf("run 2 dns-bgp-audit failed: %v", err)
	}

	rep2, err := readJSONMap(filepath.Join(outDir2, "asn_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep2["baseline_status"] != "FOUND" {
		t.Fatalf("expected run 2 baseline_status=FOUND, got %v", rep2["baseline_status"])
	}
	resState2, err := readJSONMap(filepath.Join(stateDir2, "v42-asn-research-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	hs2 := resState2["handle_states"].(map[string]any)
	if hs2["BETA-MNT"].(map[string]any)["status"] != "completed" {
		t.Fatalf("expected BETA-MNT retry handle to complete in run 2, got %+v", hs2["BETA-MNT"])
	}
	cands2 := resState2["candidates"].(map[string]any)
	if _, ok := cands2["64520"]; !ok {
		t.Fatalf("candidate 64520 lost between run 1 and run 2")
	}
	if _, ok := cands2["64521"]; !ok {
		t.Fatalf("expected candidate 64521 discovered from retried handle in run 2")
	}
	findState2, err := readJSONMap(filepath.Join(stateDir2, "v42-findings-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	fStore2 := findState2["findings"].(map[string]any)
	if _, ok := fStore2["AS64512:HARD_EXCLUSION_OVERLAP"]; !ok {
		t.Fatalf("expected AS64512:HARD_EXCLUSION_OVERLAP persisted across runs")
	}
	if _, ok := fStore2["AS64512:OWNER_CHANGED"]; !ok {
		t.Fatalf("expected AS64512:OWNER_CHANGED detected against run 1 baseline")
	}

	dnsRep2, err := readJSONMap(filepath.Join(outDir2, "dns_bgp_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if dnsRep2["baseline_status"] != "FOUND" || len(dnsRep2["deltas_vs_previous"].([]any)) == 0 {
		t.Fatalf("expected DNS/BGP baseline FOUND and non-empty deltas_vs_previous, got %+v", dnsRep2)
	}

	var diffBuf2 bytes.Buffer
	if err := RunStateDiff(beforeDir2, stateDir2, &diffBuf2); err != nil {
		t.Fatal(err)
	}
	var diff2 StateDiffResult
	if err := json.Unmarshal(diffBuf2.Bytes(), &diff2); err != nil {
		t.Fatal(err)
	}
	if !diff2.StateChanged {
		t.Fatalf("expected state_changed=true in run 2")
	}
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		Branch:       "v42-maintenance-state",
		StateDir:     stateDir2,
		Workflow:     "v42-quality-audit",
		RemoteURL:    bareRemote,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("run 2 state-sync push failed: %v", err)
	}

	// -------- RUN 3: total outage must NOT clobber baselines or registries --------
	phase = 3
	t3 := t2.Add(7 * 24 * time.Hour)
	dnsPrevBefore3 := sha256HexFile(t, filepath.Join(stateDir2, "dns_bgp_audit_prev.json"))
	outDir3 := filepath.Join(t.TempDir(), "out3")

	if err := RunASNAuditWithOptions(ASNAuditOptions{
		StatePath:           filepath.Join(stateDir2, "v42-asn-research-state.json"),
		FindingsStatePath:   filepath.Join(stateDir2, "v42-findings-state.json"),
		PreviousReportPath:  filepath.Join(stateDir2, "asn_audit_prev.json"),
		UpdateBaselinePath:  filepath.Join(stateDir2, "asn_audit_prev.json"),
		ReleaseDir:          releaseDir,
		DataDir:             dataDir,
		OutPath:             filepath.Join(outDir3, "asn_audit.json"),
		MaxDiscoveryQueries: 2,
		SetMaxDiscovery:     true,
		MaxResearch:         5,
		BudgetSeconds:       60,
		HTTPClient:          client,
		Now:                 func() time.Time { return t3 },
	}); err != nil {
		t.Fatalf("run 3 asn-audit failed: %v", err)
	}
	if err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		ReleaseDir:         releaseDir,
		PreviousPath:       filepath.Join(stateDir2, "dns_bgp_audit_prev.json"),
		UpdateBaselinePath: filepath.Join(stateDir2, "dns_bgp_audit_prev.json"),
		DomainsPath:        filepath.Join(dataDir, "v42-dns-audit-domains.tsv"),
		OutPath:            filepath.Join(outDir3, "dns_bgp_audit.json"),
		HTTPClient:         client,
		Now:                func() time.Time { return t3 },
	}); err != nil {
		t.Fatalf("run 3 dns-bgp-audit failed: %v", err)
	}
	if sha256HexFile(t, filepath.Join(stateDir2, "dns_bgp_audit_prev.json")) != dnsPrevBefore3 {
		t.Fatalf("DNS/BGP outage clobbered existing dns_bgp_audit_prev.json baseline")
	}
	asnPrev3, err := readJSONMap(filepath.Join(stateDir2, "asn_audit_prev.json"))
	if err != nil {
		t.Fatal(err)
	}
	prevMon3 := asnPrev3["monitoring"].(map[string]any)["monitored_asns"].([]any)
	if len(prevMon3) != 3 {
		t.Fatalf("ASN outage dropped preserved snapshots from asn_audit_prev.json: got %d", len(prevMon3))
	}

	// Advisory-only invariant: zero mutation of production registry files.
	dataAfter := snapshotDirHashes(t, dataDir)
	for name, beforeHash := range dataBefore {
		if dataAfter[name] != beforeHash {
			t.Fatalf("advisory quality audit mutated registry file %s", name)
		}
	}
}

func TestUpdateASNAuditBaselineParity(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "asn_audit_prev.json")
	prior := map[string]any{
		"generated_at": "2026-12-01T00:00:00Z",
		"monitoring": map[string]any{
			"monitored_asns": []any{
				map[string]any{"asn": 64512, "layer": "CORPORATE", "snapshot": map[string]any{"asn": 64512, "holder": "OldA", "ipv4_prefixes": []any{"192.0.2.0/24"}, "ipv6_prefixes": []any{}}},
				map[string]any{"asn": 64513, "layer": "CORPORATE", "snapshot": map[string]any{"asn": 64513, "holder": "OldB", "ipv4_prefixes": []any{"198.51.100.0/24"}, "ipv6_prefixes": []any{}}},
			},
		},
		"discovery": map[string]any{
			"status":     "PASS",
			"candidates": []any{map[string]any{"asn": 64520, "organization": "Cand20"}},
		},
	}
	if err := writeJSON(basePath, prior); err != nil {
		t.Fatal(err)
	}
	cur := map[string]any{
		"generated_at": "2026-12-10T00:00:00Z",
		"monitoring": map[string]any{
			"status": "PARTIAL_SOURCE_UNAVAILABLE",
			"monitored_asns": []any{
				map[string]any{"asn": 64512, "layer": "CORPORATE", "snapshot": map[string]any{"asn": 64512, "holder": "NewA", "ipv4_prefixes": []any{"192.0.2.0/24"}, "ipv6_prefixes": []any{}}},
				map[string]any{"asn": 64513, "layer": "CORPORATE", "snapshot": nil},
			},
		},
		"discovery": map[string]any{
			"status":     "PASS",
			"candidates": []any{map[string]any{"asn": 64521, "organization": "Cand21"}},
		},
	}
	if err := updateASNAuditBaseline(basePath, basePath, cur); err != nil {
		t.Fatal(err)
	}
	got, err := readJSONMap(basePath)
	if err != nil {
		t.Fatal(err)
	}
	rows := got["monitoring"].(map[string]any)["monitored_asns"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["snapshot"].(map[string]any)["holder"] != "NewA" || rows[1].(map[string]any)["snapshot"].(map[string]any)["holder"] != "OldB" {
		t.Fatalf("unexpected merged monitoring snapshots: %+v", rows)
	}
	cands := got["discovery"].(map[string]any)["candidates"].([]any)
	if len(cands) != 2 || fmt.Sprint(cands[0].(map[string]any)["asn"]) != "64520" || fmt.Sprint(cands[1].(map[string]any)["asn"]) != "64521" {
		t.Fatalf("unexpected merged discovery candidates: %+v", cands)
	}

	// PARTIAL_BUDGET must not overwrite monitoring snapshots.
	partial := map[string]any{
		"generated_at": "2026-12-11T00:00:00Z",
		"monitoring":   map[string]any{"status": "PARTIAL_BUDGET", "monitored_asns": []any{}},
		"discovery":    map[string]any{"status": "PARTIAL_BUDGET", "candidates": []any{}},
	}
	if err := updateASNAuditBaseline(basePath, basePath, partial); err != nil {
		t.Fatal(err)
	}
	got2, err := readJSONMap(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got2["monitoring"].(map[string]any)["monitored_asns"].([]any)) != 2 {
		t.Fatalf("PARTIAL_BUDGET overwrote monitoring snapshots")
	}
	if st := deriveASNAuditStatus(map[string]any{"status": "PASS"}, map[string]any{"status": "PASS"}, map[string]any{"status": "COLLECTED"}); st != "PASS" {
		t.Fatalf("unexpected derived status: %s", st)
	}
}
