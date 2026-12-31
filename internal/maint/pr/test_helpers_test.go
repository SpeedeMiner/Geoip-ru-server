package pr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
)

func planningCandidate(asn uint32, stamp time.Time, org string, v4, v6 []string) map[string]any {
	subject := fmt.Sprintf("AS%d", asn)
	claim := func(source, issuer, dataset, family, kind, value string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": subject, "object_id": subject, "observed_at": stamp.Format(time.RFC3339Nano), "claim_type": kind, "value": value}
	}
	owner := []map[string]string{claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", strings.ToLower(org)), claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "ORGANIZATION_IDENTITY", strings.ToLower(org))}
	geo := []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", "RU"), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", "REGIONAL_AFFILIATION", "RU")}
	return maintasn.EvaluateResearchCandidate(map[string]any{"asn": asn, "org_name": org, "holder": org, "sources": []string{"rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes", "peeringdb:net"}, "fetched_at": stamp.Format(time.RFC3339Nano), "ownership_signals": owner, "country_signals": geo, "ipv4_prefixes": v4, "ipv6_prefixes": v6}, nil, nil)
}

func telegramTestCIDRs() []string {
	return []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "149.154.160.0/20", "2001:b28:f23d::/48"}
}

func telegramTestReport(now time.Time) planning.TelegramCIDRReport {
	cidrs := telegramTestCIDRs()
	sort.Strings(cidrs)
	return planning.TelegramCIDRReport{Schema: "v42-telegram-cidr-audit-v1", Status: "DRIFT", GeneratedAt: now.UTC().Format(time.RFC3339), OfficialURL: "https://core.telegram.org/resources/cidr.txt", UpstreamCount: len(cidrs), UpstreamCIDRs: cidrs, Advisory: true}
}

func setupAdmissionFixtureRepo(t *testing.T, differentHeaders ...bool) (repoDir, bareDir, dataDir, companyTXT, baseSHA string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "remote.git")
	repoDir = filepath.Join(root, "work")

	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run(bareDir, "init", "--bare", "--initial-branch=main")
	run(repoDir, "init", "--initial-branch=main")

	dataDir = filepath.Join(repoDir, ".github", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	companyContent := "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64496\tExisting\tExisting Corp\thttps://stat.ripe.net/AS64496\n"
	policyContent := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64496\tCORE_CORPORATE\tExisting\tDedicated corporate/first-party origin\n"
	overlayContent := "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64497\tOverlaySvc\tRU\tOverlay test\t2026-12-01\thttps://stat.ripe.net/AS64497\t-\n"
	guardContent := "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.com\n"

	if err := os.WriteFile(filepath.Join(dataDir, companyPlanFile), []byte(companyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	companyTXT = filepath.Join(repoDir, companyTXTPlanFile)
	companyTXTContent := companyContent
	if len(differentHeaders) > 0 && differentHeaders[0] {
		companyTXTContent = "# Curated Russian-company origin ASN allowlist.\n# Format: ASN<TAB>GROUP<TAB>ENTITY<TAB>EVIDENCE\n" + strings.TrimPrefix(companyContent, "# ASN\tGROUP\tENTITY\tEVIDENCE\n")
	}
	if err := os.WriteFile(companyTXT, []byte(companyTXTContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, policyPlanFile), []byte(policyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, overlayPlanFile), []byte(overlayContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte(guardContent), 0o644); err != nil {
		t.Fatal(err)
	}

	run(repoDir, "add", ".")
	run(repoDir, "commit", "-m", "initial")
	baseSHA = run(repoDir, "rev-parse", "HEAD")
	run(repoDir, "remote", "add", "origin", bareDir)
	run(repoDir, "push", "-u", "origin", "main")
	return repoDir, bareDir, dataDir, companyTXT, baseSHA
}

func makeAdmissionStateCandidate(asn uint32, stamp time.Time, org, group, class string, v4, v6 []string, uncoveredV4 uint64) map[string]any {
	c := planningCandidate(asn, stamp, org, v4, v6)
	c["proposed_group"] = group
	c["recommended_class"] = class
	c["false_direct_risk"] = "LOW"
	c["lifecycle_status"] = "AUTO_APPROVED"
	c["coverage"] = map[string]any{"coverage_status": "EXACT", "uncovered_v4_ips": uncoveredV4, "uncovered_v6_ips": "0", "announced_v4_ips": uncoveredV4}
	return c
}
