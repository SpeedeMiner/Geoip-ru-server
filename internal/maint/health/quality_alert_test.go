package health

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func qualityDoc(s string) map[string]any {
	if s == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		panic(err)
	}
	return m
}

func TestBlockedAuthorizationQualityFinding(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	write := func(value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]any{
		"admission_batches": map[string]any{"admit-1": map[string]any{"batch_id": "admit-1", "asns": []any{64501, 64502}, "status": "BLOCKED_AUTHORIZATION", "reason": "token_expired"}},
		"candidates":        map[string]any{"64503": map[string]any{"lifecycle_status": "BLOCKED_AUTHORIZATION", "reason": "token_invalid"}},
	})
	findings, err := blockedAuthorizationFinding(path, "research", false)
	if err != nil || len(findings) != 1 || findings[0].Category != "Automation Auth" || !strings.Contains(findings[0].Detail, "batch_id=admit-1 count=2 reason=token_expired") || !strings.Contains(findings[0].Detail, "candidate=64503 count=1 reason=token_invalid") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	write(map[string]any{"admission_batches": map[string]any{"admit-1": map[string]any{"status": "PR_CREATED"}}})
	findings, err = blockedAuthorizationFinding(path, "research", false)
	if err != nil || len(findings) != 0 {
		t.Fatalf("cleared findings=%+v err=%v", findings, err)
	}
	findings, err = blockedAuthorizationFinding(filepath.Join(dir, "absent.json"), "maintenance", true)
	if err != nil || len(findings) != 0 {
		t.Fatalf("optional missing findings=%+v err=%v", findings, err)
	}
}

func TestPositiveDiscoveryQualityAlerts(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join("..", "..", "..", ".github", "data")
	path := filepath.Join(dir, "known-shadow.json")
	write := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	shadow := func(rows ...map[string]any) map[string]any {
		return map[string]any{"mode": "advisory/shadow", "automatic_admission": false, "production_registry_mutation": false, "review_queue": append([]map[string]any{}, rows...)}
	}
	row := func(asn uint32, v4, v6 string, prefixes ...string) map[string]any {
		return map[string]any{"asn": asn, "known_asn": true, "global_guard": false, "status": "REVIEW_NET_NEW", "sources": []string{"ipverse", "ris"}, "net_new_v4_ips": json.Number(v4), "net_new_v6_ips": v6, "net_new_cidrs": prefixes}
	}
	opts := QualityAlertOptions{DryRun: true, DataDir: dataDir, PositiveDiscoveryPath: path}
	check := func(want string, count int) QualityAlertResult {
		t.Helper()
		r, err := RunQualityAlert(opts)
		if err != nil || r.Status != want || len(r.Findings) != count {
			t.Fatalf("status=%s findings=%+v warnings=%v err=%v", r.Status, r.Findings, r.Warnings, err)
		}
		return r
	}
	write("known-shadow.json", shadow())
	check("CLEAN", 0)
	write("known-shadow.json", map[string]any{"status": "CLEAN"})
	check("CLEAN", 0)
	zero := row(13238, "0", "0", "192.0.2.0/24")
	guard := row(13335, "256", "0", "192.0.2.0/24")
	guard["global_guard"] = true
	unknown := row(4294967290, "256", "0", "192.0.2.0/24")
	unknown["known_asn"] = false
	excluded := row(59692, "256", "0", "31.57.152.0/24")
	write("known-shadow.json", shadow(zero, guard, unknown, excluded))
	check("CLEAN", 0)
	gap := row(13238, "256", "79228162514264337593543950336", "192.0.2.0/24", "2001:db8::/32")
	partial := row(59692, "512", "0", "31.57.152.0/23")
	write("known-shadow.json", shadow(gap, partial))
	r := check("ALERT", 2)
	if r.Findings[0].Category != "Positive Discovery Gap" || !strings.Contains(r.Findings[0].Detail, "IPv6=79228162514264337593543950336") ||
		!strings.Contains(r.Findings[1].Detail, "AS59692 IPv4=256 IPv6=0") || !strings.Contains(r.Findings[1].Detail, "31.57.153.0/24") {
		t.Fatalf("unexpected gaps: %+v", r.Findings)
	}
	priority := row(25106, "256", "0", "192.0.2.0/24")
	priority["known_asn"] = false
	write("known-shadow.json", shadow(priority))
	if r = check("ALERT", 1); !strings.Contains(r.Findings[0].Detail, "AS25106") {
		t.Fatalf("priority gap: %+v", r.Findings)
	}
	// Prefix-only operator reviews do not make an ASN a whole-ASN monitor target.
	operatorSeed := row(3327, "256", "0", "192.0.2.0/24")
	write("known-shadow.json", shadow(operatorSeed))
	check("CLEAN", 0)
	// Company ASNs, service overlays and priority ASNs remain monitored.
	for _, asn := range []uint32{13238, 200449, 25106} {
		monitored := row(asn, "256", "0", "192.0.2.0/24")
		if asn == 25106 {
			monitored["known_asn"] = false
		}
		write("known-shadow.json", shadow(monitored))
		if r = check("ALERT", 1); !strings.Contains(r.Findings[0].Detail, fmt.Sprintf("AS%d ", asn)) {
			t.Fatalf("monitored ASN %d gap: %+v", asn, r.Findings)
		}
	}
	// Bound the issue body and keep its hash stable when the input order changes.
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	var rows []map[string]any
	for _, target := range targets {
		if !guards[target.asn] && !seen[target.asn] && len(target.excluded) == 0 {
			seen[target.asn] = true
			rows = append(rows, row(target.asn, "256", "0", "192.0.2.0/24"))
		}
		if len(rows) == 20 {
			break
		}
	}
	if len(rows) != 20 {
		t.Fatal("insufficient known ASN fixtures")
	}
	write("known-shadow.json", shadow(rows...))
	first := check("ALERT", 15)
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	write("known-shadow.json", shadow(rows...))
	if second := check("ALERT", 15); first.StateHash != second.StateHash {
		t.Fatal("discovery findings depend on input order")
	}
	// A missing or corrupt optional report must leave the main audit usable.
	opts.DNSBGPPath = write("dns.json", qualityDoc(`{"status":"REVIEW_REQUIRED","findings":[{"domain":"example.org","family":"ipv4","outcome":"FN"}]}`))
	opts.PositiveDiscoveryPath = filepath.Join(dir, "missing.json")
	if r = check("ALERT", 1); r.Findings[0].Category != "DNS/BGP" {
		t.Fatal(r.Findings)
	}
	if err := os.WriteFile(path, []byte("invalid JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	opts.PositiveDiscoveryPath = path
	if r = check("ALERT", 1); len(r.Warnings) != 1 || r.Findings[0].Category != "DNS/BGP" {
		t.Fatalf("corrupt optional report: %+v", r)
	}
}

func TestQualityAlertCleanWithNoIssuesAndUnavailableRUBlocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "review.json")
	if err := os.WriteFile(path, []byte(`{"counts":{"OVERDUE":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := RunQualityAlert(QualityAlertOptions{
		DryRun: true, ReviewSchedulePath: path,
		RUBlockedFPPath: filepath.Join(t.TempDir(), "missing-ru-blocked.json"),
	})
	if err != nil || result.Status != "CLEAN" || result.Action != "NOOP" {
		t.Fatalf("clean empty issue list: result=%+v err=%v", result, err)
	}
}

func TestQualityAlertClosesAllDuplicateIssues(t *testing.T) {
	var closed []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues") {
			json.NewEncoder(w).Encode([]map[string]any{
				{"number": 2, "title": "Quality Audit Alert: Review Schedule", "body": "overdue"},
				{"number": 3, "title": "Quality Audit Alert: Review Schedule", "body": "overdue"},
			})
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments") {
			w.WriteHeader(http.StatusCreated)
			return
		}
		if r.Method == http.MethodPatch {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode patch: %v", err)
			}
			if body["state"] == "closed" {
				parts := strings.Split(r.URL.Path, "/")
				n, _ := strconv.Atoi(parts[len(parts)-1])
				closed = append(closed, n)
			}
			return
		}
		t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	report := filepath.Join(t.TempDir(), "review.json")
	if err := os.WriteFile(report, []byte(`{"counts":{"OVERDUE":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := RunQualityAlert(QualityAlertOptions{Repo: "owner/repo", ReviewSchedulePath: report, APIBaseURL: server.URL})
	if err != nil || result.Action != "CLOSE" {
		t.Fatalf("close duplicates: result=%+v err=%v", result, err)
	}
	if len(closed) != 2 || closed[0] != 2 || closed[1] != 3 {
		t.Fatalf("closed issues = %v, want [2 3]", closed)
	}
}

func TestExpiringAcknowledgementsAreAdvisory(t *testing.T) {
	root := t.TempDir()
	auditDir := filepath.Join(root, "audits")
	if err := os.MkdirAll(auditDir, 0700); err != nil {
		t.Fatal(err)
	}
	rpki := "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n192.0.2.0/24\t64500\t64501\treviewed\t2027-01-10\n"
	ru := "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nexample.ru\t192.0.3.0/24\t64502\treviewed\t2027-01-15\n"
	for name, value := range map[string]string{"rpki-invalid-acknowledgements.tsv": rpki, "ru-blocked-fp-acknowledgements.tsv": ru} {
		if err := os.WriteFile(filepath.Join(auditDir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := qualityExpiringAcknowledgements(filepath.Join(root, "data"), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), 14)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	for _, finding := range findings {
		if finding.Category != "EXPIRING_ACKNOWLEDGEMENT" {
			t.Fatal(finding)
		}
	}
	gotRPki, err := os.ReadFile(filepath.Join(auditDir, "rpki-invalid-acknowledgements.tsv"))
	if err != nil || string(gotRPki) != rpki {
		t.Fatalf("RPKI acknowledgement changed: %v", err)
	}
	gotRU, err := os.ReadFile(filepath.Join(auditDir, "ru-blocked-fp-acknowledgements.tsv"))
	if err != nil || string(gotRU) != ru {
		t.Fatalf("RU-BLOCKED acknowledgement changed: %v", err)
	}
}

func TestQualityRKNReviewRequiresValidSnapshot(t *testing.T) {
	report := qualityDoc(`{"rkn_freshness":{"snapshot_checked":true,"unblocked_candidates":["192.0.2.0/24"]}}`)
	findings := qualityRKNReviewFindings(report)
	if len(findings) != 1 || findings[0].Category != "RKN review" {
		t.Fatalf("findings=%+v", findings)
	}
	report = qualityDoc(`{"rkn_freshness":{"snapshot_checked":false,"unblocked_candidates":["192.0.2.0/24"]}}`)
	if got := qualityRKNReviewFindings(report); len(got) != 0 {
		t.Fatalf("unverified snapshot alerted: %+v", got)
	}
	report = qualityDoc(`{"rkn_freshness":{"snapshot_checked":true,"unblocked_candidates":["not-a-prefix"]}}`)
	if got := qualityRKNReviewFindings(report); len(got) != 0 {
		t.Fatalf("invalid candidate alerted: %+v", got)
	}
}

func TestQualityReviewAfterManualReviewAlertResolves(t *testing.T) {
	manual := qualityDoc(`{"entries":[{"file":"v41-reviewed-operator-prefixes.tsv","row":4,"status":"NEEDS_MANUAL_REVIEW","reason":"origin changed"}]}`)
	findings := qualityReviewAfterManualFindings(manual)
	if len(findings) != 1 || findings[0].Category != "Review-after manual review" || !strings.Contains(findings[0].Detail, "row 4: origin changed") {
		t.Fatalf("manual review findings=%+v", findings)
	}
	clean := qualityDoc(`{"entries":[{"file":"v41-reviewed-operator-prefixes.tsv","row":4,"status":"RENEWABLE"}]}`)
	if got := qualityReviewAfterManualFindings(clean); len(got) != 0 {
		t.Fatalf("resolved manual review still alerts: %+v", got)
	}
	if got := qualityReviewAfterManualFindings(qualityDoc(`{"entries":[]}`)); len(got) != 0 {
		t.Fatalf("empty report alerts: %+v", got)
	}
}

func TestQualityPolicyLiteralQuotes(t *testing.T) {
	dir := t.TempDir()
	data := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\r\n" +
		"AS58229\tCORE_CORPORATE\tScoring JSC \\\"Skoring Bureau\tDedicated\r\n" +
		"AS64512\tSHARED_INFRA\t\"Quoted name\"\tShared\r\n"
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_company_asn_policy.tsv"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := qualityPolicy(dir)
	if err != nil || policy[58229] != "CORE_CORPORATE" || policy[64512] != "SHARED_INFRA" {
		t.Fatalf("policy=%v err=%v", policy, err)
	}
}

func TestQualityPolicyRepositoryData(t *testing.T) {
	policy, err := qualityPolicy(filepath.Join("..", "..", "..", ".github", "data"))
	if err != nil || len(policy) == 0 {
		t.Fatalf("policy entries=%d err=%v", len(policy), err)
	}
}

func TestQualityEvaluation(t *testing.T) {
	baseline := qualityDoc(`{"ipv4":{"invalid_ratio":0.005},"ipv6":{"invalid_ratio":0.012},"invalid_findings":[{"origin_asn":64512,"status":"INVALID_ASN"}]}`)
	policy := map[uint32]string{64512: "SHARED_INFRA", 64513: "CORE_CORPORATE", 64514: "LOCAL_CLOUD"}
	clean := EvaluateQualityAlerts(qualityDoc(`{"status":"PARTIAL_SOURCE_UNAVAILABLE","findings":[]}`), baseline, nil, nil, policy, nil, nil, nil)
	if clean.Status != "CLEAN" {
		t.Fatal(clean)
	}
	cases := []struct{ dns, rpki, op, review string }{
		{dns: `{"status":"REVIEW_REQUIRED","findings":[{"domain":"example.org","family":"ipv4","outcome":"FN"}]}`},
		{rpki: `{"ipv4":{"invalid_ratio":0.021}}`},
		{rpki: `{"ipv6":{"invalid_ratio":0.031}}`},
		{rpki: `{"invalid_findings":[{"prefix":"192.0.2.0/24","origin_asn":64513,"status":"INVALID_ASN"}]}`},
		{rpki: `{"invalid_findings":[{"prefix":"192.0.2.0/24","origin_asn":64514,"status":"INVALID_ASN"}]}`},
		{op: `{"findings":[{"kind":"ORIGIN_CHANGED","prefix":"192.0.2.0/24"}]}`},
		{review: `{"counts":{"OVERDUE":1}}`},
	}
	for _, c := range cases {
		r := EvaluateQualityAlerts(qualityDoc(c.dns), qualityDoc(c.rpki), qualityDoc(c.op), qualityDoc(c.review), policy, nil, nil, nil)
		if r.Status != "ALERT" || !strings.Contains(r.Body, "quality-audit-state-hash:"+r.StateHash) {
			t.Fatalf("%+v", r)
		}
	}
	a := qualityDoc(`{"status":"REVIEW_REQUIRED","findings":[{"domain":"b","outcome":"FP"},{"domain":"a","outcome":"FN"}]}`)
	b := qualityDoc(`{"status":"REVIEW_REQUIRED","findings":[{"domain":"a","outcome":"FN"},{"domain":"b","outcome":"FP"}]}`)
	if EvaluateQualityAlerts(a, nil, nil, nil, nil, nil, nil, nil).StateHash != EvaluateQualityAlerts(b, nil, nil, nil, nil, nil, nil, nil).StateHash {
		t.Fatal("unstable hash")
	}
}

func TestQualityRPKIAcknowledgements(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ack.tsv")
	valid := "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n" +
		"154.90.70.0/23\t47764\t17561\tReviewed LARUS ROA mismatch\t2027-06-26\n" +
		"192.0.2.0/24\t64513\t64512\tExpired review\t2020-01-01\n"
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	acks, err := readRPKIAcknowledgements(path, mustDate("2026-12-26"))
	if err != nil || len(acks) != 1 {
		t.Fatalf("acks=%+v err=%v", acks, err)
	}
	rpki := qualityDoc(`{"ipv4":{"invalid_ratio":0.005},"invalid_findings":[{"prefix":"154.90.70.0/24","origin_asn":47764,"roa_asns":[17561],"status":"INVALID_ASN"},{"prefix":"154.90.71.0/24","origin_asn":47764,"roa_asns":[17561],"status":"INVALID_ASN"}]}`)
	policy := map[uint32]string{47764: "CORE_CORPORATE"}
	r := evaluateQualityAlerts(nil, rpki, nil, nil, policy, nil, nil, nil, acks)
	if r.Status != "CLEAN" || len(r.Findings) != 0 || len(r.AcknowledgedInvalid) != 2 || r.AcknowledgedInvalid[0].ROAASN != 17561 || r.AcknowledgedInvalid[1].ROAASN != 17561 {
		t.Fatalf("acknowledged result: %+v", r)
	}
	changedROA := qualityDoc(`{"ipv4":{"invalid_ratio":0.005},"invalid_findings":[{"prefix":"154.90.70.0/24","origin_asn":47764,"roa_asns":[17562],"status":"INVALID_ASN"}]}`)
	r = evaluateQualityAlerts(nil, changedROA, nil, nil, policy, nil, nil, nil, acks)
	if r.Status != "ALERT" || len(r.AcknowledgedInvalid) != 0 {
		t.Fatalf("changed ROA was not re-alerted: %+v", r)
	}
	wrongPrefix := qualityDoc(`{"ipv4":{"invalid_ratio":0.005},"invalid_findings":[{"prefix":"154.90.72.0/24","origin_asn":47764,"roa_asns":[17561],"status":"INVALID_ASN"}]}`)
	r = evaluateQualityAlerts(nil, wrongPrefix, nil, nil, policy, nil, nil, nil, acks)
	if r.Status != "ALERT" {
		t.Fatalf("unlisted prefix was suppressed: %+v", r)
	}
	for _, malformed := range []string{
		"PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n154.90.70.1/23\t47764\t17561\treason\t2027-06-26\n",
		"PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n154.90.70.0/23\t47764\t17561\treason\t2027-02-30\n",
	} {
		if err := os.WriteFile(path, []byte(malformed), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readRPKIAcknowledgements(path, mustDate("2026-12-26")); err == nil {
			t.Fatal("accepted malformed acknowledgement")
		}
	}
}

func TestQualityRUBlockedFPAcknowledgements(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ru-blocked.tsv")
	header := "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\n"
	row := "vmeste76.ru\t185.189.15.0/24\t204997\tReviewed shared hosting subnet\t2027-06-29\n"
	if err := os.WriteFile(path, []byte(header+row), 0600); err != nil {
		t.Fatal(err)
	}
	acks, err := readRUBlockedFPAcknowledgements(path, mustDate("2026-12-29"))
	if err != nil || len(acks) != 1 {
		t.Fatalf("acks=%+v err=%v", acks, err)
	}
	makeReport := func(domain, ip string, asn int64) map[string]any {
		prefix := "185.189.15.0/24"
		if strings.HasPrefix(ip, "185.189.16.") {
			prefix = "185.189.16.0/24"
		}
		return map[string]any{"schema": ruBlockedSchema, "status": "REVIEW_REQUIRED", "advisory_only": true,
			"foreign_leaks": []any{map[string]any{"domain": domain, "ip": ip, "origin_asn": asn, "prefix_in_dat": prefix}}}
	}
	r := evaluateQualityAlertsWithRUBlockedAcknowledgements(nil, nil, nil, nil, nil, nil, nil,
		makeReport("vmeste76.ru", "185.189.15.13", 204997), nil, acks)
	if r.Status != "CLEAN" || len(r.Findings) != 0 || len(r.AcknowledgedRUBlockedFP) != 1 || r.AcknowledgedRUBlockedFP[0].Domain != "vmeste76.ru" {
		t.Fatalf("active acknowledgement did not suppress exact finding: %+v", r)
	}
	for name, report := range map[string]map[string]any{
		"wrong domain":   makeReport("other.ru", "185.189.15.13", 204997),
		"wrong ASN":      makeReport("vmeste76.ru", "185.189.15.13", 204998),
		"outside prefix": makeReport("vmeste76.ru", "185.189.16.13", 204997),
	} {
		result := evaluateQualityAlertsWithRUBlockedAcknowledgements(nil, nil, nil, nil, nil, nil, nil, report, nil, acks)
		if result.Status != "ALERT" || len(result.AcknowledgedRUBlockedFP) != 0 {
			t.Errorf("%s was suppressed: %+v", name, result)
		}
	}
	expired, err := readRUBlockedFPAcknowledgements(path, mustDate("2027-06-30"))
	if err != nil || len(expired) != 0 {
		t.Fatalf("expired acknowledgement active: %+v err=%v", expired, err)
	}
	result := evaluateQualityAlertsWithRUBlockedAcknowledgements(nil, nil, nil, nil, nil, nil, nil,
		makeReport("vmeste76.ru", "185.189.15.13", 204997), nil, expired)
	if result.Status != "ALERT" || len(result.AcknowledgedRUBlockedFP) != 0 {
		t.Fatalf("expired acknowledgement suppressed finding: %+v", result)
	}
	for _, malformed := range []string{
		"DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nvmeste76.ru\t185.189.15.1/24\t204997\treason\t2027-06-29\n",
		"DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nvmeste76.ru\t185.189.15.0/24\t0\treason\t2027-06-29\n",
		"DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nvmeste76.ru\t185.189.15.0/24\t204997\t  \t2027-06-29\n",
		"DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nvmeste76.ru\t185.189.15.0/24\t204997\treason\t2027-02-30\n",
		header + row + row,
	} {
		if err := os.WriteFile(path, []byte(malformed), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readRUBlockedFPAcknowledgements(path, mustDate("2026-12-29")); err == nil {
			t.Errorf("accepted malformed acknowledgement: %q", malformed)
		}
	}
}

func mustDate(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }

func TestQualityRUBlockedForeignLeaks(t *testing.T) {
	makeReport := func(status string, leaks []any) map[string]any {
		return map[string]any{"schema": ruBlockedSchema, "status": status, "advisory_only": true,
			"foreign_leaks": leaks, "observations": []any{map[string]any{"classification": "EXPECTED_DOMAIN_POLICY", "domain": "local.example"}}}
	}
	clean := EvaluateQualityAlerts(nil, nil, nil, nil, nil, nil, nil, makeReport("PASS", []any{}))
	if clean.Status != "CLEAN" {
		t.Fatalf("expected policy alerted: %+v", clean)
	}
	var leaks []any
	for i := range 25 {
		leaks = append(leaks, map[string]any{"domain": fmt.Sprintf("d%d.example", i), "ip": "192.0.2.1", "origin_asn": 13335, "prefix_in_dat": "192.0.2.0/24"})
	}
	r := EvaluateQualityAlerts(nil, nil, nil, qualityDoc(`{"counts":{"OVERDUE":1}}`), nil, nil, nil, makeReport("REVIEW_REQUIRED", leaks))
	count := 0
	for _, finding := range r.Findings {
		if finding.Category == "RU-BLOCKED Foreign IP Leak" {
			count++
		}
	}
	if r.Status != "ALERT" || count != 20 || len(r.Findings) != 21 {
		t.Fatalf("unexpected findings: %+v", r.Findings)
	}
	invalid := makeReport("REVIEW_REQUIRED", []any{map[string]any{"domain": "bad.example", "ip": "198.51.100.1", "origin_asn": 13335, "prefix_in_dat": "192.0.2.0/24"}})
	if r := EvaluateQualityAlerts(nil, nil, nil, nil, nil, nil, nil, invalid); r.Status != "CLEAN" {
		t.Fatalf("invalid leak alerted: %+v", r)
	}
}

func TestQualityIssueLifecycle(t *testing.T) {
	var issue map[string]any
	var comments []map[string]any
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		var body map[string]any
		if r.Method != "GET" {
			writes++
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		switch {
		case r.Method == "GET" && strings.HasSuffix(path, "/issues"):
			list := []map[string]any{}
			if issue != nil {
				list = append(list, issue)
			}
			json.NewEncoder(w).Encode(list)
		case r.Method == "GET" && strings.HasSuffix(path, "/comments"):
			json.NewEncoder(w).Encode(comments)
		case strings.HasSuffix(path, "/labels"):
			w.WriteHeader(422)
		case r.Method == "POST" && strings.HasSuffix(path, "/issues"):
			issue = map[string]any{"number": 1, "body": body["body"]}
			json.NewEncoder(w).Encode(issue)
		case r.Method == "POST" && strings.HasSuffix(path, "/comments"):
			comments = append(comments, body)
			w.WriteHeader(201)
		case r.Method == "PATCH":
			if body["state"] == "closed" {
				issue = nil
			} else if issue != nil {
				for key, value := range body {
					issue[key] = value
				}
			}
			w.WriteHeader(200)
		default:
			t.Errorf("unexpected %s %s", r.Method, path)
			w.WriteHeader(500)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "review.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := QualityAlertOptions{Repo: "owner/repo", ReviewSchedulePath: path, APIBaseURL: server.URL}
	run := func(action string) {
		t.Helper()
		r, err := RunQualityAlert(opts)
		if err != nil || r.Action != action {
			t.Fatalf("want %s got %+v %v", action, r, err)
		}
	}
	write(`{"counts":{"OVERDUE":0}}`)
	run("NOOP")
	write(`{"counts":{"OVERDUE":1}}`)
	run("CREATE")
	run("NOOP")
	opts.DryRun = true
	before := writes
	run("NOOP")
	if writes != before {
		t.Fatal("dry-run wrote")
	}
	opts.DryRun = false
	write(`{"counts":{"OVERDUE":2}}`)
	run("COMMENT")
	run("NOOP")
	write(`{"counts":{"OVERDUE":0}}`)
	opts.RUBlockedFPPath = filepath.Join(t.TempDir(), "missing.json")
	run("CLOSE")
	if issue != nil {
		t.Fatal("unavailable RU-BLOCKED audit did not close an unrelated issue")
	}
	opts.RUBlockedFPPath = ""
	issue = map[string]any{"number": 1, "title": "Quality Audit Alert: Review Schedule", "body": "- **Review Schedule** — overdue"}
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, tc := range []struct {
		name string
		set  func(*QualityAlertOptions)
	}{
		{"dns", func(o *QualityAlertOptions) { o.DNSBGPPath = missing }},
		{"rpki", func(o *QualityAlertOptions) { o.RPKIPath = missing }},
		{"operator", func(o *QualityAlertOptions) { o.OperatorOriginPath = missing }},
		{"review", func(o *QualityAlertOptions) { o.ReviewSchedulePath = missing }},
		{"telegram", func(o *QualityAlertOptions) { o.TelegramCIDRPath = missing }},
		{"cdn", func(o *QualityAlertOptions) { o.CDNLeakPath = missing }},
		{"positive", func(o *QualityAlertOptions) { o.PositiveDiscoveryPath = missing }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testOpts := opts
			tc.set(&testOpts)
			before := writes
			r, err := RunQualityAlert(testOpts)
			if err != nil || r.Action != "NOOP" || len(r.Warnings) == 0 || issue == nil || writes != before {
				t.Fatalf("incomplete audit: %+v err=%v writes=%d", r, err, writes-before)
			}
		})
	}
	corrupt := filepath.Join(t.TempDir(), "v42-known-shadow.json")
	if err := os.WriteFile(corrupt, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	opts.PositiveDiscoveryPath = corrupt
	run("NOOP")
	opts.PositiveDiscoveryPath = ""
	run("CLOSE")
	run("NOOP")
	if len(comments) != 3 {
		t.Fatal(comments)
	}
}

func TestQualityIssueClosesRPKIWhenUnrelatedRUBlockedAuditUnavailable(t *testing.T) {
	dir := t.TempDir()
	rpkiPath := filepath.Join(dir, "rpki.json")
	ackPath := filepath.Join(dir, "acks.tsv")
	if err := os.WriteFile(rpkiPath, []byte(`{"ipv4":{"invalid_ratio":0.005},"invalid_findings":[{"prefix":"154.90.70.0/24","origin_asn":47764,"roa_asns":[17561],"status":"INVALID_ASN"},{"prefix":"154.90.71.0/24","origin_asn":47764,"roa_asns":[17561],"status":"INVALID_ASN"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ackPath, []byte("PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n154.90.70.0/23\t47764\t17561\tReviewed ROA mismatch\t2027-06-26\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		issueTitle string
		issueBody  string
		wantAction string
	}{
		{name: "Issue 280 RPKI findings are acknowledged by covering slash 23", issueTitle: "Quality Audit Alert: RPKI", issueBody: "## Quality audit: ALERT\n\n- **RPKI** — 154.90.70.0/24 AS47764\n- **RPKI** — 154.90.71.0/24 AS47764\n", wantAction: "CLOSE"},
		{name: "RU-BLOCKED issue remains open until its audit is available", issueTitle: "Quality Audit Alert: RU-BLOCKED Foreign IP Leak", issueBody: "- **RU-BLOCKED Foreign IP Leak** — example.ru\n", wantAction: "NOOP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closed := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues"):
					_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 280, "title": tc.issueTitle, "body": tc.issueBody}})
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/comments"):
					_ = json.NewEncoder(w).Encode([]map[string]any{})
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
					w.WriteHeader(http.StatusCreated)
				case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/280"):
					closed = true
					w.WriteHeader(http.StatusOK)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer server.Close()
			opts := QualityAlertOptions{
				Repo: "owner/repo", APIBaseURL: server.URL, DataDir: filepath.Join("..", "..", "..", ".github", "data"),
				RPKIPath: rpkiPath, RPKIAcknowledgementsPath: ackPath,
				RUBlockedFPPath: filepath.Join(dir, "missing-ru-blocked.json"),
			}
			result, err := RunQualityAlert(opts)
			if err != nil || result.Status != "CLEAN" || result.Action != tc.wantAction {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if closed != (tc.wantAction == "CLOSE") {
				t.Fatalf("closed=%t action=%s", closed, result.Action)
			}
		})
	}
}

func TestCDNQualityAlerts(t *testing.T) {
	for _, status := range []string{"LEAK_DETECTED", "PASS", "PARTIAL_SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE"} {
		t.Run(status, func(t *testing.T) {
			doc := qualityDoc(`{"providers":[{"name":"aws","overlap_count":2,"overlap_cidrs":["192.0.2.0/24"]},{"name":"other","overlap_count":0}]}`)
			doc["status"] = status
			report := EvaluateQualityAlerts(nil, nil, nil, nil, nil, nil, doc, nil)
			if status == "LEAK_DETECTED" {
				if report.Status != "ALERT" || len(report.Findings) != 1 || report.Findings[0].Category != "CDN leak" || !strings.Contains(report.Findings[0].Detail, "aws overlap_count=2") || !strings.Contains(report.Findings[0].Detail, "192.0.2.0/24") {
					t.Fatalf("%+v", report)
				}
			} else if report.Status != "CLEAN" {
				t.Fatalf("%+v", report)
			}
		})
	}
}

func TestGeofeedQualityAlerts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("v41-regional-admission-exclusions.tsv", "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n192.0.2.0/25\tRU\tNL\tAS64512\t2026-12-22\n192.0.2.128/25\tRU\tNL\tAS64512\t2026-12-22\n")
	state := func(prefix string) string {
		return write("state.json", `{"candidates":{"64512":{"research_evidence":{"registration_country":"RU","geofeed_foreign_prefixes":[{"prefix":"`+prefix+`","country":"NL"}]}}}}`)
	}
	opts := QualityAlertOptions{DryRun: true, DataDir: dir, ResearchStatePath: state("198.51.100.0/24")}
	r, err := RunQualityAlert(opts)
	if err != nil || r.Status != "ALERT" || len(r.Findings) != 1 || r.Findings[0].Category != "Geofeed Foreign Prefix" || r.Findings[0].Detail != "198.51.100.0/24\tRU\tNL\tAS64512" {
		t.Fatalf("new prefix: %+v %v", r, err)
	}
	opts.ResearchStatePath = state("192.0.2.0/24")
	r, err = RunQualityAlert(opts)
	if err != nil || r.Status != "CLEAN" || len(r.Findings) != 0 {
		t.Fatalf("covered prefix: %+v %v", r, err)
	}
	opts.ResearchStatePath = filepath.Join(dir, "missing.json")
	if _, err := RunQualityAlert(opts); err == nil {
		t.Fatal("missing state must not close alerts")
	}
}

func TestIXPQualityAlertsAndRegistryReconciliation(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv", "v41-global-infrastructure-asns.tsv", "v42-verified-service-overlay.tsv", "v41-regional-admission-exclusions.tsv"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "data", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	state := map[string]any{"candidates": map[string]any{
		"4294967290": map[string]any{"lifecycle_status": "MANUAL_REVIEW", "organization": "Example Service", "registration_country": "NL", "evidence_sources": []string{"peeringdb:ixp:MSK-IX"}, "active_ipv4_prefixes": []string{"192.0.2.0/24"}, "active_ipv6_prefixes": []string{"2001:db8::/48"}},
		"4294967289": map[string]any{"lifecycle_status": "REJECTED_POLICY", "registration_country": "NL", "evidence_sources": []string{"peeringdb:ixp:BY-IX"}, "active_ipv4_prefixes": []string{"192.0.2.0/24"}},
	}}
	statePath := filepath.Join(dir, "state.json")
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	opts := QualityAlertOptions{DryRun: true, DataDir: dir, ResearchStatePath: statePath}
	r, err := RunQualityAlert(opts)
	if err != nil || r.Status != "ALERT" || len(r.Findings) != 1 || r.Findings[0].Category != "IXP Overlay Candidate" || !strings.Contains(r.Findings[0].Detail, "AS4294967290 — Example Service (registration_country=NL, IXP=MSK-IX, IPv4=1, IPv6=1)") {
		t.Fatalf("alert: %+v %v", r, err)
	}
	overlay := filepath.Join(dir, "v42-verified-service-overlay.tsv")
	raw, err = os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte("\nAS4294967290\tExample Service\tNL\tReviewed\t2026-12-22\thttps://example.net\t-\n")...)
	if err := os.WriteFile(overlay, raw, 0600); err != nil {
		t.Fatal(err)
	}
	r, err = RunQualityAlert(opts)
	if err != nil || r.Status != "CLEAN" || len(r.Findings) != 0 {
		t.Fatalf("reviewed overlay: %+v %v", r, err)
	}
}
