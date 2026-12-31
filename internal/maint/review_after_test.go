package maint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func writeReviewAfterFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"v41-reviewed-operator-prefixes.tsv": "country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\nRU\t192.0.2.0/24\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/192.0.2.0/24\nBY\t192.0.8.0/24\tAS64503\t2026-11-13\t2027-02-12\thttps://rdap.db.ripe.net/ip/192.0.8.0/24\n",
		"v41-static-overrides.tsv":           "cidr\tasn\treason\tadded_date\treview_after\n192.0.3.0/24\tAS64501\tfixture\t2026-11-13\t2027-02-16\n",
		"v41-coverage-candidates.tsv":        "prefix\torigin_asn\tservice\tobserved_on\treview_after\tbgp_evidence\tregistration_evidence\n192.0.4.0/24\tAS64502\tExample\t2026-11-13\t2027-02-16\thttps://example.test/bgp\thttps://rdap.db.ripe.net/ip/192.0.4.0/24\n192.0.9.0/24\tAS64504\tExample2\t2026-11-13\t2027-02-16\thttps://example.test/bgp\thttps://rdap.db.ripe.net/ip/192.0.9.0/24\n",
		"v41-routing-fixtures.tsv":           "service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after\nfixture\t192.0.5.1\tDIRECT\tmanual\thttps://example.test\t2026-11-13\t2027-02-16\n",
		"v41-reviewed-rkn-ip-records.tsv":    "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n192.0.6.0/24\tDIRECT_IP_OR_SUBNET\t2026-11-13\thttps://example.test/1\n192.0.7.0/24\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.test/2\n",
		"v41-global-infrastructure-asns.tsv": "ASN\tPROVIDER\nAS64599\tFixture Global\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func reviewAfterFixtureFetcher(_ context.Context, endpoint string) ([]byte, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if strings.Contains(u.Path, "prefix-overview") {
		prefix := u.Query().Get("resource")
		asn := uint32(64500)
		if prefix == "192.0.3.0/24" {
			asn = 64599
		}
		if prefix == "192.0.8.0/24" {
			asn = 64503
		}
		if prefix == "192.0.9.0/24" {
			return nil, errors.New("fixture API failure")
		}
		if prefix == "192.0.4.0/24" {
			asn = 64502
		}
		return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"resource": prefix, "asns": []any{map[string]any{"asn": asn}}}})
	}
	country := "RU"
	return json.Marshal(map[string]any{"startAddress": "192.0.0.0", "endAddress": "192.0.255.255", "handle": "TEST-REG", "name": "Example", "country": country})
}

func TestRunReviewAfterVerificationDryRunAndRKN(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	before, err := os.ReadFile(filepath.Join(dir, "v41-reviewed-operator-prefixes.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 60, ExtendDays: 90, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	if report.Renewable != 3 || report.NeedsManualReview != 3 {
		t.Fatalf("unexpected status counts: %+v", report)
	}
	after, err := os.ReadFile(filepath.Join(dir, "v41-reviewed-operator-prefixes.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("dry-run modified the registry")
	}
	if report.RKN.Rows != 2 || report.RKN.MinCheckedOn != "2026-11-13" || report.RKN.MaxCheckedOn != "2026-12-01" || report.RKN.OlderThan45Days != 1 {
		t.Fatalf("unexpected RKN freshness: %+v", report.RKN)
	}
	for _, entry := range report.Entries {
		if entry.File == "v41-static-overrides.tsv" && entry.Status == "NEEDS_MANUAL_REVIEW" && entry.Reason != "RIPEstat origin changed from AS64501 to AS64599" {
			t.Fatalf("origin-change reason is not specific: %+v", entry)
		}
	}
}

func TestReviewAfterCompareRKNSnapshot(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	for _, tc := range []struct {
		name, snapshot string
		wantBlocked    int
		wantCandidates int
	}{
		{"all blocked", `{"2026-12-01":[{"ips":["192.0.6.99","192.0.7.5"]}]}`, 2, 0},
		{"one unblocked", `{"2026-12-01":[{"ips":["192.0.6.99"]}]}`, 1, 1},
		{"CIDR covers candidate", `{"2026-12-01":[{"ips":["192.0.6.128/25"]}]}`, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocked, candidates, err := reviewAfterCompareRKNSnapshot(filepath.Join(dir, "v41-reviewed-rkn-ip-records.tsv"), strings.NewReader(tc.snapshot))
			if err != nil {
				t.Fatal(err)
			}
			if blocked != tc.wantBlocked || len(candidates) != tc.wantCandidates || candidates == nil {
				t.Fatalf("blocked=%d candidates=%v", blocked, candidates)
			}
		})
	}
}

func TestReviewAfterSnapshotUnavailableIsNonFatal(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{
		DataDir: dir, WithinDays: 60, ExtendDays: 90, Fetcher: reviewAfterFixtureFetcher,
		VerifyRKNSnapshot:  true,
		RKNSnapshotFetcher: func(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("fixture network error") },
	})
	if err != nil {
		t.Fatalf("snapshot failure must not fail report: %v", err)
	}
	if report.RKN.SnapshotChecked || report.RKN.SnapshotError != "fixture network error" {
		t.Fatalf("unexpected snapshot state: %+v", report.RKN)
	}
}

func TestReviewAfterReportsExpiringAcknowledgementsReadOnly(t *testing.T) {
	dataDir := writeReviewAfterFixture(t)
	root := filepath.Dir(dataDir)
	if err := os.MkdirAll(filepath.Join(root, "audits"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"rpki-invalid-acknowledgements.tsv":  "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n192.0.2.0/24\t64500\t64501\treviewed\t2027-01-10\n",
		"ru-blocked-fp-acknowledgements.tsv": "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nexample.ru\t192.0.3.0/24\t64502\treviewed\t2027-01-30\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, "audits", name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dataDir, WithinDays: 60, ExtendDays: 90, AsOf: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ExpiringAcknowledgements) != 1 || report.ExpiringAcknowledgements[0].File != "rpki-invalid-acknowledgements.tsv" || report.ExpiringAcknowledgements[0].ExpiresOn != "2027-01-10" {
		t.Fatalf("expiry report: %+v", report.ExpiringAcknowledgements)
	}
	for name, want := range files {
		after, err := os.ReadFile(filepath.Join(root, "audits", name))
		if err != nil || string(after) != want {
			t.Fatalf("acknowledgement file %s changed: %v", name, err)
		}
	}
}

func TestReviewAfterSnapshotFetcherRejectsHTTP503(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	stream, err := reviewAfterSnapshotHTTPFetcher(server.Client())(context.Background(), server.URL)
	if err == nil || stream != nil {
		t.Fatalf("stream=%v error=%v", stream, err)
	}
}

func TestRunReviewAfterVerificationApplyRenewablesOnly(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 60, ExtendDays: 90, Apply: true, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	if report.Renewable != 3 || report.NeedsManualReview != 3 {
		t.Fatalf("unexpected status counts: %+v", report)
	}
	data, err := os.ReadFile(filepath.Join(dir, "v41-reviewed-operator-prefixes.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "2026-12-31\t2027-05-12") {
		t.Fatalf("operator row with matching origin not extended without RDAP: %s", data)
	}
	if !strings.Contains(string(data), "2026-12-31\t2027-05-13") {
		t.Fatal("operator row with non-RU RDAP country was not extended")
	}
	static, err := os.ReadFile(filepath.Join(dir, "v41-static-overrides.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(static), "2027-02-16") {
		t.Fatal("changed origin row was modified")
	}
	coverage, err := os.ReadFile(filepath.Join(dir, "v41-coverage-candidates.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(coverage), "2026-12-31\t2027-05-17") || !strings.Contains(string(coverage), "2027-02-16") {
		t.Fatal("coverage candidate same-origin renewal/API failure behavior is incorrect")
	}
}

func TestApplyReviewAfterReportUsesRecordedPlanAndRejectsStaleRows(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	reportPath := filepath.Join(t.TempDir(), "report.json")
	writeReport := func(old, next string) {
		t.Helper()
		report := ReviewAfterReport{Entries: []ReviewAfterEntry{{File: "v41-reviewed-operator-prefixes.tsv", Row: 2, ReviewAfter: old, ProposedReviewAfter: next, Status: "RENEWABLE"}}}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(reportPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeReport("2027-02-11", "2027-05-12")
	if _, err := ApplyReviewAfterReport(dir, reportPath); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "v41-reviewed-operator-prefixes.tsv"))
	if err != nil || !strings.Contains(string(data), "2026-11-13\t2027-05-12") {
		t.Fatalf("recorded date change not applied: %v\n%s", err, data)
	}
	writeReport("2027-02-11", "2027-06-01")
	if _, err := ApplyReviewAfterReport(dir, reportPath); err == nil || !strings.Contains(err.Error(), "stale or invalid") {
		t.Fatalf("stale report accepted: %v", err)
	}
}

func TestReviewAfterClosedPRCooldown(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	active, err := ReviewAfterClosedPRCooldown([]ClosedReviewAfterPR{{ClosedAt: now.Add(-23 * time.Hour).Format(time.RFC3339)}}, now)
	if err != nil || !active {
		t.Fatalf("recent unmerged PR cooldown active=%v err=%v", active, err)
	}
	active, err = ReviewAfterClosedPRCooldown([]ClosedReviewAfterPR{{ClosedAt: now.Add(-25 * time.Hour).Format(time.RFC3339)}}, now)
	if err != nil || active {
		t.Fatalf("expired cooldown active=%v err=%v", active, err)
	}
	active, err = ReviewAfterClosedPRCooldown([]ClosedReviewAfterPR{{ClosedAt: now.Add(-time.Hour).Format(time.RFC3339), MergedAt: now.Format(time.RFC3339)}}, now)
	if err != nil || active {
		t.Fatalf("merged PR activated cooldown=%v err=%v", active, err)
	}
}

func TestReviewAfterDateOnlyDiff(t *testing.T) {
	work := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", work}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	dataDir := filepath.Join(work, ".github", "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dataDir, "v41-static-overrides.tsv")
	baseline := "cidr\tasn\treason\tadded_date\treview_after\n192.0.2.0/24\tAS64500\tfixture\t2026-01-01\t2027-01-01\n"
	if err := os.WriteFile(path, []byte(baseline), 0600); err != nil {
		t.Fatal(err)
	}
	git("config", "user.name", "review-after-test")
	git("config", "user.email", "review-after@example.invalid")
	git("add", ".")
	git("commit", "-qm", "baseline")
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
	if err := os.WriteFile(path, []byte(strings.Replace(baseline, "2027-01-01", "2027-04-01", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReviewAfterDateOnlyDiff(context.Background(), ".github/data", "HEAD"); err != nil {
		t.Fatalf("date-only change rejected: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(baseline, "fixture", "changed", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReviewAfterDateOnlyDiff(context.Background(), ".github/data", "HEAD"); err == nil || !strings.Contains(err.Error(), "non-date") {
		t.Fatalf("non-date field change accepted: %v", err)
	}
}

func TestRenewRKNCheckedOnlyStillBlocked(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	path := filepath.Join(dir, "v41-reviewed-rkn-ip-records.tsv")
	before, _ := os.ReadFile(path)
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{
		DataDir: dir, WithinDays: 14, ExtendDays: 90, Apply: true, VerifyRKNSnapshot: true, RenewRKNChecked: true,
		AsOf: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher,
		RKNSnapshotFetcher: func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(`{"2026-12-31":[{"ips":["192.0.6.10"]}]}`)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) == string(after) || !strings.Contains(string(after), "192.0.6.0/24\tDIRECT_IP_OR_SUBNET\t2027-01-01") || !strings.Contains(string(after), "192.0.7.0/24\tDIRECT_IP_OR_SUBNET\t2026-12-01") {
		t.Fatalf("only old still-blocked row should change:\n%s", after)
	}
	if len(report.RKN.UnblockedCandidates) != 1 || report.RKN.UnblockedCandidates[0] != "192.0.7.0/24" {
		t.Fatalf("unblocked candidate missing from report: %+v", report.RKN)
	}
}

func TestRenewRKNCheckedSnapshotFailureDoesNotChangeFile(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	path := filepath.Join(dir, "v41-reviewed-rkn-ip-records.tsv")
	before, _ := os.ReadFile(path)
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{
		DataDir: dir, WithinDays: 14, ExtendDays: 90, Apply: true, VerifyRKNSnapshot: true, RenewRKNChecked: true,
		RKNSnapshotFetcher: func(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("offline") },
	})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || report.RKN.SnapshotError != "offline" {
		t.Fatalf("snapshot failure changed RKN file or report: %+v", report.RKN)
	}
}

func writeAcknowledgementFixtures(t *testing.T, dir string) {
	t.Helper()
	auditDir := filepath.Join(filepath.Dir(dir), "audits")
	if err := os.MkdirAll(auditDir, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"rpki-invalid-acknowledgements.tsv":  "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON\n192.0.2.0/24\t64500\t64501\tstill invalid\t2027-01-10\n",
		"ru-blocked-fp-acknowledgements.tsv": "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON\nexample.ru\t192.0.8.0/24\t64503\tstill routed\t2027-01-10\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(auditDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRenewAcknowledgementsExactEvidence(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	writeAcknowledgementFixtures(t, dir)
	dat := writeReviewAfterDAT(t, dir)
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.8.0/24"), netip.MustParsePrefix("192.0.5.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	private, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.10.0/24")})
	datBytes, _ := emit.EncodeDAT(private, ru)
	if err := os.WriteFile(dat, datBytes, 0600); err != nil {
		t.Fatal(err)
	}
	fetch := func(_ context.Context, endpoint string) ([]byte, error) {
		u, _ := url.Parse(endpoint)
		if strings.Contains(u.Path, "prefix-overview") {
			return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"resource": "192.0.2.0/24", "asns": []any{map[string]any{"asn": 64500}}}})
		}
		if u.Query().Get("resource") == "64501" {
			return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"status": "valid", "prefix": "192.0.2.0/24"}})
		}
		return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"status": "invalid_asn", "prefix": "192.0.2.0/24"}})
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, DATPath: dat, WithinDays: 14, ExtendDays: 90, Apply: true, RenewAcknowledgements: true, AsOf: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Fetcher: fetch})
	if err != nil {
		t.Fatal(err)
	}
	if report.Renewable < 2 {
		t.Fatalf("acknowledgements not reported renewable: %+v", report)
	}
	for _, name := range []string{"rpki-invalid-acknowledgements.tsv", "ru-blocked-fp-acknowledgements.tsv"} {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(dir), "audits", name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "2027-06-30") {
			t.Fatalf("%s not extended by 180 days: %s", name, b)
		}
	}
}

func TestAcknowledgementSourceMismatchIsManualAndPreserved(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	writeAcknowledgementFixtures(t, dir)
	path := filepath.Join(filepath.Dir(dir), "audits", "rpki-invalid-acknowledgements.tsv")
	before, _ := os.ReadFile(path)
	fetch := func(_ context.Context, endpoint string) ([]byte, error) {
		if strings.Contains(endpoint, "prefix-overview") {
			return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"resource": "192.0.2.0/24", "asns": []any{map[string]any{"asn": 64599}}}})
		}
		return nil, errors.New("source unavailable")
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 14, ExtendDays: 90, Apply: true, RenewAcknowledgements: true, AsOf: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Fetcher: fetch})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("manual-review acknowledgement was modified")
	}
	found := false
	for _, e := range report.Entries {
		if e.File == "rpki-invalid-acknowledgements.tsv" {
			found = e.Status == "NEEDS_MANUAL_REVIEW" && strings.Contains(e.Reason, "origin changed")
		}
	}
	if !found {
		t.Fatalf("origin mismatch did not require manual review: %+v", report.Entries)
	}
}

func TestAcknowledgementPrefixMismatchIsManual(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	writeAcknowledgementFixtures(t, dir)
	path := filepath.Join(filepath.Dir(dir), "audits", "rpki-invalid-acknowledgements.tsv")
	before, _ := os.ReadFile(path)
	fetch := func(_ context.Context, endpoint string) ([]byte, error) {
		if strings.Contains(endpoint, "prefix-overview") {
			return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"resource": "192.0.99.0/24", "asns": []any{map[string]any{"asn": 64500}}}})
		}
		return nil, errors.New("source unavailable")
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 14, ExtendDays: 90, Apply: true, RenewAcknowledgements: true, AsOf: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Fetcher: fetch})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("prefix mismatch acknowledgement was modified")
	}
	for _, entry := range report.Entries {
		if entry.File == "rpki-invalid-acknowledgements.tsv" && (entry.Status != "NEEDS_MANUAL_REVIEW" || !strings.Contains(entry.Reason, "response invalid")) {
			t.Fatalf("prefix mismatch entry=%+v", entry)
		}
	}
}

func TestOperatorPrefixesDoNotUseRDAP(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	var requests atomic.Int32
	fetch := func(_ context.Context, endpoint string) ([]byte, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(u.Path, "prefix-overview") {
			t.Fatalf("unexpected non-RIPEstat request: %s", endpoint)
		}
		requests.Add(1)
		prefix := u.Query().Get("resource")
		asn := uint32(64500)
		if prefix == "192.0.8.0/24" {
			asn = 64503
		} else if prefix == "192.0.3.0/24" {
			asn = 64599
		} else if prefix == "192.0.4.0/24" {
			asn = 64502
		}
		return json.Marshal(map[string]any{"status": "ok", "data": map[string]any{"resource": prefix, "asns": []any{map[string]any{"asn": asn}}}})
	}
	if _, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 60, ExtendDays: 90, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: fetch}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 5 {
		t.Fatalf("RIPEstat requests=%d, want five due prefix rows", requests.Load())
	}
}

func TestRunReviewAfterVerificationSkipsNotDueRows(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	for _, name := range []string{"v41-reviewed-operator-prefixes.tsv", "v41-static-overrides.tsv", "v41-coverage-candidates.tsv", "v41-routing-fixtures.tsv"} {
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b = []byte(strings.ReplaceAll(string(b), "2027-02-11", "2027-06-11"))
		b = []byte(strings.ReplaceAll(string(b), "2027-02-12", "2027-06-12"))
		b = []byte(strings.ReplaceAll(string(b), "2027-02-16", "2027-06-16"))
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 60, ExtendDays: 90, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Entries) != 0 {
		t.Fatalf("non-expiring rows were examined: %+v", report.Entries)
	}
}

func writeReviewAfterDAT(t *testing.T, dir string) string {
	t.Helper()
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.5.0/24"), netip.MustParsePrefix("192.0.10.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	private, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.10.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := emit.EncodeDAT(private, ru)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "geoip_RU.dat")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReviewAfterRoutingFixturesRequireAndUseDAT(t *testing.T) {
	for _, tc := range []struct {
		name, address, expected string
		withDAT                 bool
		wantStatus, wantReason  string
	}{
		{"direct match", "192.0.5.1", "DIRECT", true, "RENEWABLE", ""},
		{"private match", "192.0.10.1", "PRIVATE", true, "RENEWABLE", ""},
		{"proxy match", "198.51.100.1", "PROXY", true, "RENEWABLE", ""},
		{"direct mismatch", "192.0.5.1", "PROXY", true, "NEEDS_MANUAL_REVIEW", "DAT route DIRECT does not match expected PROXY"},
		{"missing DAT", "192.0.5.1", "DIRECT", false, "NEEDS_MANUAL_REVIEW", "routing fixture verification requires --dat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeReviewAfterFixture(t)
			p := filepath.Join(dir, "v41-routing-fixtures.tsv")
			b, _ := os.ReadFile(p)
			b = []byte(strings.Replace(string(b), "192.0.5.1", tc.address, 1))
			b = []byte(strings.Replace(string(b), "\tDIRECT\t", "\t"+tc.expected+"\t", 1))
			_ = os.WriteFile(p, b, 0600)
			dat := ""
			if tc.withDAT {
				dat = writeReviewAfterDAT(t, dir)
			}
			report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, DATPath: dat, WithinDays: 60, ExtendDays: 90, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range report.Entries {
				if entry.File == "v41-routing-fixtures.tsv" {
					if entry.Status != tc.wantStatus || entry.Reason != tc.wantReason {
						t.Fatalf("entry=%+v", entry)
					}
					return
				}
			}
			t.Fatal("routing entry missing")
		})
	}
}

func TestReviewAfterGlobalGuardAndRoutingApplyDates(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	dat := writeReviewAfterDAT(t, dir)
	guard := filepath.Join(dir, "v41-global-infrastructure-asns.tsv")
	if err := os.WriteFile(guard, []byte("ASN\tPROVIDER\nAS64500\tFixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, DATPath: dat, WithinDays: 60, ExtendDays: 90, Apply: true, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range report.Entries {
		if entry.File == "v41-reviewed-operator-prefixes.tsv" && entry.Prefix == "192.0.2.0/24" && (entry.Status != "NEEDS_MANUAL_REVIEW" || entry.Reason != "origin ASN is listed in v41-global-infrastructure-asns.tsv") {
			t.Fatalf("guard entry=%+v", entry)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "v41-routing-fixtures.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "2026-12-31\t2027-05-17") {
		t.Fatalf("routing dates were not updated together: %s", b)
	}
}

func TestReviewAfterCoveringAndMoreSpecificRoutes(t *testing.T) {
	tests := []struct {
		name, prefix, resource, asns, routes, want string
	}{
		{"covering ipv4", "185.87.48.0/23", "185.87.48.0/22", `[{"asn":64500}]`, "", "RENEWABLE"},
		{"covering ipv6", "2001:ad0:2000:1::/64", "2001:ad0::/32", `[{"asn":64500}]`, "", "RENEWABLE"},
		{"unrelated", "185.87.48.0/23", "185.87.52.0/22", `[{"asn":64500}]`, "", "NEEDS_MANUAL_REVIEW"},
		{"noncanonical", "185.87.48.0/23", "185.87.49.0/22", `[{"asn":64500}]`, "", "NEEDS_MANUAL_REVIEW"},
		{"different family", "185.87.48.0/23", "2001:ad0::/32", `[{"asn":64500}]`, "", "NEEDS_MANUAL_REVIEW"},
		{"full coverage", "185.87.48.0/23", "185.87.48.0/23", `[]`, `[{"prefix":"185.87.48.0/24","origin":64500},{"prefix":"185.87.49.0/24","origin":64500}]`, "RENEWABLE"},
		{"partial coverage", "185.87.48.0/23", "185.87.48.0/23", `[]`, `[{"prefix":"185.87.48.0/24","origin":64500}]`, "NEEDS_MANUAL_REVIEW"},
		{"conflicting origin", "185.87.48.0/23", "185.87.48.0/23", `[]`, `[{"prefix":"185.87.48.0/24","origin":64500},{"prefix":"185.87.49.0/24","origin":64501}]`, "NEEDS_MANUAL_REVIEW"},
		{"moas overlap", "185.87.48.0/23", "185.87.48.0/23", `[]`, `[{"prefix":"185.87.48.0/24","origin":64500},{"prefix":"185.87.49.0/24","origin":64500},{"prefix":"185.87.49.0/25","origin":64501}]`, "NEEDS_MANUAL_REVIEW"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fetch := func(_ context.Context, endpoint string) ([]byte, error) {
				if strings.Contains(endpoint, "prefix-overview") {
					return []byte(`{"status":"ok","data":{"resource":"` + tt.resource + `","asns":` + tt.asns + `}}`), nil
				}
				return []byte(`{"status":"ok","data":{"resource":"` + tt.prefix + `","more_specifics":` + tt.routes + `}}`), nil
			}
			item := reviewAfterPending{entry: ReviewAfterEntry{Prefix: tt.prefix, OriginASN: "AS64500"}}
			got := verifyReviewAfterEntry(context.Background(), fetch, item, nil, nil)
			if got.Status != tt.want {
				t.Fatalf("got %s (%s), want %s", got.Status, got.Reason, tt.want)
			}
		})
	}
}

func TestReviewAfterApplyOverdue(t *testing.T) {
	dir := writeReviewAfterFixture(t)
	path := filepath.Join(dir, "v41-reviewed-operator-prefixes.tsv")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.ReplaceAll(string(data), "2027-02-11", "2026-01-01"))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = RunReviewAfterVerification(context.Background(), ReviewAfterOptions{DataDir: dir, WithinDays: 60, ExtendDays: 90, Apply: true, AsOf: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fetcher: reviewAfterFixtureFetcher})
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "2026-12-31\t2027-03-31") {
		t.Fatalf("unexpected renewal: %s", data)
	}
}

func TestReviewAfterDATCoversUnion(t *testing.T) {
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")})
	if err != nil {
		t.Fatal(err)
	}
	private, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")})
	if err != nil {
		t.Fatal(err)
	}
	spaces := map[string]ipset.Space{"RU": ru, "PRIVATE": private}
	if !reviewAfterDATCovers(spaces, "192.0.2.0/24") {
		t.Fatal("union should cover /24")
	}
	if reviewAfterDATCovers(spaces, "192.0.2.0/23") {
		t.Fatal("union should not cover /23")
	}
}
