package probe

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var publicHostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var publicHostTLD = regexp.MustCompile(`^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
var serviceVersion = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,64}$`)

func validPublicHost(host string, strict bool) bool {
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !publicHostLabel.MatchString(label) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	if !publicHostTLD.MatchString(tld) {
		return false
	}
	switch tld {
	case "local", "localhost", "internal", "test", "invalid", "example":
		return false
	case "onion", "alt", "arpa":
		return !strict
	}
	return true
}

func publicReportedAddress(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.String() != s || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 100::/64 2001:db8::/32 2001:2::/48 3fff::/20") {
		if netip.MustParsePrefix(prefix).Contains(addr) {
			return false
		}
	}
	return true
}

func chebTargetKind(s string) (string, string, any, bool) {
	if addr, err := netip.ParseAddr(s); err == nil {
		if !publicReportedAddress(s) {
			return "", "", nil, false
		}
		family := "IPv6-адрес"
		if addr.Is4() {
			family = "IPv4-адрес"
		}
		return family, "EXACT_IP_LIST_LOOKUP", s, true
	}
	return "Домен", "DOMAIN_LEVEL", nil, validPublicHost(s, false)
}

func approvedPublicTarget(raw, id, field string, validate func(string) bool) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 8192 {
		return "", fmt.Errorf("oversized inventory")
	}
	v, err := probeJSON([]byte(raw))
	if err != nil {
		return "", err
	}
	rows, ok := v.([]any)
	if !ok || len(rows) > 6 {
		return "", fmt.Errorf("invalid inventory")
	}
	ids := map[string]bool{}
	selected := ""
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		key, _ := row["id"].(string)
		value, _ := row[field].(string)
		if !ok || len(row) != 2 || !gpID.MatchString(key) || ids[key] || !validate(value) {
			return "", fmt.Errorf("invalid inventory row")
		}
		ids[key] = true
		if key == id {
			selected = value
		}
	}
	return selected, nil
}

func publicGetJSON(ctx context.Context, client *http.Client, endpoint string, maxBody int) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "Geoip-ru-server/42 (bounded public diagnostics)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	encoding := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if resp.StatusCode != 200 || media != "application/json" || (encoding != "" && encoding != "identity") {
		return nil, resp.StatusCode, fmt.Errorf("unexpected public adapter response")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
	if err != nil || len(raw) > maxBody {
		return nil, resp.StatusCode, fmt.Errorf("oversized or unreadable public adapter response")
	}
	v, err := probeJSON(raw)
	doc, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, resp.StatusCode, fmt.Errorf("invalid public adapter JSON")
	}
	return doc, resp.StatusCode, nil
}

func publicAPIError(code int) string {
	if code == 429 {
		return "RATE_LIMIT"
	}
	return "API_ERROR"
}

func chebStatus(doc map[string]any, now time.Time) (map[string]any, error) {
	domains, dOK := probeInt(doc["domain_count"])
	v4, vOK := probeInt(doc["v4_count"])
	version, _ := doc["version"].(string)
	stamp, _ := doc["last_update"].(string)
	updated, err := time.Parse(time.RFC3339Nano, stamp)
	if !dOK || !vOK || domains <= 0 || v4 <= 0 || !serviceVersion.MatchString(version) || len(stamp) > 40 || err != nil || updated.After(now) || now.Sub(updated) > 48*time.Hour {
		return nil, fmt.Errorf("invalid or stale list metadata")
	}
	return map[string]any{"version": version, "last_update": updated.UTC().Format(time.RFC3339Nano), "domain_count": domains, "v4_count": v4}, nil
}

// RunCheburcheck preserves the list-only evidence role; the status endpoint is
// the sole permitted request without an approved target.
func RunCheburcheck(ctx context.Context, client *http.Client, targetID string, requireStatus bool, reportPath string) error {
	rep := BaseReport("cheburcheck", "SKIPPED", "NOT_APPROVED")
	rep["schema"], rep["mode"], rep["api_status"] = "v42-cheburcheck-advisory-v1", "PUBLIC_DIAGNOSTIC_ONLY", "NOT_CHECKED"
	rep["reachability"], rep["attested"], rep["eligible_for_signed_quorum"], rep["scanners"] = "UNKNOWN", false, false, "SKIPPED"
	target := ""
	if targetID != "" && !requireStatus {
		if os.Getenv("V42_CHEBURCHECK_LIST_OPT_IN") != "yes" {
			return writeReportJSON(reportPath, rep)
		}
		var err error
		target, err = approvedPublicTarget(os.Getenv("V42_APPROVED_CHEBURCHECK_TARGETS"), targetID, "target", func(s string) bool {
			_, _, _, ok := chebTargetKind(s)
			return ok
		})
		if err != nil {
			rep["status"], rep["reason"] = "UNKNOWN", "INVALID_INVENTORY"
			return writeReportJSON(reportPath, rep)
		}
		if target == "" {
			return writeReportJSON(reportPath, rep)
		}
	}
	client = publicProbeClient(client, 8*time.Second)
	now := time.Now().UTC()
	doc, code, err := publicGetJSON(ctx, client, "https://cheburcheck.ru/api/v1/status", 256*1024)
	if err != nil {
		rep["status"], rep["reason"] = "UNKNOWN", publicAPIError(code)
		if err := writeReportJSON(reportPath, rep); err != nil {
			return err
		}
		if requireStatus {
			return fmt.Errorf("Cheburcheck status unavailable")
		}
		return nil
	}
	metadata, err := chebStatus(doc, now)
	if err != nil {
		rep["status"], rep["reason"] = "UNKNOWN", "SCHEMA_OR_FRESHNESS_ERROR"
		if err := writeReportJSON(reportPath, rep); err != nil {
			return err
		}
		if requireStatus {
			return fmt.Errorf("Cheburcheck status invalid")
		}
		return nil
	}
	rep["api_status"], rep["service"] = "OK", metadata
	if target == "" {
		rep["reason"] = "STATUS_ONLY"
		return writeReportJSON(reportPath, rep)
	}
	doc, code, err = publicGetJSON(ctx, client, "https://cheburcheck.ru/api/v1/check?target="+url.QueryEscape(target), 256*1024)
	if err != nil {
		rep["status"], rep["reason"] = "UNKNOWN", publicAPIError(code)
		return writeReportJSON(reportPath, rep)
	}
	expected, kind, address, _ := chebTargetKind(target)
	blocked, ok := doc["blocked"].(bool)
	if doc["target"] != target || doc["target_type"] != expected || !ok {
		rep["status"], rep["reason"] = "UNKNOWN", "SCHEMA_OR_FRESHNESS_ERROR"
		return writeReportJSON(reportPath, rep)
	}
	rep["status"], rep["reason"] = "OBSERVED", "LIST_MATCH_ONLY"
	rep["observation"] = map[string]any{
		"source": "CHEBURCHECK", "upstream_source": "CHEBURCHECK_AGGREGATED_LISTS",
		"provenance": "PUBLIC_LIST_LOOKUP", "evidence_type": "LIST_LOOKUP", "confidence": "REPORTED_LIST_METADATA",
		"target_type": kind, "target": target, "destination_ip": address, "blocked_list_match": blocked,
		"retrieved_at": now.Format(time.RFC3339Nano), "list_updated_at": metadata["last_update"],
		"measurement_id": nil, "measurement_time": nil, "reported_asn": nil, "reported_country": nil,
		"tcp": "UNKNOWN", "tls": "UNKNOWN", "http": "UNKNOWN", "dns": "UNKNOWN",
	}
	return writeReportJSON(reportPath, rep)
}

func normalizeRKN(doc map[string]any, domain string, now time.Time) (map[string]any, error) {
	fail := func() (map[string]any, error) { return nil, fmt.Errorf("invalid RKN Test report") }
	status, _ := doc["status"].(string)
	cached, cachedOK := doc["cached"].(bool)
	stamp, _ := doc["checked_at"].(string)
	_, stampErr := time.Parse("2006-01-02 15:04:05", stamp)
	if doc["success"] != true || doc["domain"] != domain || (status != "available" && status != "blocked" && status != "partial") || !cachedOK || stampErr != nil || len(stamp) != 19 {
		return fail()
	}
	checks, _ := doc["checks"].(map[string]any)
	dpi, _ := checks["dpi"].(map[string]any)
	registry, _ := checks["registry"].(map[string]any)
	ip, _ := checks["ip"].(map[string]any)
	dpiBlocked, dOK := dpi["blocked"].(bool)
	regMatch, rOK := registry["in_registry"].(bool)
	ipBlocked, iOK := ip["blocked"].(bool)
	if !dOK || !rOK || !iOK || registry["source"] != "rublacklist.net" || (status == "available") == (dpiBlocked || regMatch || ipBlocked) {
		return fail()
	}
	address, exists := ip["address"]
	if !exists {
		return fail()
	}
	if address != nil {
		s, ok := address.(string)
		if !ok || !publicReportedAddress(s) {
			return fail()
		}
	}
	for _, field := range []struct {
		key      string
		min, max int64
	}{
		{"http_code", 100, 599}, {"response_time", 0, 2147483647}, {"response_size", 0, 9223372036854775807},
	} {
		value, ok := dpi[field.key]
		n, valid := probeInt(value)
		if !ok || (value != nil && (!valid || n < field.min || n > field.max)) {
			return fail()
		}
	}
	return map[string]any{
		"source": "RKN_TEST", "upstream_source": "RKN_TEST_SINGLE_OPERATOR_PROXY",
		"evidence_type": "REPORTED_DOMAIN_DIAGNOSTIC", "target_type": "DOMAIN_LEVEL",
		"confidence": "UNVERIFIED_PROVIDER_REPORT", "target": domain,
		"reported_status": status, "reported_dpi_blocked": dpiBlocked, "registry_match": regMatch,
		"registry_source": "rublacklist.net", "reported_ip": address, "reported_ip_blocked": ipBlocked,
		"http_code": dpi["http_code"], "reported_response_time_ms": dpi["response_time"], "reported_response_size_bytes": dpi["response_size"],
		"cached": cached, "reported_checked_at": stamp, "requested_at": now.Format(time.RFC3339Nano),
		"measurement_id": nil, "measurement_time": nil, "destination_ip": nil, "access_asn": nil, "access_region": nil,
		"reported_country": "RU", "country_verified": false, "new_independent_measurement": false,
		"tcp": "UNKNOWN", "tls": "UNKNOWN", "http": "UNKNOWN", "dns": "UNKNOWN",
	}, nil
}

// RunRKNTest retains unverified provider metadata, never a fresh independent
// measurement, because the reported timestamp has no timezone.
func RunRKNTest(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	rep := BaseReport("rkn-test", "SKIPPED", "NOT_APPROVED")
	rep["schema"], rep["mode"] = "v42-rkn-test-advisory-v1", "PUBLIC_DIAGNOSTIC_ONLY"
	rep["reachability"], rep["attested"], rep["eligible_for_signed_quorum"], rep["independent_vantage_count"] = "UNKNOWN", false, false, 0
	if targetID == "" || os.Getenv("V42_RKN_TEST_OPT_IN") != "yes" {
		return writeReportJSON(reportPath, rep)
	}
	domain, err := approvedPublicTarget(os.Getenv("V42_APPROVED_RKN_TEST_TARGETS"), targetID, "domain", func(s string) bool { return validPublicHost(s, true) })
	if err != nil {
		rep["status"], rep["reason"] = "UNKNOWN", "INVALID_INVENTORY"
		return writeReportJSON(reportPath, rep)
	}
	if domain == "" {
		return writeReportJSON(reportPath, rep)
	}
	now := time.Now().UTC()
	doc, code, err := publicGetJSON(ctx, publicProbeClient(client, 40*time.Second), "https://rkn-test.ru/api/check?domain="+url.QueryEscape(domain), 128*1024)
	rep["status"] = "UNKNOWN"
	if err != nil || doc["success"] == false || doc["status"] == "error" {
		rep["reason"] = publicAPIError(code)
		if doc["error"] == "Rate limit exceeded" {
			rep["reason"] = "RATE_LIMIT"
		}
		return writeReportJSON(reportPath, rep)
	}
	row, err := normalizeRKN(doc, domain, now)
	if err != nil {
		rep["reason"] = "SCHEMA_OR_CONSISTENCY_ERROR"
		return writeReportJSON(reportPath, rep)
	}
	rep["reason"], rep["observation"] = "UNVERIFIED_MEASUREMENT_TIME", row
	if row["cached"] == true {
		rep["reason"] = "CACHED_UNVERIFIED"
	}
	return writeReportJSON(reportPath, rep)
}
