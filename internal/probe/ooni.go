package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"
)

const ooniLicense = "CC-BY-NC-SA-4.0"

var ooniID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

type ooniNetwork struct {
	country string
	asn     int64
}

type ooniTarget struct {
	id       string
	url      string
	domain   string
	networks []ooniNetwork
}

func validOONIID(id string) bool {
	return ooniID.MatchString(id) && id != "." && id != ".."
}

func publicASN(asn int64) bool {
	return asn >= 1 && asn < 4294967295 && asn != 23456 && asn != 65535 &&
		(asn < 64512 || asn > 65534) && asn < 4200000000
}

func approvedOONI(raw, id string) (*ooniTarget, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 8192 {
		return nil, fmt.Errorf("oversized inventory")
	}
	v, err := probeJSON([]byte(raw))
	if err != nil {
		return nil, err
	}
	rows, ok := v.([]any)
	if !ok || len(rows) > 6 {
		return nil, fmt.Errorf("invalid inventory")
	}
	ids := map[string]bool{}
	var selected *ooniTarget
	for _, item := range rows {
		row, ok := item.(map[string]any)
		key, _ := row["id"].(string)
		input, _ := row["url"].(string)
		host, hasPrefix := strings.CutPrefix(input, "https://")
		host, hasSuffix := strings.CutSuffix(host, "/")
		networks, netOK := row["networks"].([]any)
		if !ok || len(row) != 3 || !validOONIID(key) || ids[key] || !hasPrefix || !hasSuffix || !validPublicHost(host, false) || !netOK || len(networks) < 1 || len(networks) > 4 {
			return nil, fmt.Errorf("invalid OONI inventory row")
		}
		ids[key] = true
		t := ooniTarget{id: key, url: input, domain: host}
		seen := map[ooniNetwork]bool{}
		for _, raw := range networks {
			n, valid := raw.(map[string]any)
			cc, _ := n["country"].(string)
			asn, asnOK := probeInt(n["asn"])
			network := ooniNetwork{cc, asn}
			if !valid || len(n) != 2 || !countryCode.MatchString(cc) || cc == "ZZ" || cc == "XX" || !asnOK || !publicASN(asn) || seen[network] {
				return nil, fmt.Errorf("invalid OONI network")
			}
			seen[network] = true
			t.networks = append(t.networks, network)
		}
		if key == id {
			selected = &t
		}
	}
	return selected, nil
}

func normalizeOONIRow(row map[string]any, target ooniTarget, network ooniNetwork, now time.Time) (map[string]any, error) {
	uid, _ := row["measurement_uid"].(string)
	stamp, _ := row["measurement_start_time"].(string)
	observed, err := time.Parse(time.RFC3339Nano, stamp)
	failure, fOK := row["failure"].(bool)
	anomaly, aOK := row["anomaly"].(bool)
	confirmed, cOK := row["confirmed"].(bool)
	if !validOONIID(uid) || row["probe_cc"] != network.country || row["probe_asn"] != fmt.Sprintf("AS%d", network.asn) || row["input"] != target.url || row["test_name"] != "web_connectivity" || len(stamp) > 40 || err != nil || observed.After(now) || now.Sub(observed) > 48*time.Hour || !fOK || !aOK || !cOK || (confirmed && !anomaly) {
		return nil, fmt.Errorf("invalid measurement provenance")
	}
	outcome := "NO_ANOMALY_REPORTED"
	switch {
	case failure:
		outcome = "TEST_FAILURE"
	case confirmed:
		outcome = "CONFIRMED_ANOMALY_REPORTED"
	case anomaly:
		outcome = "ANOMALY_REPORTED"
	}
	return map[string]any{
		"source": "OONI_API", "upstream_source": "OONI_PROBE", "provenance": "OONI_MEASUREMENT_METADATA",
		"measurement_id": uid, "evidence_url": "https://explorer.ooni.org/m/" + uid,
		"observed_at": observed.UTC().Format(time.RFC3339Nano), "reported_asn": network.asn, "reported_country": network.country,
		"access_class": "UNVERIFIED", "target_id": target.id, "target_type": "DOMAIN_LEVEL", "domain": target.domain,
		"target_url": target.url, "destination_ip": nil, "test_name": "web_connectivity",
		"tcp": "UNKNOWN", "tls": "UNKNOWN", "http": "UNKNOWN", "dns": "UNKNOWN",
		"outcome": outcome, "confidence": "REPORTED_DOMAIN_METADATA",
	}, nil
}

func normalizeOONIPage(doc map[string]any, target ooniTarget, network ooniNetwork, now time.Time) ([]map[string]any, string, error) {
	metadata, _ := doc["metadata"].(map[string]any)
	rows, ok := doc["results"].([]any)
	limit, lOK := probeInt(metadata["limit"])
	offset, oOK := probeInt(metadata["offset"])
	next, nOK := metadata["next_url"]
	_, nextString := next.(string)
	if !ok || len(rows) > 10 || !lOK || limit != 10 || !oOK || offset != 0 || !nOK || (next != nil && !nextString) {
		return nil, "", fmt.Errorf("invalid OONI page")
	}
	observations := []map[string]any{}
	seen := map[string]map[string]any{}
	outcomes := map[string]bool{}
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		observation, err := normalizeOONIRow(row, target, network, now)
		if err != nil {
			return nil, "", err
		}
		id := observation["measurement_id"].(string)
		if prior, exists := seen[id]; exists {
			if !reflect.DeepEqual(prior, observation) {
				return nil, "", fmt.Errorf("conflicting measurement identity")
			}
			continue
		}
		seen[id] = observation
		observations = append(observations, observation)
		outcomes[observation["outcome"].(string)] = true
	}
	reason := "OBSERVED"
	switch {
	case len(observations) == 0:
		reason = "NO_DATA"
	case len(rows) == 10 || next != nil:
		reason = "PAGE_LIMIT"
	case outcomes["TEST_FAILURE"]:
		reason = "TEST_FAILURE"
	case len(outcomes) != 1:
		reason = "CONFLICTING_OUTCOMES"
	}
	return observations, reason, nil
}

// RunExternalSources reads at most four approved OONI metadata pages. The
// exact target is never resolved or contacted and next_url is never followed.
func RunExternalSources(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	rep := BaseReport("external-public-sources", "SKIPPED", "NOT_APPROVED")
	rep["schema"], rep["mode"], rep["attested"], rep["eligible_for_signed_quorum"] = "v42-external-public-reachability-v1", "PUBLIC_DIAGNOSTIC_ONLY", false, false
	sources := map[string]string{"OONI": "SKIPPED", "RED_ATLAS": "RESEARCH_REQUIRED", "RIPE_ATLAS": "RESEARCH_REQUIRED"}
	rep["sources"] = sources
	rep["data_attribution"] = map[string]string{"OONI": "Open Observatory of Network Interference", "license": ooniLicense, "license_url": "https://github.com/ooni/license/blob/master/data/LICENSE.md"}
	observations, queries := []map[string]any{}, []map[string]any{}
	rep["observations"], rep["queries"] = observations, queries
	if os.Getenv("V42_OONI_NONCOMMERCIAL") != ooniLicense {
		rep["reason"] = "LICENSE_NOT_ACCEPTED"
		return writeReportJSON(reportPath, rep)
	}
	target, err := approvedOONI(os.Getenv("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS"), targetID)
	if err != nil {
		rep["status"], rep["reason"], sources["OONI"] = "UNKNOWN", "INVALID_INVENTORY", "UNKNOWN"
		return writeReportJSON(reportPath, rep)
	}
	if target == nil {
		return writeReportJSON(reportPath, rep)
	}
	rep["status"], rep["reason"], sources["OONI"] = "UNKNOWN", "INCOMPLETE", "UNKNOWN"
	now := time.Now().UTC()
	rep["target_id"], rep["collected_at"] = target.id, now.Format(time.RFC3339Nano)
	client = publicProbeClient(client, 8*time.Second)
	seen := map[string]map[string]any{}
	outcomes := map[string]bool{}
	allObserved := true
	for _, network := range target.networks {
		query := map[string]any{"country": network.country, "asn": network.asn, "status": "UNKNOWN", "reason": "API_ERROR"}
		queries = append(queries, query)
		rep["queries"] = queries
		params := url.Values{
			"input": {target.url}, "probe_cc": {network.country}, "probe_asn": {fmt.Sprintf("AS%d", network.asn)},
			"test_name": {"web_connectivity"}, "since": {now.Add(-48 * time.Hour).Format("2006-01-02T15:04:05")},
			"until": {now.Format("2006-01-02T15:04:05")}, "limit": {"10"}, "offset": {"0"},
			"order_by": {"measurement_start_time"}, "order": {"desc"},
		}
		doc, code, err := publicGetJSON(ctx, client, "https://api.ooni.org/api/v1/measurements?"+params.Encode(), 256*1024)
		if err != nil {
			query["reason"] = publicAPIError(code)
			return writeReportJSON(reportPath, rep)
		}
		rows, reason, err := normalizeOONIPage(doc, *target, network, now)
		if err != nil {
			rep["observations"] = []map[string]any{}
			query["reason"] = "SCHEMA_OR_PROVENANCE_ERROR"
			return writeReportJSON(reportPath, rep)
		}
		for _, row := range rows {
			id := row["measurement_id"].(string)
			if prior, exists := seen[id]; exists {
				if !reflect.DeepEqual(prior, row) {
					rep["observations"] = []map[string]any{}
					query["reason"] = "SCHEMA_OR_PROVENANCE_ERROR"
					return writeReportJSON(reportPath, rep)
				}
				continue
			}
			seen[id] = row
			observations = append(observations, row)
			outcomes[row["outcome"].(string)] = true
		}
		rep["observations"] = observations
		query["reason"] = reason
		if reason == "OBSERVED" {
			query["status"] = "OBSERVED"
		} else {
			allObserved = false
		}
	}
	if allObserved && len(outcomes) == 1 {
		rep["status"], rep["reason"], sources["OONI"] = "OBSERVED", "REPORTED_METADATA_ONLY", "OBSERVED"
	} else if allObserved && len(outcomes) > 1 {
		rep["reason"] = "MIXED_NETWORK_OUTCOMES"
	}
	return writeReportJSON(reportPath, rep)
}
