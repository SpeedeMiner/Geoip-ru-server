package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"time"
)

type gpServicePlan struct {
	kind, scope, measurement, endpoint string
	options                            map[string]any
}

func gpServicePlans(t exactTarget) []gpServicePlan {
	return []gpServicePlan{
		{"HTTPS", "EXACT_IP", "http", t.IP, map[string]any{"protocol": "HTTPS", "port": json.Number("443"), "request": map[string]any{"host": t.Domain, "method": "HEAD", "path": "/"}}},
		{"DNS_A", "DOMAIN_LEVEL", "dns", t.Domain, map[string]any{"query": map[string]any{"type": "A"}}},
		{"DNS_AAAA", "DOMAIN_LEVEL", "dns", t.Domain, map[string]any{"query": map[string]any{"type": "AAAA"}}},
	}
}

func gpMergeOptions(value any, defaults map[string]any) (map[string]any, bool) {
	m, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	merged := make(map[string]any, len(defaults)+len(m))
	for k, v := range defaults {
		merged[k] = v
	}
	for k, v := range m {
		if sub, ok := defaults[k].(map[string]any); ok {
			child, valid := gpMergeOptions(v, sub)
			if !valid {
				return nil, false
			}
			merged[k] = child
		} else {
			merged[k] = v
		}
	}
	return merged, true
}

func gpServiceOptionsMatch(actual any, plan gpServicePlan) bool {
	defaults := map[string]any{
		"protocol": "UDP", "port": json.Number("53"), "trace": false, "ipVersion": json.Number("4"),
		"query": map[string]any{"type": "A"},
	}
	if plan.kind == "HTTPS" {
		defaults = map[string]any{
			"protocol": "HTTPS", "ipVersion": json.Number("4"),
			"request": map[string]any{"method": "HEAD", "path": "/", "query": "", "headers": map[string]any{}},
		}
	}
	a, valid := gpMergeOptions(actual, defaults)
	b, expected := gpMergeOptions(plan.options, defaults)
	return valid && expected && reflect.DeepEqual(a, b)
}

func gpCertificateMatches(tls map[string]any, domain string) bool {
	subject, _ := tls["subject"].(map[string]any)
	alt, ok := subject["alt"].(string)
	if !ok || len(alt) > 16384 {
		return false
	}
	for _, entry := range strings.Split(alt, ", ") {
		if !strings.HasPrefix(entry, "DNS:") {
			continue
		}
		name := strings.ToLower(strings.TrimPrefix(entry, "DNS:"))
		if name == domain {
			return true
		}
		_, suffix, _ := strings.Cut(domain, ".")
		if strings.HasPrefix(name, "*.") && strings.Count(name, ".") == strings.Count(domain, ".") && suffix == name[2:] {
			return true
		}
	}
	return false
}

func gpNonnegative(v any) bool {
	f, ok := probeFloat(v)
	return ok && f >= 0
}

func gpFailureOutcome(result map[string]any, kind string) string {
	source := result["failureSource"]
	timings, _ := result["timings"].(map[string]any)
	if source == "internal" || result["status"] == "offline" {
		return "API_PROBE_ERROR"
	}
	if total, ok := probeFloat(timings["total"]); ok && total >= 5000 {
		return "TIMEOUT_SUSPECTED"
	}
	if source == "resolver" {
		return "DNS_FAILURE"
	}
	if kind == "HTTPS" && source == "target" && gpNonnegative(timings["tcp"]) && timings["tls"] == nil {
		return "TLS_FAILURE_OR_TIMEOUT"
	}
	return "UNKNOWN"
}

func gpServiceResult(result map[string]any, kind string, target exactTarget) (map[string]any, error) {
	fail := func() (map[string]any, error) { return nil, fmt.Errorf("invalid service evidence") }
	if result["status"] != "finished" {
		return map[string]any{"outcome": gpFailureOutcome(result, kind), "complete": false}, nil
	}
	code, validCode := probeInt(result["statusCode"])
	timings, validTimings := result["timings"].(map[string]any)
	if kind == "HTTPS" {
		tls, validTLS := result["tls"].(map[string]any)
		authorized, validAuth := tls["authorized"].(bool)
		_, validProtocol := tls["protocol"].(string)
		_, validHeaders := result["headers"].(map[string]any)
		if result["resolvedAddress"] != target.IP || !validCode || code < 200 || code > 599 || !validTimings || !validTLS || !validAuth || !validProtocol || !validHeaders || result["truncated"] != false {
			return fail()
		}
		for _, key := range []string{"tcp", "tls", "total", "firstByte"} {
			if !gpNonnegative(timings[key]) {
				return fail()
			}
		}
		noError := tls["error"] == nil || tls["error"] == ""
		certOK := authorized && noError && gpCertificateMatches(tls, target.Domain)
		redirect := code >= 300 && code < 400
		outcome := "HTTP_RESPONSE_OBSERVED"
		if !certOK {
			outcome = "CERTIFICATE_ERROR"
		} else if redirect {
			outcome = "HTTP_REDIRECT_OBSERVED"
		}
		return map[string]any{
			"outcome": outcome, "complete": certOK, "http_status": code,
			"tcp_connected": true, "tls_handshake_observed": true,
			"certificate_hostname_and_trust_reported": certOK, "redirect_response": redirect,
			"destination_ip": target.IP, "requested_hostname": target.Domain,
		}, nil
	}
	qtype := strings.TrimPrefix(kind, "DNS_")
	answers, validAnswers := result["answers"].([]any)
	resolver, validResolver := result["resolver"].(string)
	if !validCode || code < 0 || code > 4095 || !validAnswers || len(answers) > 256 || !validResolver || resolver == "" || !validTimings || !gpNonnegative(timings["total"]) {
		return fail()
	}
	aliases := map[string]string{}
	type record struct {
		name string
		addr netip.Addr
	}
	var records []record
	for _, raw := range answers {
		answer, valid := raw.(map[string]any)
		name, nameOK := answer["name"].(string)
		value, valueOK := answer["value"].(string)
		ttl, ttlOK := probeInt(answer["ttl"])
		if !valid || !nameOK || !valueOK || answer["class"] != "IN" || !ttlOK || ttl < 0 || ttl > 4294967295 {
			return fail()
		}
		name = strings.ToLower(strings.TrimRight(name, "."))
		switch answer["type"] {
		case "CNAME":
			alias := strings.ToLower(strings.TrimRight(value, "."))
			if previous, exists := aliases[name]; exists && previous != alias {
				return fail()
			}
			aliases[name] = alias
		case qtype:
			addr, err := netip.ParseAddr(value)
			if err != nil || (qtype == "A" && !addr.Is4()) || (qtype == "AAAA" && !addr.Is6()) || addr.Zone() != "" {
				return fail()
			}
			records = append(records, record{name, addr})
		}
	}
	name, seen := target.Domain, map[string]bool{}
	for {
		alias, ok := aliases[name]
		if !ok {
			break
		}
		if seen[name] || len(seen) >= 16 {
			return fail()
		}
		seen[name] = true
		name = alias
	}
	addresses := map[netip.Addr]bool{}
	for _, row := range records {
		if row.name != name {
			return fail()
		}
		addresses[row.addr] = true
	}
	if code != 0 && len(addresses) != 0 {
		return fail()
	}
	outcome := "DNS_NO_DATA"
	if code != 0 {
		outcome = "DNS_FAILURE"
	} else if len(addresses) > 0 {
		outcome = "DNS_ANSWER"
	}
	var approved any
	if qtype == "A" {
		approved = addresses[netip.MustParseAddr(target.IP)]
	}
	return map[string]any{
		"outcome": outcome, "complete": code == 0, "dns_status": code, "record_type": qtype,
		"answer_count": len(addresses), "approved_ipv4_present": approved, "ipv6_transport": "NOT_TESTED",
	}, nil
}

func gpCollectServices(ctx context.Context, client *http.Client, rep map[string]any, target exactTarget, locs []gpLocation, locations []map[string]any, wait func(context.Context) error) map[string]any {
	rep["status"] = "UNKNOWN"
	measurements := []map[string]any{}
	rep["service_measurements"] = measurements
	budget := len(locs)
	stop := func(reason string) map[string]any {
		rep["reason"] = reason
		return rep
	}
	apiFailure := func(code int) map[string]any {
		reason := "HTTP_OR_SCHEMA_ERROR"
		if code == 429 {
			reason = "RATE_LIMIT"
		}
		if ctx.Err() != nil {
			reason = "TIME_BUDGET"
		}
		if code != 0 {
			rep["http_status"] = code
		}
		return stop(reason)
	}
	for _, plan := range gpServicePlans(target) {
		if len(locs) == 0 || len(locs) > 4 || budget+len(locs) > 16 {
			return stop("TEST_BUDGET")
		}
		budget += len(locs)
		rep["tests_requested"] = budget
		started := time.Now().UTC()
		raw, code, _, err := gpAPI(ctx, client, "/measurements", map[string]any{
			"type": plan.measurement, "target": plan.endpoint, "locations": locations,
			"limit": len(locs), "measurementOptions": plan.options, "timeout": 5,
		}, "")
		if err != nil {
			return apiFailure(code)
		}
		created, _ := raw.(map[string]any)
		mid, _ := created["id"].(string)
		count, valid := probeInt(created["probesCount"])
		if !gpID.MatchString(mid) || !valid || count != int64(len(locs)) {
			return stop("CREATE_PROBE_COUNT_MISMATCH")
		}
		finished := false
		etag := ""
		for range 10 {
			if err := wait(ctx); err != nil {
				return stop("TIME_BUDGET")
			}
			raw, code, etag, err = gpAPI(ctx, client, "/measurements/"+mid, nil, etag)
			if err != nil {
				return apiFailure(code)
			}
			if code == 304 {
				continue
			}
			doc, ok := raw.(map[string]any)
			if !ok {
				return stop("INVALID_RESULT")
			}
			if doc["status"] == "in-progress" {
				continue
			}
			options, exists := doc["measurementOptions"]
			if !exists {
				options = map[string]any{}
			}
			if !gpServiceOptionsMatch(options, plan) {
				return stop("INVALID_MEASUREMENT_OPTIONS")
			}
			rows, err := gpMeasurementRows(doc, mid, plan.measurement, plan.endpoint, locs, started, time.Now().UTC(), func(result map[string]any) (map[string]any, error) {
				return gpServiceResult(result, plan.kind, target)
			})
			if err != nil {
				return stop("INVALID_MEASUREMENT_EVIDENCE")
			}
			status := "OBSERVED"
			if len(rows) != len(locs) {
				status = "UNKNOWN"
			}
			for _, row := range rows {
				if row["complete"] != true {
					status = "UNKNOWN"
				}
			}
			measurements = append(measurements, map[string]any{
				"kind": plan.kind, "scope": plan.scope, "measurement_id": mid,
				"created_at": doc["createdAt"], "updated_at": doc["updatedAt"],
				"status": status, "observations": rows,
			})
			rep["service_measurements"] = measurements
			finished = true
			break
		}
		if !finished {
			measurements = append(measurements, map[string]any{"kind": plan.kind, "scope": plan.scope, "status": "UNKNOWN", "reason": "POLL_LIMIT"})
			rep["service_measurements"] = measurements
			return stop("POLL_LIMIT")
		}
	}
	for _, m := range measurements {
		if m["status"] != "OBSERVED" {
			return stop("SERVICE_EVIDENCE_INCOMPLETE")
		}
		for _, row := range m["observations"].([]map[string]any) {
			if row["approved_ipv4_present"] == false {
				return stop("DNS_IP_DIVERGENCE")
			}
		}
	}
	rep["status"] = "OBSERVED"
	rep["reason"] = "SERVICE_OBSERVATIONS"
	return rep
}
