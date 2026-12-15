package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

var (
	gpID          = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	exactTargetID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	exactHost     = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

type exactTarget struct {
	ID     string `json:"id"`
	IP     string `json:"ip"`
	Prefix string `json:"prefix"`
	Domain string `json:"domain"`
	Port   int    `json:"port"`
}

// Decode the bounded JSON without accepting duplicate keys or non-integer
// numbers as ASN, packet count, or port fields.
func probeJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 64 {
			return nil, fmt.Errorf("JSON nesting limit")
		}
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, ok := key.(string)
				if !ok {
					return nil, fmt.Errorf("invalid JSON key")
				}
				if _, exists := m[k]; exists {
					return nil, fmt.Errorf("duplicate JSON key")
				}
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, fmt.Errorf("invalid object")
			}
			return m, nil
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, fmt.Errorf("invalid array")
			}
			return a, nil
		default:
			return t, nil
		}
	}
	v, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON")
	}
	return v, nil
}

func probeInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func probeFloat(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func exactTargets(raw string) ([]exactTarget, error) {
	if len(raw) == 0 || len(raw) > 8192 {
		return nil, fmt.Errorf("invalid inventory size")
	}
	v, err := probeJSON([]byte(raw))
	if err != nil {
		return nil, err
	}
	rows, ok := v.([]any)
	if !ok || len(rows) > 6 {
		return nil, fmt.Errorf("invalid target inventory")
	}
	ids, endpoints := map[string]bool{}, map[string]bool{}
	targets := []exactTarget{}
	for _, row := range rows {
		m, ok := row.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid target")
		}
		for k := range m {
			switch k {
			case "id", "ip", "prefix", "domain", "port":
			default:
				return nil, fmt.Errorf("unknown target field")
			}
		}
		t := exactTarget{Port: 443}
		t.ID, _ = m["id"].(string)
		t.IP, _ = m["ip"].(string)
		t.Prefix, _ = m["prefix"].(string)
		if x, exists := m["domain"]; exists {
			t.Domain, ok = x.(string)
			if !ok {
				return nil, fmt.Errorf("invalid domain")
			}
		}
		if x, exists := m["port"]; exists {
			n, valid := probeInt(x)
			if !valid || n != 443 {
				return nil, fmt.Errorf("invalid port")
			}
		}
		addr, aerr := netip.ParseAddr(t.IP)
		prefix, perr := netip.ParsePrefix(t.Prefix)
		if !exactTargetID.MatchString(t.ID) || ids[t.ID] || aerr != nil || !addr.Is4() || addr.String() != t.IP || perr != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix || prefix.String() != t.Prefix || !prefix.Contains(addr) || !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("invalid exact target")
		}
		for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4") {
			if prefix.Overlaps(netip.MustParsePrefix(s)) {
				return nil, fmt.Errorf("special-purpose target")
			}
		}
		if t.Domain != "" && (len(t.Domain) > 253 || !exactHost.MatchString(t.Domain)) {
			return nil, fmt.Errorf("invalid domain")
		}
		key := t.IP + "|" + t.Domain
		if endpoints[key] {
			return nil, fmt.Errorf("duplicate endpoint")
		}
		ids[t.ID], endpoints[key] = true, true
		targets = append(targets, t)
	}
	return targets, nil
}

func findExactTarget(raw, id string) (*exactTarget, error) {
	targets, err := exactTargets(raw)
	if err != nil {
		return nil, err
	}
	for _, target := range targets {
		if target.ID == id {
			return &target, nil
		}
	}
	return nil, nil
}

type gpLocation struct {
	country string
	asn     int64
	network string
}

func gpIdentity(v any) (gpLocation, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return gpLocation{}, false
	}
	cc, _ := m["country"].(string)
	asn, valid := probeInt(m["asn"])
	network, _ := m["network"].(string)
	if (cc != "RU" && cc != "DE") || !valid || asn < 1 || asn > 4294967295 || len(strings.TrimSpace(network)) == 0 || len([]rune(network)) > 160 {
		return gpLocation{}, false
	}
	for _, r := range network {
		if !unicode.IsPrint(r) {
			return gpLocation{}, false
		}
	}
	return gpLocation{cc, asn, strings.ToLower(strings.Join(strings.Fields(network), " "))}, true
}

func gpEyeball(v any) bool {
	tags, ok := v.([]any)
	if !ok {
		return false
	}
	eye := false
	for _, tag := range tags {
		if tag == "datacenter-network" {
			return false
		}
		if tag == "eyeball-network" {
			eye = true
		}
	}
	return eye
}

func gpSelect(v any) ([]gpLocation, error) {
	rows, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid probe inventory")
	}
	var candidates []gpLocation
	for _, row := range rows {
		m, ok := row.(map[string]any)
		if !ok {
			continue
		}
		loc, ok := gpIdentity(m["location"])
		if ok && (loc.country == "DE" || gpEyeball(m["tags"])) {
			candidates = append(candidates, loc)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.country != b.country {
			return a.country < b.country
		}
		if a.asn != b.asn {
			return a.asn < b.asn
		}
		return a.network < b.network
	})
	var selected []gpLocation
	asns, names := map[int64]bool{}, map[string]bool{}
	for _, cc := range []string{"RU", "DE"} {
		count, limit := 0, 3
		if cc == "DE" {
			limit = 1
		}
		for _, loc := range candidates {
			if loc.country != cc || asns[loc.asn] || names[loc.network] {
				continue
			}
			selected = append(selected, loc)
			asns[loc.asn], names[loc.network] = true, true
			count++
			if count == limit {
				break
			}
		}
		if (cc == "RU" && count < 2) || (cc == "DE" && count != 1) {
			return nil, nil
		}
	}
	return selected, nil
}

// Globalping and optional public adapters use a fixed origin, no proxy,
// no redirects, bounded bodies and the adapter-specific request deadline.
func publicProbeClient(client *http.Client, timeout time.Duration) *http.Client {
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		client = &http.Client{Transport: transport}
	}
	c := *client
	c.Timeout = timeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func gpAPI(ctx context.Context, client *http.Client, path string, payload any, etag string) (any, int, string, error) {
	method, want := http.MethodGet, 200
	var body io.Reader
	if payload != nil {
		method, want = http.MethodPost, 202
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, "", err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.globalping.io/v1"+path, body)
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Geoip-ru-server/42 (public diagnostics)")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer res.Body.Close()
	if res.StatusCode == 304 && etag != "" && payload == nil {
		return nil, 304, etag, nil
	}
	if res.StatusCode != want {
		return nil, res.StatusCode, "", fmt.Errorf("unexpected HTTP status")
	}
	const maxBody = 8 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return nil, res.StatusCode, "", fmt.Errorf("invalid response size")
	}
	v, err := probeJSON(raw)
	return v, res.StatusCode, res.Header.Get("ETag"), err
}

func gpMeasurementRows(m map[string]any, id, kind, endpoint string, locs []gpLocation, started, now time.Time, normalize func(map[string]any) (map[string]any, error)) ([]map[string]any, error) {
	fail := func() ([]map[string]any, error) { return nil, fmt.Errorf("invalid measurement evidence") }
	if m["id"] != id || m["type"] != kind || m["target"] != endpoint || m["status"] != "finished" {
		return fail()
	}
	c, _ := m["createdAt"].(string)
	u, _ := m["updatedAt"].(string)
	created, e1 := time.Parse(time.RFC3339Nano, c)
	updated, e2 := time.Parse(time.RFC3339Nano, u)
	if e1 != nil || e2 != nil || created.Before(started.Add(-time.Minute)) || updated.Before(created) || updated.After(now.Add(time.Minute)) {
		return fail()
	}
	rows, ok := m["results"].([]any)
	count, nok := probeInt(m["probesCount"])
	if !ok || !nok || count != int64(len(rows)) || len(rows) > len(locs) {
		return fail()
	}
	allowed := map[int64]string{}
	for _, loc := range locs {
		allowed[loc.asn] = loc.country
	}
	seen, names := map[int64]bool{}, map[string]bool{}
	out := []map[string]any{}
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			return fail()
		}
		loc, valid := gpIdentity(row["probe"])
		probe, _ := row["probe"].(map[string]any)
		result, ok := row["result"].(map[string]any)
		if !valid || !ok || allowed[loc.asn] != loc.country || seen[loc.asn] || names[loc.network] || (loc.country == "RU" && !gpEyeball(probe["tags"])) {
			return fail()
		}
		seen[loc.asn], names[loc.network] = true, true
		observation, err := normalize(result)
		if err != nil {
			return nil, err
		}
		observation["country"], observation["reported_asn"], observation["network"] = loc.country, loc.asn, loc.network
		out = append(out, observation)
	}
	return out, nil
}

func gpTCPResult(result map[string]any, t exactTarget) (map[string]any, error) {
	fail := func() (map[string]any, error) { return nil, fmt.Errorf("invalid TCP evidence") }
	outcome := "UNKNOWN"
	if result["status"] == "finished" {
		if result["resolvedAddress"] != t.IP {
			return fail()
		}
		stats, ok := result["stats"].(map[string]any)
		if !ok {
			return fail()
		}
		total, tok := probeInt(stats["total"])
		received, rok := probeInt(stats["rcv"])
		dropped, dok := probeInt(stats["drop"])
		loss, lok := probeFloat(stats["loss"])
		timings, tiok := result["timings"].([]any)
		_, hok := result["resolvedHostname"].(string)
		_, ook := result["rawOutput"].(string)
		if !tok || !rok || !dok || total != 1 || received < 0 || received > 1 || dropped != 1-received || !lok || loss != float64(100*dropped) || !tiok || int64(len(timings)) != received || !hok || !ook {
			return fail()
		}
		for _, rawTiming := range timings {
			timing, ok := rawTiming.(map[string]any)
			rtt, valid := probeFloat(timing["rtt"])
			if !ok || !valid || rtt < 0 {
				return fail()
			}
		}
		if received == 1 {
			minimum, mok := probeFloat(stats["min"])
			average, aok := probeFloat(stats["avg"])
			maximum, xok := probeFloat(stats["max"])
			if !mok || !aok || !xok || minimum < 0 || average < minimum || maximum < average {
				return fail()
			}
			outcome = "TCP_REPLY_OBSERVED"
		} else {
			for _, k := range []string{"min", "avg", "max"} {
				if val, ok := stats[k]; !ok || val != nil {
					return fail()
				}
			}
			outcome = "NO_TCP_REPLY_OBSERVED"
		}
	}
	return map[string]any{"outcome": outcome}, nil
}

func collectGlobalping(ctx context.Context, client *http.Client, raw, extended, id string, wait func(context.Context) error) map[string]any {
	rep := map[string]any{
		"schema": "v42-public-globalping-v1", "source": "globalping", "classification": "PUBLIC_DIAGNOSTIC_ONLY",
		"attested": false, "eligible_for_signed_quorum": false, "routing_verdict": "UNKNOWN",
		"status": "SKIPPED", "observations": []map[string]any{}, "collected_at_utc": time.Now().UTC().Format(time.RFC3339Nano),
	}
	stop := func(status, reason string) map[string]any {
		rep["status"], rep["reason"] = status, reason
		return rep
	}
	if raw == "" {
		return stop("SKIPPED", "NO_APPROVED_TARGETS")
	}
	target, err := findExactTarget(raw, id)
	if err != nil {
		return stop("UNKNOWN", "INVALID_APPROVED_TARGETS")
	}
	if target == nil {
		return stop("SKIPPED", "NO_APPROVED_TARGET")
	}
	if extended != "" {
		ext, err := findExactTarget(extended, id)
		if err != nil || ext == nil || *ext != *target || target.Domain == "" {
			return stop("SKIPPED", "NO_MATCHING_EXTENDED_APPROVAL")
		}
		rep["schema"] = "v42-public-globalping-v2"
		rep["service_measurements"] = []any{}
		rep["tcp_scope"] = "EXACT_IP"
		rep["max_tests"] = 16
		rep["tests_requested"] = 0
		rep["ipv6_transport"] = "NOT_TESTED"
	}
	rep["target"] = target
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
		return stop("UNKNOWN", reason)
	}
	v, code, _, err := gpAPI(ctx, client, "/probes", nil, "")
	if err != nil {
		return apiFailure(code)
	}
	locs, err := gpSelect(v)
	if err != nil {
		return stop("UNKNOWN", "INVALID_PROBE_INVENTORY")
	}
	if len(locs) == 0 {
		return stop("SKIPPED", "INSUFFICIENT_PUBLIC_VANTAGES")
	}
	locations := []map[string]any{}
	for _, loc := range locs {
		m := map[string]any{"country": loc.country, "asn": loc.asn, "limit": 1}
		if loc.country == "RU" {
			m["tags"] = []string{"eyeball-network"}
		}
		locations = append(locations, m)
	}
	if extended != "" {
		rep["tests_requested"] = len(locs)
	}
	started := time.Now().UTC()
	v, code, _, err = gpAPI(ctx, client, "/measurements", map[string]any{
		"type": "ping", "target": target.IP, "locations": locations,
		"measurementOptions": map[string]any{"protocol": "TCP", "port": 443, "packets": 1}, "timeout": 5,
	}, "")
	if err != nil {
		return apiFailure(code)
	}
	m, _ := v.(map[string]any)
	mid, _ := m["id"].(string)
	if !gpID.MatchString(mid) {
		return stop("UNKNOWN", "INVALID_MEASUREMENT_ID")
	}
	rep["measurement_id"] = mid
	count, ok := probeInt(m["probesCount"])
	if !ok || count != int64(len(locs)) {
		return stop("UNKNOWN", "CREATE_PROBE_COUNT_MISMATCH")
	}
	etag := ""
	for range 10 {
		if err := wait(ctx); err != nil {
			return stop("UNKNOWN", "TIME_BUDGET")
		}
		v, code, etag, err = gpAPI(ctx, client, "/measurements/"+mid, nil, etag)
		if err != nil {
			return apiFailure(code)
		}
		if code == 304 {
			continue
		}
		m, ok = v.(map[string]any)
		if !ok {
			return stop("UNKNOWN", "INVALID_RESULT")
		}
		if m["status"] == "in-progress" {
			continue
		}
		options, _ := m["measurementOptions"].(map[string]any)
		port, pok := probeInt(options["port"])
		packets, kok := probeInt(options["packets"])
		if options["protocol"] != "TCP" || !pok || port != 443 || !kok || packets != 1 {
			return stop("UNKNOWN", "INVALID_MEASUREMENT_OPTIONS")
		}
		rows, err := gpMeasurementRows(m, mid, "ping", target.IP, locs, started, time.Now().UTC(), func(result map[string]any) (map[string]any, error) {
			return gpTCPResult(result, *target)
		})
		if err != nil {
			return stop("UNKNOWN", "INVALID_MEASUREMENT_EVIDENCE")
		}
		rep["observations"] = rows
		rep["measurement_created_at_utc"], rep["measurement_updated_at_utc"] = m["createdAt"], m["updatedAt"]
		status := "OBSERVED"
		if len(rows) != len(locs) {
			status = "UNKNOWN"
		}
		for _, row := range rows {
			if row["outcome"] == "UNKNOWN" {
				status = "UNKNOWN"
			}
		}
		if extended != "" {
			rep["tcp_status"] = status
			if status != "OBSERVED" {
				return stop("UNKNOWN", "TCP_EVIDENCE_INCOMPLETE")
			}
			return gpCollectServices(ctx, client, rep, *target, locs, locations, wait)
		}
		return stop(status, "TCP_OBSERVATIONS")
	}
	return stop("UNKNOWN", "POLL_LIMIT")
}

// RunGlobalping performs bounded, explicitly approved public TCP diagnostics.
func RunGlobalping(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 210*time.Second)
	defer cancel()
	rep := collectGlobalping(ctx, publicProbeClient(client, 8*time.Second), os.Getenv("V42_APPROVED_PROBE_TARGETS"), os.Getenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS"), targetID, waitGlobalping)
	return writeReportJSON(reportPath, rep)
}

func waitGlobalping(ctx context.Context) error {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
