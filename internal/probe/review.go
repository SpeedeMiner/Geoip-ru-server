package probe

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var reviewSources = []string{"GLOBALPING", "VPN_GATE_VOLUNTEER", "OONI", "CHEBURCHECK", "RKN_TEST"}

func selectReviewTarget(raw, id string, now time.Time) (*exactTarget, string) {
	if strings.TrimSpace(raw) == "" {
		return nil, "NO_APPROVED_TARGETS"
	}
	targets, err := exactTargets(raw)
	if err != nil {
		return nil, "INVALID_APPROVED_INVENTORY"
	}
	if len(targets) == 0 {
		return nil, "NO_APPROVED_TARGETS"
	}
	if id != "" {
		for _, target := range targets {
			if target.ID == id {
				return &target, "APPROVED"
			}
		}
		return nil, "TARGET_NOT_APPROVED"
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	day := now.UTC().Add(-4*time.Hour).Unix() / 86400
	index := (day%int64(len(targets)) + int64(len(targets))) % int64(len(targets))
	return &targets[index], "APPROVED"
}

func loadReviewPin(api pubgen.APIFunc) (map[string]string, error) {
	const repo = "repos/SpeedeMiner/Geoip-ru-server"
	doc, err := api(repo + "/branches/release")
	if err != nil {
		return nil, err
	}
	commit, _ := doc["commit"].(map[string]any)
	sha, _ := commit["sha"].(string)
	if !sha40Re.MatchString(sha) {
		return nil, fmt.Errorf("invalid release commit")
	}
	doc, err = api(repo + "/contents/" + replay.ReleaseManifestName + "?ref=" + sha)
	if err != nil {
		return nil, err
	}
	content, ok := doc["content"].(string)
	size, sizeOK := doc["size"].(float64)
	if doc["encoding"] != "base64" || !ok || !sizeOK || size <= 0 || size > replay.MaxManifestBytes || len(content) > 32768 {
		return nil, fmt.Errorf("invalid manifest encoding or size")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(content), ""))
	if err != nil || float64(len(raw)) != size {
		return nil, fmt.Errorf("invalid manifest bytes")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	dir, err := os.MkdirTemp("", "v42-review-pin-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	if _, err := replay.ParseAndValidateReleaseManifest(path, digest, false); err != nil {
		return nil, err
	}
	return map[string]string{"release_commit": sha, "manifest_sha256": digest}, nil
}

func optionalReviewApproval(name string, target exactTarget) (string, string) {
	switch name {
	case "OONI":
		if os.Getenv("V42_OONI_NONCOMMERCIAL") != ooniLicense || target.Domain == "" {
			return "SKIPPED", "LICENSE_OR_DOMAIN_NOT_APPROVED"
		}
		item, err := approvedOONI(os.Getenv("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS"), target.ID)
		if err != nil {
			return "UNKNOWN", "INVALID_OPTIONAL_INVENTORY"
		}
		if item != nil && item.url == "https://"+target.Domain+"/" {
			return "APPROVED", "APPROVED"
		}
	case "CHEBURCHECK":
		if os.Getenv("V42_CHEBURCHECK_LIST_OPT_IN") != "yes" {
			return "SKIPPED", "OPTIONAL_OPT_IN_MISSING"
		}
		item, err := approvedPublicTarget(os.Getenv("V42_APPROVED_CHEBURCHECK_TARGETS"), target.ID, "target", func(s string) bool {
			_, _, _, ok := chebTargetKind(s)
			return ok
		})
		if err != nil {
			return "UNKNOWN", "INVALID_OPTIONAL_INVENTORY"
		}
		if item != "" && (item == target.IP || item == target.Domain) {
			return "APPROVED", "APPROVED"
		}
	case "RKN_TEST":
		if os.Getenv("V42_RKN_TEST_OPT_IN") != "yes" || target.Domain == "" {
			return "SKIPPED", "OPTIONAL_OPT_IN_MISSING"
		}
		item, err := approvedPublicTarget(os.Getenv("V42_APPROVED_RKN_TEST_TARGETS"), target.ID, "domain", func(s string) bool { return validPublicHost(s, true) })
		if err != nil {
			return "UNKNOWN", "INVALID_OPTIONAL_INVENTORY"
		}
		if item == target.Domain {
			return "APPROVED", "APPROVED"
		}
	}
	return "SKIPPED", "NO_EXACT_OPTIONAL_APPROVAL"
}

type reviewCollector func(string, exactTarget, bool, string) error

type reviewHistoryLoader func(exactTarget, map[string]string, bool, time.Time) ([]map[string]any, string, error)

const (
	reviewHistorySchema  = "v42-public-review-history-v1"
	reviewHistoryMaxRuns = MaxHistoryRuns
	reviewHistoryMaxJSON = 128 * 1024
	reviewHistoryMaxZIP  = 128 * 1024
)

var (
	reviewRunIDRe   = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	reviewNetworkRe = regexp.MustCompile(`^n-[0-9a-f]{64}$`)
)

func reviewSourceState(status, reason string, count int) map[string]any {
	return map[string]any{"status": status, "reason": reason, "observations": count}
}

func reviewSafeReason(value any, status string) string {
	reason, _ := value.(string)
	switch reason {
	case "NO_APPROVED_TARGETS", "NO_APPROVED_TARGET", "NO_MATCHING_EXTENDED_APPROVAL",
		"INSUFFICIENT_PUBLIC_VANTAGES", "CREATE_PROBE_COUNT_MISMATCH", "POLL_LIMIT",
		"RATE_LIMIT", "HTTP_ERROR", "HTTP_OR_SCHEMA_ERROR", "TIME_BUDGET", "DNS_IP_DIVERGENCE",
		"NOT_APPROVED", "LICENSE_NOT_ACCEPTED", "INVALID_INVENTORY", "INCOMPLETE",
		"API_ERROR", "SCHEMA_OR_PROVENANCE_ERROR", "MIXED_NETWORK_OUTCOMES",
		"REPORTED_METADATA_ONLY", "OBSERVED", "STATUS_ONLY", "SCHEMA_OR_FRESHNESS_ERROR",
		"LIST_MATCH_ONLY", "SCHEMA_OR_CONSISTENCY_ERROR", "CACHED_UNVERIFIED",
		"UNVERIFIED_MEASUREMENT_TIME", "TCP_OBSERVATIONS", "SERVICE_OBSERVATIONS",
		"SERVICE_EVIDENCE_INCOMPLETE", "TCP_EVIDENCE_INCOMPLETE", "INVALID_MEASUREMENT_EVIDENCE",
		"INVALID_MEASUREMENT_OPTIONS":
		return reason
	}
	if status == "OBSERVED" {
		return "OBSERVED"
	}
	return "ADAPTER_OTHER_REASON"
}

// reviewAdapterRows accepts only normalized reports from the invoked adapter,
// preserving observations without publishing network names, IPs, URLs, or raw
// transport responses. Full P6 correlation is deliberately not inferred here.
func reviewAdapterRows(name string, doc map[string]any, target exactTarget) ([]map[string]any, bool) {
	if doc["routing_verdict"] != "UNKNOWN" || doc["attested"] != false || doc["eligible_for_signed_quorum"] != false {
		return nil, false
	}
	out := []map[string]any{}
	appendRow := func(row map[string]any, kind, scope string, auxiliary bool) {
		redacted := map[string]any{"source": name, "target_id": target.ID, "measurement_type": kind, "target_scope": scope, "auxiliary": auxiliary}
		for _, key := range []string{"country", "reported_country", "reported_asn", "measurement_id", "observed_at", "outcome", "http_status", "blocked_list_match", "reported_status", "cached"} {
			if val, ok := row[key]; ok {
				switch val.(type) {
				case string, json.Number, bool, nil:
					redacted[key] = val
				}
			}
		}
		out = append(out, redacted)
	}
	switch name {
	case "GLOBALPING":
		t, _ := doc["target"].(map[string]any)
		if doc["status"] == "SKIPPED" && t == nil {
			return out, true
		}
		if t["id"] != target.ID || t["ip"] != target.IP || t["prefix"] != target.Prefix || t["domain"] != target.Domain {
			return nil, false
		}
		rows, ok := doc["observations"].([]any)
		if !ok || len(rows) > 4 {
			return nil, false
		}
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			if !ok {
				return nil, false
			}
			obsRow := map[string]any{}
			for k, v := range row {
				obsRow[k] = v
			}
			obsRow["measurement_id"], obsRow["observed_at"] = doc["measurement_id"], doc["measurement_updated_at_utc"]
			appendRow(obsRow, "TCP_PING", "EXACT_IP", false)
		}
		if doc["schema"] == "v42-public-globalping-v2" {
			measurements, ok := doc["service_measurements"].([]any)
			if !ok || len(measurements) > 3 {
				return nil, false
			}
			for _, raw := range measurements {
				m, ok := raw.(map[string]any)
				if !ok {
					return nil, false
				}
				kind, _ := m["kind"].(string)
				scope, _ := m["scope"].(string)
				if (kind == "HTTPS" && scope != "EXACT_IP") || ((kind == "DNS_A" || kind == "DNS_AAAA") && scope != "DOMAIN_LEVEL") || (kind != "HTTPS" && kind != "DNS_A" && kind != "DNS_AAAA") {
					return nil, false
				}
				if m["observations"] == nil && m["status"] == "UNKNOWN" {
					continue
				}
				rows, ok := m["observations"].([]any)
				if !ok || len(rows) > 4 {
					return nil, false
				}
				for _, raw := range rows {
					row, ok := raw.(map[string]any)
					if !ok {
						return nil, false
					}
					obsRow := map[string]any{}
					for k, v := range row {
						obsRow[k] = v
					}
					obsRow["measurement_id"], obsRow["observed_at"] = m["measurement_id"], m["updated_at"]
					appendRow(obsRow, kind, scope, false)
				}
			}
		}
	case "OONI":
		rows, ok := doc["observations"].([]any)
		if !ok || len(rows) > 40 {
			return nil, false
		}
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			if !ok || row["target_id"] != target.ID || row["target_url"] != "https://"+target.Domain+"/" {
				return nil, false
			}
			appendRow(row, "WEB_CONNECTIVITY", "DOMAIN_LEVEL", false)
		}
	case "CHEBURCHECK", "RKN_TEST":
		if doc["observation"] == nil {
			return out, true
		}
		row, ok := doc["observation"].(map[string]any)
		if !ok || (row["target"] != target.Domain && (name != "CHEBURCHECK" || row["target"] != target.IP)) {
			return nil, false
		}
		appendRow(row, "REPORTED_METADATA", "Auxiliary only", true)
	case "VPN_GATE_VOLUNTEER":
		rows, ok := doc["observations"].([]any)
		if !ok {
			if doc["observations"] == nil {
				return out, true
			}
			return nil, false
		}
		if len(rows) > 16 {
			return nil, false
		}
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			if !ok {
				return nil, false
			}
			if tid, ok := row["target_id"].(string); ok && tid != "" && tid != target.ID {
				return nil, false
			}
			kind, _ := row["measurement_type"].(string)
			if kind == "" {
				kind = "TCP_CONNECT"
			}
			scope, _ := row["target_scope"].(string)
			if scope == "" {
				scope = "EXACT_IP"
			}
			appendRow(row, kind, scope, false)
		}
	default:
		return nil, false
	}
	return out, true
}

func reviewNumberInt(val any) (int, bool) {
	switch v := val.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

func reviewNetworkPseudonym(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if reviewNetworkRe.MatchString(trimmed) {
		return trimmed
	}
	sum := sha256.Sum256([]byte(trimmed))
	return fmt.Sprintf("n-%x", sum)
}

func reviewRawRowsToCorrelated(name string, doc map[string]any, target exactTarget) []CorrelatedObservation {
	out := []CorrelatedObservation{}
	upstream := name
	if u, ok := doc["upstream_source"].(string); ok && strings.TrimSpace(u) != "" {
		upstream = strings.ToUpper(strings.TrimSpace(u))
	}
	makeObs := func(row map[string]any, kind, scope string, aux bool, fallbackID, fallbackTS string) CorrelatedObservation {
		obs := CorrelatedObservation{
			SchemaVersion:    ReachabilityObservationSchema,
			Source:           name,
			UpstreamSource:   upstream,
			TargetID:         target.ID,
			TargetScope:      scope,
			MeasurementType:  kind,
			Auxiliary:        aux,
			AdapterValidated: true,
			Attested:         false,
		}
		if scope == "EXACT_IP" {
			obs.TargetIP = target.IP
			obs.TargetDomain = target.Domain
			obs.TargetPort = 443
		} else if scope == "DOMAIN_LEVEL" {
			obs.TargetDomain = target.Domain
		}
		if mid, ok := row["measurement_id"].(string); ok && mid != "" {
			obs.MeasurementID = mid
		} else {
			obs.MeasurementID = fallbackID
		}
		if ts, ok := row["observed_at"].(string); ok && ts != "" {
			obs.ObservedAt = ts
		} else {
			obs.ObservedAt = fallbackTS
		}
		if endTS, ok := row["observation_end"].(string); ok && endTS != "" {
			obs.ObservationEnd = endTS
		} else {
			obs.ObservationEnd = obs.ObservedAt
		}
		if c, ok := row["country"].(string); ok && c != "" {
			obs.Country = strings.ToUpper(strings.TrimSpace(c))
		} else if c, ok := row["reported_country"].(string); ok && c != "" {
			obs.Country = strings.ToUpper(strings.TrimSpace(c))
		}
		if asn, ok := reviewNumberInt(row["reported_asn"]); ok {
			obs.ReportedASN = asn
		}
		if netName, ok := row["network"].(string); ok && netName != "" {
			obs.NetworkIdentity = reviewNetworkPseudonym(netName)
		} else if netID, ok := row["network_identity"].(string); ok && netID != "" {
			obs.NetworkIdentity = reviewNetworkPseudonym(netID)
		}
		if res, ok := row["result"].(string); ok && res != "" {
			obs.Result = res
		} else if res, ok := row["outcome"].(string); ok && res != "" {
			obs.Result = res
		} else if res, ok := row["reported_status"].(string); ok && res != "" {
			obs.Result = res
		}
		if hs, ok := reviewNumberInt(row["http_status"]); ok {
			obs.HTTPStatus = &hs
		}
		if kind == "HTTPS" && obs.HTTPStatus != nil {
			var certPtr *bool
			if cv, ok := row["certificate_hostname_and_trust_reported"].(bool); ok {
				certPtr = &cv
			}
			if certPtr != nil {
				obs.Result = NormalizeHTTPResult(obs.Result, *obs.HTTPStatus, certPtr)
			}
		}
		return obs
	}

	switch name {
	case "GLOBALPING":
		mid, _ := doc["measurement_id"].(string)
		ts, _ := doc["measurement_updated_at_utc"].(string)
		if rows, ok := doc["observations"].([]any); ok {
			for idx, raw := range rows {
				if row, ok := raw.(map[string]any); ok {
					obsMid := mid
					if obsMid != "" {
						obsMid = fmt.Sprintf("%s-p%d", mid, idx)
					}
					out = append(out, makeObs(row, "TCP_PING", "EXACT_IP", false, obsMid, ts))
				}
			}
		}
		if doc["schema"] == "v42-public-globalping-v2" {
			if measurements, ok := doc["service_measurements"].([]any); ok {
				for mIdx, raw := range measurements {
					m, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					kind, _ := m["kind"].(string)
					scope, _ := m["scope"].(string)
					mmid, _ := m["measurement_id"].(string)
					mts, _ := m["updated_at"].(string)
					if rows, ok := m["observations"].([]any); ok {
						for idx, r := range rows {
							if row, ok := r.(map[string]any); ok {
								obsMid := mmid
								if obsMid != "" {
									obsMid = fmt.Sprintf("%s-s%d-p%d", mmid, mIdx, idx)
								}
								out = append(out, makeObs(row, kind, scope, false, obsMid, mts))
							}
						}
					}
				}
			}
		}
	case "OONI":
		if rows, ok := doc["observations"].([]any); ok {
			for _, raw := range rows {
				if row, ok := raw.(map[string]any); ok {
					out = append(out, makeObs(row, "WEB_CONNECTIVITY", "DOMAIN_LEVEL", false, "", ""))
				}
			}
		}
	case "CHEBURCHECK", "RKN_TEST":
		if row, ok := doc["observation"].(map[string]any); ok {
			out = append(out, makeObs(row, "REPORTED_METADATA", "Auxiliary only", true, "", ""))
		}
	case "VPN_GATE_VOLUNTEER":
		if rows, ok := doc["observations"].([]any); ok {
			for _, raw := range rows {
				if row, ok := raw.(map[string]any); ok {
					kind, _ := row["measurement_type"].(string)
					if kind == "" {
						kind = "TCP_CONNECT"
					}
					scope, _ := row["target_scope"].(string)
					if scope == "" {
						scope = "EXACT_IP"
					}
					out = append(out, makeObs(row, kind, scope, false, "", ""))
				}
			}
		}
	}
	return out
}

func projectGlobalpingRow(row map[string]any, projected bool) (map[string]any, error) {
	netName, _ := row["network"].(string)
	netName = strings.TrimSpace(netName)
	if netName == "" {
		return nil, fmt.Errorf("missing network")
	}
	if projected && !reviewNetworkRe.MatchString(netName) {
		return nil, fmt.Errorf("network not pseudonymized")
	}
	country, _ := row["country"].(string)
	if country != "RU" && country != "DE" {
		return nil, fmt.Errorf("invalid country")
	}
	outcome, _ := row["outcome"].(string)
	if outcome == "" {
		return nil, fmt.Errorf("missing outcome")
	}
	asn, ok := reviewNumberInt(row["reported_asn"])
	if !ok {
		return nil, fmt.Errorf("invalid asn")
	}
	out := map[string]any{
		"country":      country,
		"reported_asn": asn,
		"network":      reviewNetworkPseudonym(netName),
		"outcome":      outcome,
	}
	for _, k := range []string{"complete", "tcp_connected", "tls_handshake_observed", "certificate_hostname_and_trust_reported", "redirect_response", "approved_ipv4_present", "http_status", "dns_status", "answer_count", "destination_ip", "requested_hostname", "ipv6_transport", "record_type"} {
		if v, exists := row[k]; exists {
			out[k] = v
		}
	}
	return out, nil
}

func projectGlobalpingForHistory(doc map[string]any, target exactTarget, extended bool, projected bool) (map[string]any, error) {
	schema, _ := doc["schema"].(string)
	if schema == "" {
		schema = "v42-public-globalping-v1"
	}
	if schema != "v42-public-globalping-v1" && schema != "v42-public-globalping-v2" {
		return nil, fmt.Errorf("invalid globalping schema")
	}
	if schema == "v42-public-globalping-v2" && !extended {
		return nil, fmt.Errorf("extended not approved")
	}
	status, _ := doc["status"].(string)
	if status != "OBSERVED" && status != "UNKNOWN" && status != "SKIPPED" {
		return nil, fmt.Errorf("invalid globalping status")
	}
	res := map[string]any{
		"schema":                     schema,
		"source":                     "globalping",
		"classification":             "PUBLIC_DIAGNOSTIC_ONLY",
		"target":                     map[string]any{"id": target.ID, "ip": target.IP, "prefix": target.Prefix, "domain": target.Domain},
		"status":                     status,
		"routing_verdict":            "UNKNOWN",
		"attested":                   false,
		"eligible_for_signed_quorum": false,
	}
	if mid, ok := doc["measurement_id"].(string); ok && mid != "" {
		res["measurement_id"] = mid
	}
	if ts, ok := doc["measurement_created_at_utc"].(string); ok && ts != "" {
		res["measurement_created_at_utc"] = ts
	}
	if ts, ok := doc["measurement_updated_at_utc"].(string); ok && ts != "" {
		res["measurement_updated_at_utc"] = ts
	}
	rawRows, _ := doc["observations"].([]any)
	projRows := make([]any, 0, len(rawRows))
	for _, r := range rawRows {
		m, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid row")
		}
		pr, err := projectGlobalpingRow(m, projected)
		if err != nil {
			return nil, err
		}
		projRows = append(projRows, pr)
	}
	res["observations"] = projRows
	if schema == "v42-public-globalping-v2" {
		if ts, ok := doc["tcp_status"].(string); ok {
			res["tcp_status"] = ts
		}
		rawSvc, _ := doc["service_measurements"].([]any)
		projSvc := make([]any, 0, len(rawSvc))
		for _, s := range rawSvc {
			sm, ok := s.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid service measurement")
			}
			sRows, _ := sm["observations"].([]any)
			pSRows := make([]any, 0, len(sRows))
			for _, r := range sRows {
				m, ok := r.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("invalid service row")
				}
				pr, err := projectGlobalpingRow(m, projected)
				if err != nil {
					return nil, err
				}
				pSRows = append(pSRows, pr)
			}
			entry := map[string]any{
				"kind":         sm["kind"],
				"scope":        sm["scope"],
				"status":       sm["status"],
				"observations": pSRows,
			}
			if mid, ok := sm["measurement_id"].(string); ok && mid != "" {
				entry["measurement_id"] = mid
			}
			if ts, ok := sm["created_at"].(string); ok && ts != "" {
				entry["created_at"] = ts
			}
			if ts, ok := sm["updated_at"].(string); ok && ts != "" {
				entry["updated_at"] = ts
			}
			projSvc = append(projSvc, entry)
		}
		res["service_measurements"] = projSvc
	}
	return res, nil
}

func buildReviewHistoryDocument(gpDoc map[string]any, target exactTarget, pin map[string]string, extended bool, runID, sourceSHA string) map[string]any {
	if !sha40Re.MatchString(pin["release_commit"]) || !sha64Re.MatchString(pin["manifest_sha256"]) {
		return nil
	}
	if !reviewRunIDRe.MatchString(runID) || !sha40Re.MatchString(sourceSHA) {
		return nil
	}
	projected, err := projectGlobalpingForHistory(gpDoc, target, extended, false)
	if err != nil {
		return nil
	}
	return map[string]any{
		"schema":        reviewHistorySchema,
		"snapshot":      pin,
		"target":        map[string]any{"id": target.ID, "ip": target.IP, "prefix": target.Prefix, "domain": target.Domain},
		"run_id":        runID,
		"source_commit": sourceSHA,
		"report":        projected,
	}
}

func validateReviewHistoryDocument(doc map[string]any, target exactTarget, pin map[string]string, extended bool) (map[string]any, string, error) {
	if doc["schema"] != reviewHistorySchema {
		return nil, "", fmt.Errorf("invalid history schema")
	}
	snap, ok := doc["snapshot"].(map[string]any)
	if !ok || snap["release_commit"] != pin["release_commit"] || snap["manifest_sha256"] != pin["manifest_sha256"] {
		return nil, "", fmt.Errorf("snapshot mismatch")
	}
	tgt, ok := doc["target"].(map[string]any)
	if !ok || tgt["id"] != target.ID || tgt["ip"] != target.IP || tgt["prefix"] != target.Prefix || tgt["domain"] != target.Domain {
		return nil, "", fmt.Errorf("target mismatch")
	}
	runID, _ := doc["run_id"].(string)
	sourceSHA, _ := doc["source_commit"].(string)
	if !reviewRunIDRe.MatchString(runID) || !sha40Re.MatchString(sourceSHA) {
		return nil, "", fmt.Errorf("invalid history identity")
	}
	rep, ok := doc["report"].(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("missing report")
	}
	projected, err := projectGlobalpingForHistory(rep, target, extended, true)
	if err != nil {
		return nil, "", err
	}
	return projected, runID, nil
}

func loadLocalReviewHistory(path string, target exactTarget, pin map[string]string, extended bool) ([]map[string]any, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "NO_COMPATIBLE_HISTORY", nil
		}
		return nil, "UNKNOWN", err
	}
	if len(raw) == 0 || len(raw) > reviewHistoryMaxJSON {
		return nil, "UNKNOWN", fmt.Errorf("history file size out of bounds")
	}
	val, err := probeJSON(raw)
	if err != nil {
		return nil, "UNKNOWN", err
	}
	var docs []map[string]any
	switch v := val.(type) {
	case map[string]any:
		docs = []map[string]any{v}
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				docs = append(docs, m)
			}
		}
	default:
		return nil, "UNKNOWN", fmt.Errorf("invalid history json")
	}
	out := make([]map[string]any, 0, len(docs))
	for _, doc := range docs {
		if len(out) >= reviewHistoryMaxRuns {
			break
		}
		proj, _, err := validateReviewHistoryDocument(doc, target, pin, extended)
		if err != nil {
			continue
		}
		out = append(out, proj)
	}
	if len(out) == 0 {
		return nil, "NO_COMPATIBLE_HISTORY", nil
	}
	return out, "AVAILABLE", nil
}

func readHistoryZipBytes(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > reviewHistoryMaxZIP {
		return nil, fmt.Errorf("history zip size out of bounds")
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) != 1 || zr.File[0].Name != "history.json" || zr.File[0].FileInfo().IsDir() {
		return nil, fmt.Errorf("invalid history zip contents")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	body, err := io.ReadAll(io.LimitReader(rc, reviewHistoryMaxJSON+1))
	if err != nil || len(body) == 0 || len(body) > reviewHistoryMaxJSON {
		return nil, fmt.Errorf("invalid history json size")
	}
	val, err := probeJSON(body)
	if err != nil {
		return nil, err
	}
	doc, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("history json not object")
	}
	return doc, nil
}

func loadGitHubReviewHistory(ctx context.Context, api pubgen.APIFunc, client *http.Client, target exactTarget, pin map[string]string, extended bool, now time.Time) ([]map[string]any, string, error) {
	token := os.Getenv("GH_TOKEN")
	runID := os.Getenv("GITHUB_RUN_ID")
	if token == "" || !reviewRunIDRe.MatchString(runID) {
		return nil, "UNAVAILABLE", nil
	}
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	const repo = "repos/SpeedeMiner/Geoip-ru-server"
	runsDoc, err := api(fmt.Sprintf("%s/actions/workflows/v42-public-reachability-review.yml/runs?branch=main&status=success&per_page=%d", repo, reviewHistoryMaxRuns))
	if err != nil {
		return nil, "PARTIAL", nil
	}
	runs, _ := runsDoc["workflow_runs"].([]any)
	reports := make([]map[string]any, 0, reviewHistoryMaxRuns)
	failed := false
	for _, r := range runs {
		row, ok := r.(map[string]any)
		if !ok {
			continue
		}
		ridNum, ok := reviewNumberInt(row["id"])
		if !ok {
			continue
		}
		rid := strconv.Itoa(ridNum)
		if rid == runID {
			continue
		}
		createdStr, _ := row["created_at"].(string)
		created, err := ParseStrictTimestamp(createdStr)
		if err != nil || created.After(now) || now.Sub(created) > DefaultFreshnessTTL {
			continue
		}
		if row["head_branch"] != "main" || row["status"] != "completed" || row["conclusion"] != "success" {
			continue
		}
		artsDoc, err := api(fmt.Sprintf("%s/actions/runs/%s/artifacts?per_page=10", repo, rid))
		if err != nil {
			failed = true
			continue
		}
		arts, _ := artsDoc["artifacts"].([]any)
		for _, a := range arts {
			art, ok := a.(map[string]any)
			if !ok || art["name"] != "v42-public-review-history-"+rid || art["expired"] != false {
				continue
			}
			aid, ok := reviewNumberInt(art["id"])
			if !ok || aid <= 0 {
				continue
			}
			zipURL := fmt.Sprintf("https://api.github.com/%s/actions/artifacts/%d/zip", repo, aid)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, zipURL, nil)
			if err != nil {
				failed = true
				continue
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Accept", "application/vnd.github+json")
			resp, err := client.Do(req)
			if err != nil {
				failed = true
				continue
			}
			var raw []byte
			if resp.StatusCode == http.StatusFound {
				loc := resp.Header.Get("Location")
				resp.Body.Close()
				u, uerr := url.Parse(loc)
				if uerr != nil || u.Scheme != "https" || (!strings.HasSuffix(u.Hostname(), ".blob.core.windows.net") && !strings.HasSuffix(u.Hostname(), ".actions.githubusercontent.com")) {
					failed = true
					continue
				}
				req2, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
				if err != nil {
					failed = true
					continue
				}
				resp2, err := client.Do(req2)
				if err != nil {
					failed = true
					continue
				}
				raw, err = io.ReadAll(io.LimitReader(resp2.Body, reviewHistoryMaxZIP+1))
				resp2.Body.Close()
				if err != nil {
					failed = true
					continue
				}
			} else if resp.StatusCode == http.StatusOK {
				raw, err = io.ReadAll(io.LimitReader(resp.Body, reviewHistoryMaxZIP+1))
				resp.Body.Close()
				if err != nil {
					failed = true
					continue
				}
			} else {
				resp.Body.Close()
				failed = true
				continue
			}
			doc, err := readHistoryZipBytes(raw)
			if err != nil {
				failed = true
				continue
			}
			proj, _, err := validateReviewHistoryDocument(doc, target, pin, extended)
			if err != nil {
				continue
			}
			reports = append(reports, proj)
		}
	}
	if failed {
		return reports, "PARTIAL", nil
	}
	if len(reports) > 0 {
		return reports, "AVAILABLE", nil
	}
	return reports, "NO_COMPATIBLE_HISTORY", nil
}

func summarizeReviewGroup(g GroupCorrelationResult) map[string]any {
	windows := make([]map[string]any, 0, len(g.Windows))
	for _, w := range g.Windows {
		windows = append(windows, map[string]any{
			"start":            w.Start,
			"end":              w.End,
			"ru_reported_asns": w.RUReportedASNs,
			"foreign_control":  w.ForeignControl != nil,
		})
	}
	return map[string]any{
		"target_id":                   g.TargetID,
		"target_scope":                g.TargetScope,
		"measurement_type":            g.MeasurementType,
		"level":                       g.Level,
		"status":                      g.Status,
		"unique_reported_asns":        g.UniqueReportedASNs,
		"independent_mechanisms":      g.IndependentMechanisms,
		"mechanisms":                  g.Mechanisms,
		"foreign_control":             g.ForeignControl,
		"ru_result":                   g.RUResult,
		"reasons":                     g.Reasons,
		"raw_observation_count":       g.RawObservationCount,
		"effective_independent_count": g.EffectiveRUComponents,
		"subscriber_quorum_status":    "UNATTESTED_PUBLIC_ONLY",
		"collapsed_observations":      g.CollapsedObservations,
		"repeated":                    g.Level == "L3" || g.Level == "L4",
		"windows":                     windows,
		"rejected":                    len(g.Rejected),
		"deduplicated":                len(g.Deduplicated),
		"conflict_detected":           g.ConflictDetected,
		"stale_rejected_count":        g.StaleRejectedCount,
		"unavailable_rejected_count":  g.UnavailableRejectedCnt,
	}
}

func buildReachabilityReview(raw, id string, now time.Time, pinLoader func() (map[string]string, error), collect reviewCollector) map[string]any {
	rep, _ := buildReachabilityReviewWithHistory(raw, id, func() time.Time { return now }, pinLoader, collect, nil)
	return rep
}

func buildReachabilityReviewWithHistory(raw, id string, clock func() time.Time, pinLoader func() (map[string]string, error), collect reviewCollector, historyLoader reviewHistoryLoader) (map[string]any, map[string]any) {
	now := clock().UTC()
	target, reason := selectReviewTarget(raw, id, now)
	sources := map[string]map[string]any{}
	for _, name := range reviewSources {
		sources[name] = reviewSourceState("SKIPPED", reason, 0)
	}
	observations, auxiliary := []map[string]any{}, []map[string]any{}
	counts := map[string]map[string]int{
		"EXACT_IP":       {"observations": 0, "rejected": 0, "deduplicated": 0},
		"DOMAIN_LEVEL":   {"observations": 0, "rejected": 0, "deduplicated": 0},
		"Auxiliary only": {"observations": 0, "rejected": 0, "deduplicated": 0},
	}
	rep := map[string]any{
		"schema": "v42-public-reachability-review-v1", "evidence_schema": ReachabilityObservationSchema,
		"correlation_schema": ReachabilityCorrelationSchema, "mode": "PUBLIC_DIAGNOSTIC_ONLY",
		"as_of": now.UTC().Format(time.RFC3339Nano), "status": "SKIPPED", "reason": reason,
		"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
		"target": nil, "snapshot": nil, "extended_globalping": "NOT_APPROVED", "sources": sources,
		"history": map[string]any{"status": "SKIPPED", "artifacts": 0},
		"counts":  counts, "observations": observations, "auxiliary": auxiliary, "groups": []map[string]any{},
		"unique_reported_asns": 0, "confirmed_access_networks": 0, "rejected_artifacts": 0,
		"parameters":     map[string]int{"max_age_hours": 48, "repeat_hours": 6, "control_minutes": 30},
		"recommendation": "Manual review only; no change to DIRECT/PROXY, HOLD or registries.",
		"ooni_attribution": map[string]string{
			"name": "Open Observatory of Network Interference", "license": ooniLicense,
			"url": "https://github.com/ooni/license/blob/master/data/LICENSE.md",
		},
	}
	if target == nil {
		if reason == "INVALID_APPROVED_INVENTORY" {
			rep["status"] = "UNKNOWN"
		}
		return rep, nil
	}
	rep["status"], rep["reason"] = "UNKNOWN", "RELEASE_PIN_UNAVAILABLE"
	scopes := []string{"EXACT_IP"}
	if target.Domain != "" {
		scopes = append(scopes, "DOMAIN_LEVEL")
	}
	rep["target"] = map[string]any{"target_id": target.ID, "target_scopes": scopes}
	pin, err := pinLoader()
	if err != nil || !sha40Re.MatchString(pin["release_commit"]) || !sha64Re.MatchString(pin["manifest_sha256"]) {
		return rep, nil
	}
	rep["snapshot"] = pin
	rep["reason"] = "INSUFFICIENT_OR_CONFLICTING_EVIDENCE"
	ext, err := findExactTarget(os.Getenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS"), target.ID)
	extended := err == nil && ext != nil && *ext == *target && target.Domain != ""
	if extended {
		rep["extended_globalping"] = "APPROVED"
	}
	dir, err := os.MkdirTemp("", "v42-public-review-private-")
	if err != nil {
		rep["reason"] = "ADAPTER_ERROR"
		return rep, nil
	}
	defer os.RemoveAll(dir)

	correlatedObs := make([]CorrelatedObservation, 0)
	var gpDoc map[string]any
	gpRowsCount := 0
	for _, name := range reviewSources {
		if name != "GLOBALPING" && name != "VPN_GATE_VOLUNTEER" {
			state, reason := optionalReviewApproval(name, *target)
			if state != "APPROVED" {
				sources[name] = reviewSourceState(state, reason, 0)
				continue
			}
		}
		path := filepath.Join(dir, name+".json")
		if err := collect(name, *target, extended, path); err != nil {
			sources[name] = reviewSourceState("UNKNOWN", "ADAPTER_PROCESS_FAILURE", 0)
			continue
		}
		rawBytes, err := os.ReadFile(path)
		if err != nil || len(rawBytes) > maxProbeBodyBytes {
			sources[name] = reviewSourceState("UNKNOWN", "SCHEMA_OR_ADAPTER_ERROR", 0)
			continue
		}
		value, err := probeJSON(rawBytes)
		doc, ok := value.(map[string]any)
		status, _ := doc["status"].(string)
		if err != nil || !ok || (status != "UNKNOWN" && status != "OBSERVED" && status != "SKIPPED" && status != "UNAVAILABLE" && status != "COMPLETED") {
			sources[name] = reviewSourceState("UNKNOWN", "SCHEMA_OR_ADAPTER_ERROR", 0)
			continue
		}
		rows, valid := reviewAdapterRows(name, doc, *target)
		if !valid {
			sources[name] = reviewSourceState("UNKNOWN", "SCHEMA_OR_ADAPTER_ERROR", 0)
			continue
		}
		sources[name] = reviewSourceState(status, reviewSafeReason(doc["reason"], status), len(rows))
		for _, row := range rows {
			if row["auxiliary"] == true {
				auxiliary = append(auxiliary, row)
				counts["Auxiliary only"]["observations"]++
			} else {
				observations = append(observations, row)
				if sc, ok := row["target_scope"].(string); ok && counts[sc] != nil {
					counts[sc]["observations"]++
				}
			}
		}
		cObs := reviewRawRowsToCorrelated(name, doc, *target)
		correlatedObs = append(correlatedObs, cObs...)
		if name == "GLOBALPING" && len(rows) > 0 {
			gpDoc = doc
			gpRowsCount = len(rows)
		}
	}

	// Assess freshness after live collection, not against the start of the review.
	now = clock().UTC()
	rep["as_of"] = now.Format(time.RFC3339Nano)

	var savedHistory map[string]any
	if gpRowsCount > 0 && gpDoc != nil {
		savedHistory = buildReviewHistoryDocument(gpDoc, *target, pin, extended, os.Getenv("GITHUB_RUN_ID"), os.Getenv("GITHUB_SHA"))
		if historyLoader != nil {
			prior, state, herr := historyLoader(*target, pin, extended, now.UTC())
			if herr != nil {
				rep["history"] = map[string]any{"status": "UNKNOWN", "artifacts": 0}
			} else {
				if state != "AVAILABLE" && state != "PARTIAL" && state != "NO_COMPATIBLE_HISTORY" && state != "UNAVAILABLE" {
					state = "UNKNOWN"
				}
				for _, priorDoc := range prior {
					correlatedObs = append(correlatedObs, reviewRawRowsToCorrelated("GLOBALPING", priorDoc, *target)...)
				}
				rep["history"] = map[string]any{"status": state, "artifacts": len(prior)}
			}
		} else {
			rep["history"] = map[string]any{"status": "NO_COMPATIBLE_HISTORY", "artifacts": 0}
		}
	}

	snapPin := SnapshotPin{ReleaseSHA: pin["release_commit"], ManifestSHA256: pin["manifest_sha256"]}
	corr, err := CorrelateReachability(snapPin, now.UTC(), correlatedObs, nil)
	if err != nil {
		rep["reason"] = "CORRELATION_LIMIT_OR_SCHEMA"
		rep["observations"], rep["auxiliary"] = observations, auxiliary
		return rep, savedHistory
	}

	// Evaluate anti-flap trend via ReachabilityHistoryStore when observations exist.
	flapDetected := false
	if store, serr := NewReachabilityHistoryStore(snapPin, target.ID, MaxHistoryRuns); serr == nil && len(corr.Groups) > 0 {
		for idx, g := range corr.Groups {
			for wIdx, w := range g.Windows {
				store.Append(HistoryRunRecord{
					RunID:       fmt.Sprintf("g%d-w%d", idx, wIdx),
					AsOf:        w.End,
					Snapshot:    snapPin,
					TargetID:    target.ID,
					GroupStatus: g.Status,
					RUResult:    g.RUResult,
					Level:       g.Level,
				})
			}
		}
		if len(store.Records()) > 0 {
			trend := store.EvaluateTrend(now.UTC(), DefaultFreshnessTTL, DefaultRepeatGap, DefaultMinStableStreak)
			flapDetected = trend.FlapDetected
			if hMap, ok := rep["history"].(map[string]any); ok {
				hMap["trend"] = trend
			}
		}
	}

	groupSummaries := make([]map[string]any, 0, len(corr.Groups))
	uniqueASNs := 0
	for _, g := range corr.Groups {
		summary := summarizeReviewGroup(g)
		groupSummaries = append(groupSummaries, summary)
		if g.UniqueReportedASNs > uniqueASNs {
			uniqueASNs = g.UniqueReportedASNs
		}
		if c := counts[g.TargetScope]; c != nil {
			c["rejected"] += len(g.Rejected)
			c["deduplicated"] += len(g.Deduplicated)
		}
	}
	rep["groups"] = groupSummaries
	rep["unique_reported_asns"] = uniqueASNs
	rep["observations"], rep["auxiliary"] = observations, auxiliary

	nonAuxFailed := false
	for _, name := range reviewSources {
		if name == "CHEBURCHECK" || name == "RKN_TEST" {
			continue
		}
		if sources[name]["status"] == "UNKNOWN" {
			nonAuxFailed = true
			break
		}
	}
	if corr.Status == "CORROBORATED_PUBLIC_EVIDENCE" && !nonAuxFailed && !flapDetected {
		rep["status"] = "CORROBORATED_PUBLIC_EVIDENCE"
		rep["reason"] = "PUBLIC_EVIDENCE_ONLY"
	} else if flapDetected {
		rep["status"] = "UNKNOWN"
		rep["reason"] = "FLAP_DETECTED"
	}
	return rep, savedHistory
}

func formatReachabilityReviewMarkdown(rep map[string]any) string {
	var md strings.Builder
	fmt.Fprintf(&md, "# P7 public reachability review (advisory only)\n\nStatus: **%s** (%s)\nReference UTC: %s\n\nRouting verdict: UNKNOWN; attested: false; signed quorum: false.\n\n",
		rep["status"], rep["reason"], rep["as_of"])
	if h, ok := rep["history"].(map[string]any); ok {
		fmt.Fprintf(&md, "History: %v (%v artifacts)\n\n", h["status"], h["artifacts"])
	}
	md.WriteString("| Source | Status | Reason | Rows |\n| --- | --- | --- | ---: |\n")
	if sources, ok := rep["sources"].(map[string]map[string]any); ok {
		for _, name := range reviewSources {
			state := sources[name]
			fmt.Fprintf(&md, "| %s | %s | %s | %v |\n", name, state["status"], state["reason"], state["observations"])
		}
	}
	if groups, ok := rep["groups"].([]map[string]any); ok && len(groups) > 0 {
		md.WriteString("\n| Scope | Protocol | Level | Status | RU ASNs | Mechanisms | Control | Repeat |\n| --- | --- | --- | --- | ---: | ---: | --- | --- |\n")
		for _, g := range groups {
			fmt.Fprintf(&md, "| %v | %v | %v | %v | %v | %v | %v | %v |\n",
				g["target_scope"], g["measurement_type"], g["level"], g["status"],
				g["unique_reported_asns"], g["independent_mechanisms"], g["foreign_control"], g["repeated"])
		}
	}
	fmt.Fprintf(&md, "\n%v\n", rep["recommendation"])
	return md.String()
}

// RunReachabilityReview selects a single approved target, binds it to the
// release manifest, correlates P6 public evidence (L0-L4, TTL 48h, anti-flap),
// and persists review.json, review.md, and bounded history.json.
func RunReachabilityReview(ctx context.Context, outDir, targetID string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	var currentPin map[string]string
	pinLoader := func() (map[string]string, error) {
		if os.Getenv("GH_TOKEN") == "" {
			return nil, fmt.Errorf("release pin credential unavailable")
		}
		pin, err := loadReviewPin(pubgen.DefaultAPI)
		if err == nil {
			currentPin = pin
		}
		return pin, err
	}
	historyLoader := func(target exactTarget, pin map[string]string, extended bool, now time.Time) ([]map[string]any, string, error) {
		if localPath := os.Getenv("V42_REVIEW_HISTORY_FILE"); localPath != "" {
			return loadLocalReviewHistory(localPath, target, pin, extended)
		}
		return loadGitHubReviewHistory(ctx, pubgen.DefaultAPI, nil, target, pin, extended, now)
	}
	rep, savedHistory := buildReachabilityReviewWithHistory(os.Getenv("V42_APPROVED_PROBE_TARGETS"), targetID, time.Now, pinLoader, func(name string, target exactTarget, extended bool, path string) error {
		switch name {
		case "GLOBALPING":
			raw, err := json.Marshal([]exactTarget{target})
			if err != nil {
				return err
			}
			extendedRaw := ""
			if extended {
				extendedRaw = string(raw)
			}
			ctx, cancel := context.WithTimeout(ctx, 210*time.Second)
			defer cancel()
			report := collectGlobalping(ctx, publicProbeClient(nil, 8*time.Second), string(raw), extendedRaw, target.ID, waitGlobalping)
			return writeReportJSON(path, report)
		case "VPN_GATE_VOLUNTEER":
			vpnDir, err := os.MkdirTemp("", "v42-vpn-review-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(vpnDir)
			rawTarget, err := json.Marshal([]exactTarget{target})
			if err != nil {
				return err
			}
			os.Setenv("V41_TARGETS_JSON", string(rawTarget))
			if currentPin != nil {
				os.Setenv("V41_RELEASE_COMMIT", currentPin["release_commit"])
				os.Setenv("V41_MANIFEST_SHA256", currentPin["manifest_sha256"])
			}
			if os.Getenv("V41_PROFILE_SOURCE") == "" {
				os.Setenv("V41_PROFILE_SOURCE", "vpnobratno")
			}
			if os.Getenv("V41_MAX_ATTEMPTS") == "" {
				os.Setenv("V41_MAX_ATTEMPTS", "6")
			}
			if err := RunVPNGatePrepare(vpnDir, path); err != nil {
				return err
			}
			if _, statErr := os.Stat(filepath.Join(vpnDir, "measure.json")); statErr == nil {
				return RunVPNGateMeasure(vpnDir, path)
			}
			return nil
		case "CHEBURCHECK":
			return RunCheburcheck(ctx, nil, target.ID, false, path)
		case "RKN_TEST":
			return RunRKNTest(ctx, nil, target.ID, path)
		case "OONI":
			return RunExternalSources(ctx, nil, target.ID, path)
		default:
			return fmt.Errorf("unknown adapter")
		}
	}, historyLoader)
	if err := writeReportJSON(filepath.Join(outDir, "review.json"), rep); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "review.md"), []byte(formatReachabilityReviewMarkdown(rep)), 0o600); err != nil {
		return err
	}
	if savedHistory != nil {
		rawHist, err := json.Marshal(savedHistory)
		if err == nil && len(rawHist)+1 <= reviewHistoryMaxJSON {
			if err := os.WriteFile(filepath.Join(outDir, "history.json"), append(rawHist, '\n'), 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}
