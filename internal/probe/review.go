package probe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
			row["measurement_id"], row["observed_at"] = doc["measurement_id"], doc["measurement_updated_at_utc"]
			appendRow(row, "TCP_PING", "EXACT_IP", false)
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
					row["measurement_id"], row["observed_at"] = m["measurement_id"], m["updated_at"]
					appendRow(row, kind, scope, false)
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
	default:
		return nil, false
	}
	return out, true
}

func buildReachabilityReview(raw, id string, now time.Time, pinLoader func() (map[string]string, error), collect reviewCollector) map[string]any {
	target, reason := selectReviewTarget(raw, id, now)
	sources := map[string]map[string]any{}
	for _, name := range reviewSources {
		sources[name] = reviewSourceState("SKIPPED", reason, 0)
	}
	observations, auxiliary := []map[string]any{}, []map[string]any{}
	rep := map[string]any{
		"schema": "v42-public-reachability-review-v1", "mode": "PUBLIC_DIAGNOSTIC_ONLY",
		"as_of": now.UTC().Format(time.RFC3339Nano), "status": "SKIPPED", "reason": reason,
		"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
		"target": nil, "snapshot": nil, "extended_globalping": "NOT_APPROVED", "sources": sources,
		"history":      map[string]any{"status": "SKIPPED", "artifacts": 0},
		"observations": observations, "auxiliary": auxiliary, "groups": []any{},
		"confirmed_access_networks": 0, "recommendation": "Manual review only; no change to DIRECT/PROXY, HOLD or registries.",
		"ooni_attribution": map[string]string{"name": "Open Observatory of Network Interference", "license": ooniLicense, "url": "https://github.com/ooni/license/blob/master/data/LICENSE.md"},
	}
	if target == nil {
		if reason == "INVALID_APPROVED_INVENTORY" {
			rep["status"] = "UNKNOWN"
		}
		return rep
	}
	rep["status"], rep["reason"] = "UNKNOWN", "RELEASE_PIN_UNAVAILABLE"
	scopes := []string{"EXACT_IP"}
	if target.Domain != "" {
		scopes = append(scopes, "DOMAIN_LEVEL")
	}
	rep["target"] = map[string]any{"target_id": target.ID, "target_scopes": scopes}
	pin, err := pinLoader()
	if err != nil || !sha40Re.MatchString(pin["release_commit"]) || !sha64Re.MatchString(pin["manifest_sha256"]) {
		return rep
	}
	rep["snapshot"] = pin
	rep["reason"] = "CORRELATION_INCOMPLETE"
	ext, err := findExactTarget(os.Getenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS"), target.ID)
	extended := err == nil && ext != nil && *ext == *target && target.Domain != ""
	if extended {
		rep["extended_globalping"] = "APPROVED"
	}
	dir, err := os.MkdirTemp("", "v42-public-review-private-")
	if err != nil {
		rep["reason"] = "ADAPTER_ERROR"
		return rep
	}
	defer os.RemoveAll(dir)
	for _, name := range reviewSources {
		if name == "VPN_GATE_VOLUNTEER" {
			sources[name] = reviewSourceState("UNKNOWN", "VPN_MEASUREMENT_NOT_IMPLEMENTED", 0)
			continue
		}
		if name != "GLOBALPING" {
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
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > maxProbeBodyBytes {
			sources[name] = reviewSourceState("UNKNOWN", "SCHEMA_OR_ADAPTER_ERROR", 0)
			continue
		}
		value, err := probeJSON(raw)
		doc, ok := value.(map[string]any)
		status, _ := doc["status"].(string)
		if err != nil || !ok || (status != "UNKNOWN" && status != "OBSERVED" && status != "SKIPPED" && status != "UNAVAILABLE") {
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
			} else {
				observations = append(observations, row)
			}
		}
	}
	rep["observations"], rep["auxiliary"] = observations, auxiliary
	rep["history"] = map[string]any{"status": "UNAVAILABLE", "artifacts": 0}
	return rep
}

// RunReachabilityReview selects a single approved target, binds it to the
// release manifest and records real adapter outcomes. No signed quorum,
// route changes or cross-source agreement is inferred from partial evidence.
func RunReachabilityReview(ctx context.Context, outDir, targetID string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	rep := buildReachabilityReview(os.Getenv("V42_APPROVED_PROBE_TARGETS"), targetID, time.Now().UTC(), func() (map[string]string, error) {
		if os.Getenv("GH_TOKEN") == "" {
			return nil, fmt.Errorf("release pin credential unavailable")
		}
		return loadReviewPin(pubgen.DefaultAPI)
	}, func(name string, target exactTarget, extended bool, path string) error {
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
		case "CHEBURCHECK":
			return RunCheburcheck(ctx, nil, target.ID, false, path)
		case "RKN_TEST":
			return RunRKNTest(ctx, nil, target.ID, path)
		case "OONI":
			return RunExternalSources(ctx, nil, target.ID, path)
		default:
			return fmt.Errorf("unknown adapter")
		}
	})
	if err := writeReportJSON(filepath.Join(outDir, "review.json"), rep); err != nil {
		return err
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# P7 public reachability review (advisory only)\n\nStatus: **%s** (%s)\n\nRouting verdict: UNKNOWN; attested: false; signed quorum: false.\n\n| Source | Status | Reason | Rows |\n| --- | --- | --- | ---: |\n", rep["status"], rep["reason"])
	sources := rep["sources"].(map[string]map[string]any)
	for _, name := range reviewSources {
		state := sources[name]
		fmt.Fprintf(&md, "| %s | %s | %s | %d |\n", name, state["status"], state["reason"], state["observations"])
	}
	return os.WriteFile(filepath.Join(outDir, "review.md"), []byte(md.String()), 0o600)
}
