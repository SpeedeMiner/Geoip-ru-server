package maint

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var healthClientFiles = []string{
	"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum",
}

var healthSHA40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var healthSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const rollingHealthTag = "latest-geoip-client-v41"

type healthAPI func(string) (map[string]any, int, error)

// Fetch only the bounded release/client files required by the health monitor.
func healthFetch(rawURL string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-health/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, replay.MaxAssetBytes+1))
	if err != nil || len(b) > replay.MaxAssetBytes {
		return nil, fmt.Errorf("unavailable or oversized health asset")
	}
	return b, nil
}

func healthString(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func healthDigest(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func healthRef(doc map[string]any) string {
	obj, _ := doc["object"].(map[string]any)
	sha := healthString(obj, "sha")
	if obj["type"] != "commit" || !healthSHA40.MatchString(sha) {
		return ""
	}
	return sha
}

// inspectProductionHealth observes the real generation, both releases, the
// client hashes, the IPv6 policy guard, and production run cadence.
func inspectProductionHealth(repo string, now time.Time, fetch pubgen.FetchFunc, api healthAPI) map[string]any {
	status := "HEALTHY"
	issues := []string{}
	add := func(next, issue string) {
		if status == "HEALTHY" {
			status = next
		}
		issues = append(issues, issue)
	}
	expected := map[string]string{}
	report := map[string]any{
		"schema": "v42-production-health-v1", "checked_at": now.Format(time.RFC3339), "repo": repo,
		"recovery_action": "NONE", "generation": "", "publication_generation": "", "snapshot_tag": "",
		"pending_sha": "", "expected_hashes": expected,
		"ipv6_guard": map[string]any{"status": "UNKNOWN", "reason_code": "POLICY_MANIFEST_UNVERIFIED"},
	}
	defer func() {
		report["status"] = status
		report["issues"] = issues
		report["reasons"] = issues
		report["notify_owner"] = status != "HEALTHY" && status != "RUN_IN_PROGRESS"
		report["publication_state"] = "FAILED"
		if status == "HEALTHY" && report["generation"] != "" {
			report["publication_state"] = "VERIFIED"
		}
		sorted := append([]string{}, issues...)
		sort.Strings(sorted)
		raw, _ := json.Marshal([]any{status, sorted})
		report["state_hash"] = healthDigest(raw)[:12]
		report["incident_fingerprint"] = ""
		if status != "HEALTHY" && status != "RUN_IN_PROGRESS" {
			report["incident_fingerprint"] = healthDigest([]byte(fmt.Sprint(status, ":", report["snapshot_tag"])))
		}
	}()

	runs, _, err := api("/actions/workflows/geoip-v41.yml/runs?branch=main&per_page=50")
	active, scheduled := false, false
	if err != nil {
		add("SOURCE_UNAVAILABLE", "production workflow metadata unavailable")
	} else {
		rows, ok := runs["workflow_runs"].([]any)
		latest := ""
		for _, row := range rows {
			run, _ := row.(map[string]any)
			event := healthString(run, "event")
			if (event != "push" && event != "schedule" && event != "workflow_dispatch") || strings.HasPrefix(healthString(run, "display_title"), pubgen.RepairPrefix) {
				continue
			}
			runStatus := healthString(run, "status")
			switch runStatus {
			case "queued", "in_progress", "waiting", "pending", "requested":
				active = true
			}
			if event == "schedule" {
				when, err := time.Parse(time.RFC3339, healthString(run, "created_at"))
				if err == nil && !when.After(now) && now.Sub(when) <= 30*time.Hour {
					scheduled = true
				}
			}
			if latest == "" {
				latest = runStatus
				if runStatus == "completed" && healthString(run, "conclusion") != "success" {
					add("UNKNOWN_FAILURE", "latest production run did not succeed")
				}
			}
		}
		if !ok || latest == "" {
			add("SOURCE_UNAVAILABLE", "no verified production run")
		} else if !scheduled && !active {
			add("SCHEDULE_MISSING", "daily production schedule missing within 30h")
		} else if active && status == "HEALTHY" {
			status = "RUN_IN_PROGRESS"
		}
	}
	report["active_run_in_progress"] = active

	rel, _, relErr := api("/git/ref/heads/release")
	cdn, _, cdnErr := api("/git/ref/heads/cdn")
	relSHA, cdnSHA := healthRef(rel), healthRef(cdn)
	if relErr != nil || cdnErr != nil || relSHA == "" || cdnSHA == "" {
		add("SOURCE_UNAVAILABLE", "release or CDN ref unavailable")
		return report
	}
	pending, code, pendingErr := api("/git/ref/heads/v41-publication-pending")
	if pendingErr == nil {
		pendingSHA := healthRef(pending)
		if pendingSHA == "" {
			add("SOURCE_UNAVAILABLE", "invalid pending publication ref")
		} else {
			report["pending_sha"] = pendingSHA
			add("PUBLISH_FAILED", "publication generation pending")
		}
	} else if code != http.StatusNotFound {
		add("SOURCE_UNAVAILABLE", "pending publication ref unavailable")
	}

	releaseBase := "https://raw.githubusercontent.com/" + repo + "/" + relSHA + "/"
	cdnBase := "https://raw.githubusercontent.com/" + repo + "/" + cdnSHA + "/"
	rollingBase := "https://github.com/" + repo + "/releases/download/" + rollingHealthTag + "/"
	rawManifest, err := fetch(releaseBase+pubgen.ManifestName, 15*time.Second)
	if err != nil || len(rawManifest) > replay.MaxManifestBytes {
		add("SOURCE_UNAVAILABLE", "release manifest unavailable")
		return report
	}
	var manifest replay.ReleaseManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		add("DELIVERY_MISMATCH", "invalid release manifest")
		return report
	}
	inventory, err := replay.ExpectedInventory(manifest.Schema, false)
	if err != nil || len(manifest.Assets) != len(inventory) {
		add("DELIVERY_MISMATCH", "invalid release manifest inventory")
		return report
	}
	for _, name := range inventory {
		spec, ok := manifest.Assets[name]
		if !ok || spec.Bytes <= 0 || spec.Bytes > replay.MaxAssetBytes || !healthSHA256.MatchString(spec.SHA256) {
			add("DELIVERY_MISMATCH", "invalid release manifest asset "+name)
			return report
		}
	}
	marker, err := fetch(releaseBase+pubgen.MarkerName, 15*time.Second)
	tag := strings.TrimSpace(string(marker))
	if err != nil || !pubgen.ValidTag(tag) || string(marker) != tag+"\n" {
		add("PUBLISH_FAILED", "snapshot marker missing or invalid")
		return report
	}
	report["snapshot_tag"] = tag
	snapshotBase := "https://github.com/" + repo + "/releases/download/" + tag + "/"
	gen, err := pubgen.ReadGeneration(repo, relSHA, tag, rawManifest, fetch, func(path string) (map[string]any, error) {
		suffix, ok := strings.CutPrefix(path, "repos/"+repo)
		if !ok {
			return nil, fmt.Errorf("unexpected generation API path")
		}
		doc, _, err := api(suffix)
		return doc, err
	})
	if err != nil {
		add("DELIVERY_MISMATCH", "publication generation identity not verified")
	} else {
		report["publication_generation"] = gen.Token()
	}
	rollingManifest, err := fetch(rollingBase+pubgen.ManifestName, 15*time.Second)
	if err != nil {
		add("SOURCE_UNAVAILABLE", "rolling manifest unavailable")
	} else if !bytes.Equal(rollingManifest, rawManifest) {
		add("DELIVERY_MISMATCH", "rolling manifest differs from release manifest")
	}
	for _, release := range []string{rollingHealthTag, tag} {
		meta, _, err := api("/releases/tags/" + release)
		if err != nil {
			add("SOURCE_UNAVAILABLE", "release metadata unavailable: "+release)
			continue
		}
		if meta["tag_name"] != release || meta["draft"] != false || meta["prerelease"] != false {
			add("PUBLISH_FAILED", "invalid release metadata: "+release)
		}
		assets, _ := meta["assets"].([]any)
		byName := map[string]map[string]any{}
		for _, raw := range assets {
			item, _ := raw.(map[string]any)
			byName[healthString(item, "name")] = item
		}
		for _, name := range healthClientFiles {
			item, ok := byName[name]
			if !ok {
				add("DELIVERY_MISMATCH", "missing asset "+name+" in "+release)
				continue
			}
			if release == rollingHealthTag {
				timestamp := healthString(item, "updated_at")
				if timestamp == "" {
					timestamp = healthString(meta, "published_at")
				}
				when, err := time.Parse(time.RFC3339, timestamp)
				if err != nil || when.After(now) || now.Sub(when) > 30*time.Hour {
					add("RELEASE_STALE", "rolling asset stale or timestamp unavailable: "+name)
				}
			}
		}
	}

	for _, source := range []struct {
		name, base string
		cdn        bool
	}{
		{"release_branch", releaseBase, false},
		{"github_release", rollingBase, false},
		{"snapshot_release", snapshotBase, false},
		{"cdn_branch", cdnBase, true},
		{"jsdelivr", "https://cdn.jsdelivr.net/gh/" + repo + "@cdn/", true},
	} {
		for _, name := range healthClientFiles {
			spec := manifest.Assets[name]
			expected[name] = spec.SHA256
			raw, err := fetch(source.base+name, 15*time.Second)
			if err != nil {
				add("SOURCE_UNAVAILABLE", source.name+":"+name+": unavailable")
				continue
			}
			if int64(len(raw)) != spec.Bytes || healthDigest(raw) != spec.SHA256 {
				next := "DELIVERY_MISMATCH"
				if source.cdn {
					next = "CDN_STALE"
				}
				add(next, source.name+":"+name+": SHA-256 or size mismatch")
			}
		}
	}
	policyName := "geoip_RU_v41_manifest.json"
	policySpec := manifest.Assets[policyName]
	policyRaw, err := fetch(releaseBase+policyName, 15*time.Second)
	if err == nil && int64(len(policyRaw)) == policySpec.Bytes && healthDigest(policyRaw) == policySpec.SHA256 {
		var doc map[string]any
		if json.Unmarshal(policyRaw, &doc) == nil {
			guard, _ := doc["unobserved_non_regional_ipv6_guard"].(map[string]any)
			if guard["status"] == "APPLIED" && guard["reason"] == nil && guard["reason_code"] == nil && (guard["status_code"] == nil || guard["status_code"] == "APPLIED") {
				report["ipv6_guard"] = map[string]any{"status": "APPLIED", "reason_code": nil}
			}
		}
	}
	if report["ipv6_guard"].(map[string]any)["status"] != "APPLIED" {
		add("SOURCE_UNAVAILABLE", "IPv6 guard not verified as APPLIED")
	}
	if status == "HEALTHY" {
		report["generation"] = gen.Token()
	}
	return report
}

// RunHealthCheck checks production read-only and preserves the existing
// incident state. Recovery dispatch and state reconciliation are separate.
func RunHealthCheck(repo, statePath, outPath, summaryPath string) error {
	if !validAdmissionRepo(repo) {
		return fmt.Errorf("invalid repository")
	}
	state, err := readJSONMap(statePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	client := admissionGitHubClient()
	token := strings.TrimSpace(os.Getenv("GH_TOKEN"))
	if token == "" {
		return fmt.Errorf("GH_TOKEN required for production health")
	}
	report := inspectProductionHealth(repo, time.Now().UTC(), healthFetch, func(suffix string) (map[string]any, int, error) {
		var doc map[string]any
		status, err := admissionGitHubGET(client, repo, suffix, token, &doc)
		return doc, status, err
	})
	if state != nil {
		report["previous_incident"] = state["active_incident"]
	}
	if err := writeJSON(outPath, report); err != nil {
		return err
	}
	if summaryPath != "" {
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(f, "## v42 Production Health\n\n- Status: `%s`\n- Checked: `%s`\n", report["status"], report["checked_at"])
		for _, issue := range report["issues"].([]string) {
			if err == nil {
				_, err = fmt.Fprintf(f, "- %s\n", issue)
			}
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}
