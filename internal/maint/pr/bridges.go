package pr

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/ghclient"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

func readJSONMap(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return maintstate.DecodeStateJSONStrict(raw)
}
func writeJSON(path string, value any) error {
	if path == "" {
		return fmt.Errorf("output path is required")
	}
	return fileutil.WriteJSONAtomic(path, value, 0o644)
}
func DecodeStateJSONStrict(raw []byte) (map[string]any, error) {
	return maintstate.DecodeStateJSONStrict(raw)
}
func decodeFixtureJSON(raw []byte, dst any) error { return maintstate.DecodeFixtureJSON(raw, dst) }
func StateFingerprint(value map[string]any) (string, error) {
	return maintstate.StateFingerprint(value)
}
func CanonicalStateBytes(value map[string]any) ([]byte, error) {
	return maintstate.CanonicalStateBytes(value)
}
func researchText(value any) string          { return maintasn.ResearchText(value) }
func researchTime(value any) time.Time       { return maintasn.ResearchTime(value) }
func researchStrings(values ...any) []string { return maintasn.ResearchStrings(values...) }
func ensureMap(parent map[string]any, key string) map[string]any {
	return maintstate.EnsureMap(parent, key)
}
func toAnyStringMap(values map[string]string) map[string]any {
	return maintstate.ToAnyStringMap(values)
}
func parseAsOfTime(raw string, now func() time.Time) (time.Time, error) {
	return maintstate.ParseAsOfTime(raw, now)
}
func persistStateIfChanged(path string, value map[string]any, before []byte, now time.Time) (bool, error) {
	writer := func(path string, value map[string]any) error {
		if maintstate.StateVersionPath(path) {
			return maintasn.WriteResearchState(path, value)
		}
		return writeJSON(path, value)
	}
	return maintstate.PersistStateIfChanged(path, value, before, now, writer)
}
func planningASN(value any) (uint32, bool)           { return planning.PlanningASN(value) }
func planningISODate(value string) (time.Time, bool) { return planning.PlanningISODate(value) }
func admissionPolicyClassForTSV(value string) string {
	return planning.AdmissionPolicyClassForTSV(value)
}
func loadAdmissionResearchState(path string) (map[string]any, error) {
	return planning.LoadAdmissionResearchState(path)
}
func telegramSyncAction(report planning.TelegramCIDRReport, local []string, now time.Time) (map[string]any, error) {
	return planning.TelegramSyncAction(report, local, now)
}
func telegramSyncContents(original string, actions []map[string]any, now time.Time) (string, error) {
	return planning.TelegramSyncContents(original, actions, now)
}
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
func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for k := range values {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func telegramTestReport(now time.Time) planning.TelegramCIDRReport {
	cidrs := telegramTestCIDRs()
	sort.Strings(cidrs)
	return planning.TelegramCIDRReport{Schema: "v42-telegram-cidr-audit-v1", Status: "DRIFT", GeneratedAt: now.UTC().Format(time.RFC3339), OfficialURL: "https://core.telegram.org/resources/cidr.txt", UpstreamCount: len(cidrs), UpstreamCIDRs: cidrs, Advisory: true}
}
func appendSummaryMarkdown(path, content string) error {
	if path == "" || content == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func stateInt(value any) int                     { return maintstate.StateInt(value) }
func planningDecode[T any](value any) (T, error) { return planning.PlanningDecode[T](value) }

const DefaultMaxAdmissionBatchASNs = planning.DefaultMaxAdmissionBatchASNs
const telegramPlanFile = "v41-telegram-official-cidrs.txt"
const companyPlanFile = "geoip_RU_company_asns.tsv"
const companyTXTPlanFile = "geoip_RU_company_asns.txt"
const policyPlanFile = "geoip_RU_company_asn_policy.tsv"
const overlayPlanFile = "v42-verified-service-overlay.tsv"

type reviewSpec struct {
	file, dateCol, identifiers, required string
	advisory, nonEmpty                   bool
}

var reviewSpecs = func() []reviewSpec {
	specs := planning.ReviewSpecs()
	out := make([]reviewSpec, len(specs))
	for i, s := range specs {
		out[i] = reviewSpec{s.File, s.DateCol, s.Identifiers, s.Required, s.Advisory, s.NonEmpty}
	}
	return out
}()
var planningImmutableFiles = planning.PlanningImmutableFiles()
var planningCoverageFiles = planning.PlanningCoverageFiles()

func validateTelegramSyncAction(action map[string]any, now time.Time) error {
	return planning.ValidateTelegramSyncAction(action, now)
}

// admissionGitHubClient never follows redirects carrying a writer credential.
func admissionGitHubClient() *http.Client {
	return ghclient.AdmissionHTTPClient()
}

func validAdmissionRepo(repo string) bool {
	return ghclient.ValidAdmissionRepo(repo)
}

func admissionGitHubGET(client *http.Client, repo, suffix, token string, dest any) (int, error) {
	if !validAdmissionRepo(repo) {
		return 0, fmt.Errorf("invalid repository")
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repo+suffix, nil)
	if err != nil {
		return 0, fmt.Errorf("invalid API request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("GitHub API unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("GitHub API status %d", resp.StatusCode)
	}
	const maxBody = 4 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return resp.StatusCode, fmt.Errorf("GitHub API response unavailable or oversized")
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return resp.StatusCode, fmt.Errorf("invalid GitHub API response")
	}
	return resp.StatusCode, nil
}

// RunAdmissionPRPreflight checks the actual repository push permission.
func RunAdmissionPRPreflight(repo string) map[string]any {
	return admissionPRPreflight(repo, strings.TrimSpace(os.Getenv("AUTO_ADMISSION_TOKEN")), admissionGitHubClient())
}

func admissionPRPreflight(repo, token string, client *http.Client) map[string]any {
	doc := map[string]any{
		"repository": repo,
		"token_ok":   false,
		"reason":     "missing_auto_admission_token",
	}
	if token == "" {
		return doc
	}
	var meta struct {
		Permissions struct {
			Push bool `json:"push"`
		} `json:"permissions"`
	}
	status, err := admissionGitHubGET(client, repo, "", token, &meta)
	switch {
	case status == http.StatusUnauthorized:
		doc["reason"] = "token_expired_or_revoked_401"
	case status == http.StatusForbidden:
		doc["reason"] = "token_insufficient_permissions_403"
	case err != nil && status == http.StatusOK:
		doc["reason"] = "token_preflight_invalid_response"
	case err != nil:
		doc["reason"] = "token_preflight_api_error"
	case !meta.Permissions.Push:
		doc["reason"] = "token_insufficient_permissions_403"
	default:
		doc["token_ok"] = true
		doc["reason"] = "ok"
	}
	return doc
}

// RunAdmissionPRReconcile checks open managed PRs in both writer branches.
// Publication/state lifecycle reconciliation must also be completed before enabling writers.
func RunAdmissionPRReconcile(mode, repo, outPath string) error {
	doc, err := admissionPRLocks(mode, repo, strings.TrimSpace(os.Getenv("GH_TOKEN")), admissionGitHubClient())
	if err != nil {
		return err
	}
	return writeJSON(outPath, doc)
}

func admissionPRLocks(mode, repo, token string, client *http.Client) (map[string]any, error) {
	if !validAdmissionRepo(repo) || token == "" {
		return nil, fmt.Errorf("repository and read-only GH_TOKEN required for managed PR reconciliation")
	}
	if mode != "reconcile" && mode != "reconcile-maintenance" {
		return nil, fmt.Errorf("unknown reconciliation mode")
	}
	owner, _, _ := strings.Cut(repo, "/")
	numbers := []int{}
	for _, branch := range []string{"auto/v42-asn-admission", "auto/v42-maintenance-actions"} {
		var prs []struct {
			Number int    `json:"number"`
			State  string `json:"state"`
			Head   struct {
				Ref string `json:"ref"`
			} `json:"head"`
		}
		suffix := "/pulls?state=open&per_page=100&head=" + url.QueryEscape(owner+":"+branch)
		if _, err := admissionGitHubGET(client, repo, suffix, token, &prs); err != nil {
			return nil, err
		}
		if prs == nil {
			return nil, fmt.Errorf("invalid managed PR list")
		}
		for _, pr := range prs {
			if pr.Number <= 0 || pr.State != "open" || pr.Head.Ref != branch {
				return nil, fmt.Errorf("unexpected managed PR metadata")
			}
			numbers = append(numbers, pr.Number)
		}
	}
	var number any
	if len(numbers) > 0 {
		number = numbers[0]
	}
	return map[string]any{
		"schema":           1,
		"mode":             mode,
		"checked_at":       time.Now().UTC().Format(time.RFC3339),
		"active_pr_locked": len(numbers) > 0,
		"active_pr_number": number,
		"active_prs":       numbers,
	}, nil
}

type asnMonitorTarget struct {
	asn                                                  uint32
	layer, group, class, country, entity, evidence, note string
	excluded                                             map[string]bool
}

func readASNMonitorTargets(dataDir string) ([]asnMonitorTarget, map[uint32]bool, error) {
	targets, guards, err := maintasn.ReadASNMonitorTargets(dataDir)
	if err != nil {
		return nil, nil, err
	}
	out := make([]asnMonitorTarget, 0, len(targets))
	for _, t := range targets {
		out = append(out, asnMonitorTarget{asn: t.ASN, layer: t.Layer, group: t.Group, class: t.Class, country: t.Country, entity: t.Entity, evidence: t.Evidence, note: t.Note, excluded: t.Excluded})
	}
	return out, guards, nil
}
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return fileutil.WriteAtomicFile(path, data, mode)
}
func remoteBranchSHA(git func(...string) *exec.Cmd, remote, branch string) (string, bool, error) {
	return ghclient.RemoteBranchSHA(git, remote, branch)
}
func loadMaintenanceActionsState(path string) (map[string]any, error) {
	defaultState := func() map[string]any {
		return map[string]any{"schema": "v42-maintenance-actions-v1", "rules_version": planning.RulesVersion(), "state_version": 0, "batches": map[string]any{}, "actions": map[string]any{}}
	}
	if path == "" {
		return defaultState(), nil
	}
	state, err := readJSONMap(path)
	if os.IsNotExist(err) {
		return defaultState(), nil
	}
	if err != nil {
		return nil, err
	}
	if state["schema"] != "v42-maintenance-actions-v1" {
		return nil, fmt.Errorf("invalid maintenance actions state schema %v", state["schema"])
	}
	if _, ok := state["batches"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid maintenance actions state: missing batches object")
	}
	if _, ok := state["actions"].(map[string]any); !ok {
		return nil, fmt.Errorf("invalid maintenance actions state: missing actions object")
	}
	if state["state_version"] == nil {
		state["state_version"] = 0
	}
	return state, nil
}

type ASNAdmissionPlanOptions = planning.ASNAdmissionPlanOptions

func RunASNAdmissionPlanWithOptions(opts ASNAdmissionPlanOptions) error {
	return planning.RunASNAdmissionPlanWithOptions(opts)
}

const planningBYOIPFile = "v41-reviewed-corporate-byoip.tsv"
const planningRetentionFile = "v41-temporary-release-retention.tsv"
const planningRegionalFile = "v41-regional-admission-exclusions.tsv"
const planningRules = "v42-auto-research-v3-lineage-go-advisory"

func MaintenanceTelegramActions(plan map[string]any) []map[string]any {
	return maintenanceTelegramActions(plan)
}
func MaintenanceAutoMergeEligibleAt(plan map[string]any, now time.Time) bool {
	return maintenanceAutoMergeEligibleAt(plan, now)
}
