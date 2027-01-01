package pubgen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	ManifestName = "geoip_RU_v41_release_manifest.json"
	MarkerName   = "geoip_RU_ipverse_snapshot_tag.txt"
	ArtifactName = "geoip-direct-rukzby-v41-candidate"
	RepairPrefix = "v41-generation-repair "
)

var (
	autoTagRe     = regexp.MustCompile(`^geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}$`)
	manualTagRe   = regexp.MustCompile(`^v41\.(0|[1-9][0-9]{0,5})$`)
	sha1Re        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	repoRe        = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	repairNonceRe = regexp.MustCompile(`^[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}$`)
	digitsRunRe   = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	digitsAttRe   = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	artifactMsgRe = regexp.MustCompile(`(?m)^V41-Candidate-Artifact: ([1-9][0-9]{0,19})$`)
	manifestMsgRe = regexp.MustCompile(`(?m)^V41-Manifest-SHA256: ([0-9a-f]{64})$`)

	RollingCommon = []string{
		"geoip_RU.dat",
		"geoip_RU.dat.sha256sum",
		"geoip_RU.srs",
		"geoip_RU.srs.sha256sum",
		"geoip_PRIVATE.srs",
		"geoip_PRIVATE.srs.sha256sum",
		"geoip_RU.mrs",
		"geoip_RU.mrs.sha256sum",
		"geoip_RU.txt",
		"geoip_RU.txt.sha256sum",
		"geoip_RU_v4.txt",
		"geoip_RU_v4.txt.sha256sum",
		"geoip_RU_v6.txt",
		"geoip_RU_v6.txt.sha256sum",
		"geoip_RU_categories.txt",
		"geoip_RU_sources.txt",
		"geoip_RU_source_counts.txt",
		"geoip_RU_category_audit.tsv",
		"geoip_RU_quality_report.txt",
		"geoip_RU_v41_manifest.json",
		"geoip_RU_v41_release_manifest.json",
		"geoip_RU_v41_block_inputs.sha256sum",
		"geoip_RU_v41_source_metrics.tsv",
		"geoip_RU_v41_prefix_provenance.tsv",
		"geoip_RU_v41_blocked_provenance.tsv",
		"geoip_RU_v41_blocked_ip_exclusions.txt",
		"geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum",
		"geoip_RU_company_asn_bgp_prefixes.txt",
		"geoip_RU_company_asn_core_bgp_prefixes.txt",
		"geoip_RU_shared_infrastructure_bgp_prefixes.txt",
		"geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt",
		"geoip_RU_company_asn_policy.tsv",
		"geoip_RU_company_asn_registry.sha256sum",
		"geoip_RU_BY_KZ_rir_registered_prefixes.tsv",
		"geoip_RU_BY_KZ_rir_stats.txt",
		"geoip_RU_BY_KZ_asn_manifest.txt",
		"geoip_RU_company_asn_manifest.tsv",
		"geoip_RU_company_asns.txt",
		"geoip_RU_BY_KZ_asn_stats.txt",
		"geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
		"geoip_RU_registered_asns.txt",
		"geoip_BY_KZ_registered_asns.txt",
		"geoip_RU_blocked_ip_exclusions.txt",
		"geoip_RU_blocked_ip_exclusions.txt.sha256sum",
		"geoip_RU_blocked_review_candidates.tsv",
		"geoip_RU_blocked_source_stats.txt",
		"geoip_RU_blocked_sources.sha256",
		"geoip_RU_input_provenance.tsv",
		"geoip_RU_input_provenance.tsv.sha256sum",
		"geoip_RU_v41_upstream_inputs.sha256sum",
		"antifilter-subnet.lst",
		"geoip_RU_rir_registered_prefixes.txt",
		"geoip_RU_rir_stats.txt",
	}
)

// Generation represents one verified immutable publication generation.
type Generation struct {
	SHA       string
	Digest    string
	RunID     int64
	Attempt   int64
	Tag       string
	SourceSHA string
}

// Token returns the canonical colon-delimited generation identity token.
func (g Generation) Token() string {
	return fmt.Sprintf("%s:%s:%d:%d:%s", g.SHA, g.Digest, g.RunID, g.Attempt, g.Tag)
}

// ValidTag reports whether tag is a valid automatic or manual v41 snapshot tag.
func ValidTag(tag string) bool {
	return autoTagRe.MatchString(tag) || manualTagRe.MatchString(tag)
}

// ValidRepairNonce reports whether nonce matches the repair nonce format.
func ValidRepairNonce(nonce string) bool {
	return repairNonceRe.MatchString(nonce)
}

// RollingPaths returns the rolling release asset inventory for mode ("v42").
func RollingPaths(mode string) ([]string, error) {
	switch mode {
	case "v42":
		out := make([]string, 0, len(RollingCommon)+1)
		out = append(out, RollingCommon...)
		out = append(out, "normalized/manifest.json")
		return out, nil
	default:
		return nil, errors.New("invalid rolling inventory mode")
	}
}

// RollingPathsForCandidate selects the inventory from the release-bound policy,
// not from the presence or absence of advisory files.
func RollingPathsForCandidate(root, mode string) ([]string, error) {
	paths, err := RollingPaths(mode)
	if err != nil {
		return nil, err
	}
	manifest, err := replay.ParseAndValidateReleaseManifest(filepath.Join(root, ManifestName), "", true)
	if err != nil {
		return nil, err
	}
	const policyName = "geoip_RU_v41_manifest.json"
	scope, err := replay.BlockBundleScopeForPolicy(filepath.Join(root, policyName), manifest.Assets[policyName])
	if err != nil {
		return nil, err
	}
	if scope != replay.BundleScopeCoreBlock || mode != "v42" || manifest.Schema != replay.SchemaRIS {
		return nil, errors.New("Core block inventory requires v42 RIS snapshot")
	}
	upstreamScope, err := replay.UpstreamBundleScopeForPolicy(filepath.Join(root, policyName), manifest.Assets[policyName])
	if err != nil {
		return nil, err
	}
	if upstreamScope != replay.BundleScopeNativeUpstream {
		return nil, errors.New("Core upstream inventory requires native v42 RIS snapshot")
	}
	return paths, nil
}

// ManifestGeneration parses and validates release manifest bytes against repo, sha, and tag.
func ManifestGeneration(repo, sha, tag string, raw []byte) (Generation, error) {
	if !repoRe.MatchString(repo) || !sha1Re.MatchString(sha) || !ValidTag(tag) {
		return Generation{}, errors.New("invalid repository, release SHA or snapshot tag")
	}
	if len(raw) == 0 || len(raw) > 16384 {
		return Generation{}, errors.New("invalid release manifest size")
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil || data == nil {
		return Generation{}, errors.New("invalid release manifest")
	}
	source, _ := data["source_commit"].(string)
	runURL, _ := data["workflow_run"].(string)
	attFloat, attOK := data["run_attempt"].(float64)
	urlRe := regexp.MustCompile(`^https://github\.com/` + regexp.QuoteMeta(repo) + `/actions/runs/([1-9][0-9]{0,19})$`)
	m := urlRe.FindStringSubmatch(runURL)
	if !sha1Re.MatchString(source) || len(m) != 2 {
		return Generation{}, errors.New("invalid manifest source commit or workflow run")
	}
	if !attOK || attFloat != float64(int64(attFloat)) || attFloat < 1 || attFloat > 9999999999 {
		return Generation{}, errors.New("invalid manifest run attempt")
	}
	runID, _ := strconv.ParseInt(m[1], 10, 64)
	attempt := int64(attFloat)
	if autoTagRe.MatchString(tag) && tag != fmt.Sprintf("geoip-v41-snapshot-%d.%d", runID, attempt) {
		return Generation{}, errors.New("automatic snapshot tag differs from manifest identity")
	}
	sum := sha256.Sum256(raw)
	return Generation{
		SHA:       sha,
		Digest:    hex.EncodeToString(sum[:]),
		RunID:     runID,
		Attempt:   attempt,
		Tag:       tag,
		SourceSHA: source,
	}, nil
}

// VerifyStagedGeneration binds a staged manifest, marker, tag ref, and workflow run attempt.
func VerifyStagedGeneration(repo, sha, tag string, raw, marker []byte, tagRef, run map[string]any) (Generation, error) {
	gen, err := ManifestGeneration(repo, sha, tag, raw)
	if err != nil {
		return Generation{}, err
	}
	if string(marker) != tag+"\n" {
		return Generation{}, errors.New("snapshot marker differs from selected tag")
	}
	obj, _ := tagRef["object"].(map[string]any)
	if tagRef["ref"] != "refs/tags/"+tag || obj["type"] != "commit" || obj["sha"] != sha {
		return Generation{}, errors.New("snapshot tag does not point to the exact release commit")
	}
	runID, _ := run["id"].(float64)
	runAtt, _ := run["run_attempt"].(float64)
	event, _ := run["event"].(string)
	allowedEvents := map[string]bool{"push": true, "schedule": true, "workflow_dispatch": true}
	if int64(runID) != gen.RunID || int64(runAtt) != gen.Attempt ||
		run["head_sha"] != gen.SourceSHA || run["head_branch"] != "main" ||
		run["path"] != ".github/workflows/geoip-v41.yml" || !allowedEvents[event] {
		return Generation{}, errors.New("manifest is not bound to the originating production workflow attempt")
	}
	if manualTagRe.MatchString(tag) && event != "workflow_dispatch" {
		return Generation{}, errors.New("manual snapshot tag requires a manual production run")
	}
	return gen, nil
}

// VerifyGeneration verifies snapshot manifest equality and delegates to VerifyStagedGeneration.
func VerifyGeneration(repo, sha, tag string, raw, marker, snapshotManifest []byte, tagRef, run map[string]any) (Generation, error) {
	if string(raw) != string(snapshotManifest) {
		return Generation{}, errors.New("snapshot manifest digest differs from release manifest")
	}
	return VerifyStagedGeneration(repo, sha, tag, raw, marker, tagRef, run)
}

// FetchFunc fetches small metadata payloads (<=16 KiB).
type FetchFunc func(url string, timeout time.Duration) ([]byte, error)

// APIFunc queries GitHub REST API and returns a JSON object.
type APIFunc func(path string) (map[string]any, error)

// SnapshotPruneAPI exposes only the GitHub operations needed by PruneSnapshots.
type SnapshotPruneAPI interface {
	ListSnapshotReleases(repo string) ([]map[string]any, error)
	DeleteSnapshotRelease(repo string, id int64) error
	DeleteSnapshotTag(repo, tag string) error
}

// SnapshotPruneFuncs is a function adapter useful for callers and tests.
type SnapshotPruneFuncs struct {
	List    func(repo string) ([]map[string]any, error)
	Release func(repo string, id int64) error
	Tag     func(repo, tag string) error
}

func (f SnapshotPruneFuncs) ListSnapshotReleases(repo string) ([]map[string]any, error) {
	return f.List(repo)
}
func (f SnapshotPruneFuncs) DeleteSnapshotRelease(repo string, id int64) error {
	return f.Release(repo, id)
}
func (f SnapshotPruneFuncs) DeleteSnapshotTag(repo, tag string) error { return f.Tag(repo, tag) }

// SnapshotPruneResult describes one bounded pruning pass.
type SnapshotPruneResult struct {
	Kept      []string `json:"kept"`
	Protected []string `json:"protected"`
	Deleted   []string `json:"deleted"`
	Errors    []string `json:"errors"`
	DryRun    bool     `json:"dry_run"`
}

type pruneRelease struct {
	id             int64
	tag            string
	published      time.Time
	runID, attempt string
}

// PruneSnapshots retains the newest published automatic snapshots and deletes
// at most maxDelete older releases and their tags. Drafts and other tags are ignored.
func PruneSnapshots(repo string, keep, maxDelete int, dryRun bool, protectTags []string, api SnapshotPruneAPI) (SnapshotPruneResult, error) {
	result := SnapshotPruneResult{DryRun: dryRun}
	if !repoRe.MatchString(repo) || keep < 0 || maxDelete < 0 || api == nil {
		return result, errors.New("invalid snapshot pruning options")
	}
	releases, err := api.ListSnapshotReleases(repo)
	if err != nil {
		return result, err
	}
	protected := make(map[string]bool, len(protectTags))
	for _, tag := range protectTags {
		protected[tag] = true
	}
	var eligible []pruneRelease
	for _, raw := range releases {
		tag, _ := raw["tag_name"].(string)
		draft, hasDraft := raw["draft"].(bool)
		if !hasDraft || draft || !autoTagRe.MatchString(tag) {
			continue
		}
		id, ok := numericInt64(raw["id"])
		publishedRaw, _ := raw["published_at"].(string)
		published, parseErr := time.Parse(time.RFC3339, publishedRaw)
		if !ok || id < 1 || parseErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid release metadata", tag))
			continue
		}
		runID, attempt := snapshotTagNumbers(tag)
		eligible = append(eligible, pruneRelease{id: id, tag: tag, published: published, runID: runID, attempt: attempt})
	}
	sort.Slice(eligible, func(i, j int) bool {
		a, b := eligible[i], eligible[j]
		if !a.published.Equal(b.published) {
			return a.published.After(b.published)
		}
		if a.runID != b.runID {
			return numericStringGreater(a.runID, b.runID)
		}
		if a.attempt != b.attempt {
			return numericStringGreater(a.attempt, b.attempt)
		}
		return a.tag > b.tag
	})
	for i, r := range eligible {
		if i < keep {
			result.Kept = append(result.Kept, r.tag)
			continue
		}
		if protected[r.tag] {
			result.Protected = append(result.Protected, r.tag)
		}
	}
	var candidates []pruneRelease
	for i := len(eligible) - 1; i >= 0; i-- {
		r := eligible[i]
		if i < keep || protected[r.tag] {
			continue
		}
		candidates = append(candidates, r)
	}
	if len(candidates) > maxDelete {
		candidates = candidates[:maxDelete]
	}
	for _, r := range candidates {
		if dryRun {
			result.Deleted = append(result.Deleted, r.tag)
			continue
		}
		if err := api.DeleteSnapshotRelease(repo, r.id); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: release delete: %v", r.tag, err))
			continue
		}
		if err := api.DeleteSnapshotTag(repo, r.tag); err != nil && !errors.Is(err, ErrSnapshotTagNotFound) {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: tag delete: %v", r.tag, err))
			continue
		}
		result.Deleted = append(result.Deleted, r.tag)
	}
	return result, nil
}

var ErrSnapshotTagNotFound = errors.New("snapshot tag not found")

func numericInt64(value any) (int64, bool) {
	switch n := value.(type) {
	case float64:
		if n >= 1 && n <= 1<<63-1 && n == float64(int64(n)) {
			return int64(n), true
		}
	case int64:
		if n >= 1 {
			return n, true
		}
	case int:
		if n >= 1 {
			return int64(n), true
		}
	}
	return 0, false
}

func snapshotTagNumbers(tag string) (string, string) {
	part := strings.TrimPrefix(tag, "geoip-v41-snapshot-")
	run, attempt, ok := strings.Cut(part, ".")
	if !ok {
		return "", ""
	}
	return run, attempt
}

func numericStringGreater(a, b string) bool {
	if len(a) != len(b) {
		return len(a) > len(b)
	}
	return a > b
}

// DefaultSnapshotPruneAPI uses gh api for paginated listing and REST DELETE calls.
func DefaultSnapshotPruneAPI() SnapshotPruneAPI {
	return SnapshotPruneFuncs{
		List: func(repo string) ([]map[string]any, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, "gh", "api", "--paginate", "--slurp", "repos/"+repo+"/releases?per_page=100").Output()
			if err != nil {
				return nil, err
			}
			var pages [][]map[string]any
			if err := json.Unmarshal(out, &pages); err != nil {
				return nil, fmt.Errorf("unexpected releases payload: %w", err)
			}
			var all []map[string]any
			for _, page := range pages {
				all = append(all, page...)
			}
			return all, nil
		},
		Release: func(repo string, id int64) error {
			return ghDelete("repos/"+repo+"/releases/"+strconv.FormatInt(id, 10), false)
		},
		Tag: func(repo, tag string) error {
			return ghDelete("repos/"+repo+"/git/refs/tags/"+url.PathEscape(tag), true)
		},
	}
}

func ghDelete(path string, tolerate404 bool) error {
	return ghDeleteWithSleep(path, tolerate404, time.Sleep)
}

var retryDelays = []time.Duration{0, 2 * time.Second, 5 * time.Second, 10 * time.Second}

func transientGitHubError(s string) bool {
	s = strings.ToLower(s)
	for _, status := range []string{"500", "502", "503", "504", "429"} {
		if strings.Contains(s, "http "+status) {
			return true
		}
	}
	if strings.Contains(s, "http 403") {
		return strings.Contains(s, "rate limit") || strings.Contains(s, "secondary rate")
	}
	if regexp.MustCompile(`http 4[0-9][0-9]`).MatchString(s) {
		return false
	}
	for _, message := range []string{
		"timeout",
		"timed out",
		"deadline exceeded",
		"connection reset",
		"connection refused",
		"unexpected eof",
		"unexpected end of json input",
		"broken pipe",
		"tls handshake timeout",
		"client connection lost",
		"server closed idle connection",
		"stream error:",
	} {
		if strings.Contains(s, message) {
			return true
		}
	}
	return false
}

func ghDeleteWithSleep(path string, tolerate404 bool, sleep func(time.Duration)) error {
	return ghDeleteWithRunner(path, tolerate404, sleep, func(ctx context.Context, p string) ([]byte, error) {
		return exec.CommandContext(ctx, "gh", "api", "--method", "DELETE", p).CombinedOutput()
	})
}

func ghDeleteWithRunner(path string, tolerate404 bool, sleep func(time.Duration), run func(context.Context, string) ([]byte, error)) error {
	var last error
	for _, delay := range retryDelays {
		if delay > 0 && sleep != nil {
			sleep(delay)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := run(ctx, path)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		cancel()
		if err == nil {
			return nil
		}
		if tolerate404 && strings.Contains(string(out), "HTTP 404") {
			return ErrSnapshotTagNotFound
		}
		last = fmt.Errorf("gh api DELETE failed: %w: %s", err, strings.TrimSpace(string(out)))
		if !transientGitHubError(last.Error()) {
			return last
		}
	}
	return last
}

// DefaultFetch fetches <=16384 bytes via HTTPS with a custom User-Agent.
func DefaultFetch(fetchURL string, timeout time.Duration) ([]byte, error) {
	return defaultFetchWithBackoff(fetchURL, timeout, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, time.Sleep)
}

func defaultFetchWithBackoff(fetchURL string, timeout time.Duration, retryDelays []time.Duration, sleep func(time.Duration)) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequest(http.MethodGet, fetchURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "GeoIP-v41-generation")
		resp, err := client.Do(req)
		if err != nil {
			if attempt >= len(retryDelays) {
				return nil, err
			}
			if sleep != nil {
				sleep(retryDelays[attempt])
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			status := resp.StatusCode
			_ = resp.Body.Close()
			if !transientFetchStatus(status) || attempt >= len(retryDelays) {
				return nil, fmt.Errorf("HTTP %d fetching %s", status, fetchURL)
			}
			if sleep != nil {
				sleep(retryDelays[attempt])
			}
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > 16384 {
			return nil, errors.New("oversized generation metadata")
		}
		return data, nil
	}
}

func transientFetchStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// DefaultAPI calls `gh api <path>`.
func DefaultAPI(path string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", "api", path).Output()
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(out, &payload); err != nil || payload == nil {
		return nil, errors.New("unexpected GitHub API payload")
	}
	return payload, nil
}

// ReadGeneration loads and verifies a release generation from remote endpoints.
func ReadGeneration(repo, sha, tag string, raw []byte, fetch FetchFunc, api APIFunc) (Generation, error) {
	if fetch == nil {
		fetch = DefaultFetch
	}
	if api == nil {
		api = DefaultAPI
	}
	gen, err := ManifestGeneration(repo, sha, tag, raw)
	if err != nil {
		return Generation{}, err
	}
	base := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s", repo, sha)
	marker, err := fetch(base+"/"+MarkerName, 15*time.Second)
	if err != nil {
		return Generation{}, err
	}
	snapMan, err := fetch(fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, ManifestName), 15*time.Second)
	if err != nil {
		return Generation{}, err
	}
	tagRef, err := api(fmt.Sprintf("repos/%s/git/ref/tags/%s", repo, tag))
	if err != nil {
		return Generation{}, err
	}
	run, err := api(fmt.Sprintf("repos/%s/actions/runs/%d/attempts/%d", repo, gen.RunID, gen.Attempt))
	if err != nil {
		return Generation{}, err
	}
	return VerifyGeneration(repo, sha, tag, raw, marker, snapMan, tagRef, run)
}

// SelectRepairRun picks the unique matching repair workflow dispatch run ID for nonce.
func SelectRepairRun(runs []map[string]any, nonce string) (int64, bool, error) {
	if !ValidRepairNonce(nonce) {
		return 0, false, errors.New("invalid repair nonce")
	}
	var matches []int64
	for _, run := range runs {
		if run["displayTitle"] == RepairPrefix+nonce &&
			run["event"] == "workflow_dispatch" &&
			run["headBranch"] == "main" {
			idF, ok := run["databaseId"].(float64)
			if !ok || idF != float64(int64(idF)) || idF <= 0 {
				return 0, false, errors.New("invalid repair run ID")
			}
			matches = append(matches, int64(idF))
		}
	}
	if len(matches) > 1 {
		return 0, false, errors.New("ambiguous repair dispatch nonce")
	}
	if len(matches) == 0 {
		return 0, false, nil
	}
	return matches[0], true, nil
}

// VerifyCurrentRepair checks that identity matches the live release branch and rolling manifest.
func VerifyCurrentRepair(repo, identity string, fetch FetchFunc, api APIFunc) (Generation, []byte, error) {
	if fetch == nil {
		fetch = DefaultFetch
	}
	if api == nil {
		api = DefaultAPI
	}
	fields := strings.Split(identity, ":")
	if len(fields) != 5 || !repoRe.MatchString(repo) {
		return Generation{}, nil, errors.New("invalid repair identity")
	}
	sha, digest, runID, att, tag := fields[0], fields[1], fields[2], fields[3], fields[4]
	if !sha1Re.MatchString(sha) || !sha256Re.MatchString(digest) ||
		!digitsRunRe.MatchString(runID) || !digitsAttRe.MatchString(att) || !ValidTag(tag) {
		return Generation{}, nil, errors.New("invalid repair identity fields")
	}
	ref, err := api(fmt.Sprintf("repos/%s/git/ref/heads/release", repo))
	if err != nil {
		return Generation{}, nil, err
	}
	obj, _ := ref["object"].(map[string]any)
	if ref["ref"] != "refs/heads/release" || obj["type"] != "commit" || obj["sha"] != sha {
		return Generation{}, nil, errors.New("repair expected release SHA is no longer current")
	}
	raw, err := fetch(fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", repo, sha, ManifestName), 15*time.Second)
	if err != nil {
		return Generation{}, nil, err
	}
	gen, err := ReadGeneration(repo, sha, tag, raw, fetch, api)
	if err != nil {
		return Generation{}, nil, err
	}
	if gen.Token() != identity {
		return Generation{}, nil, errors.New("repair manifest digest or generation differs from dispatch")
	}
	rolling, err := fetch(fmt.Sprintf("https://github.com/%s/releases/download/latest-geoip-client-v41/%s", repo, ManifestName), 15*time.Second)
	if err != nil {
		return Generation{}, nil, err
	}
	if string(rolling) != string(raw) {
		return Generation{}, nil, errors.New("repair requires the same verified rolling manifest")
	}
	return gen, raw, nil
}

// CandidateTag derives the snapshot tag identity for a candidate release manifest.
func CandidateTag(repo string, raw []byte, requested string) (Generation, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Generation{}, err
	}
	runURL, _ := doc["workflow_run"].(string)
	idx := strings.LastIndexByte(runURL, '/')
	runID := runURL
	if idx >= 0 {
		runID = runURL[idx+1:]
	}
	attStr := ""
	if f, ok := doc["run_attempt"].(float64); ok {
		attStr = strconv.FormatInt(int64(f), 10)
	}
	tag := requested
	if tag == "" {
		tag = fmt.Sprintf("geoip-v41-snapshot-%s.%s", runID, attStr)
	}
	return ManifestGeneration(repo, strings.Repeat("0", 40), tag, raw)
}

// DiscoverPending validates an unfinished pending publication commit and returns its metadata map.
func DiscoverPending(repo, sha string, fetch FetchFunc, api APIFunc) (map[string]string, error) {
	if fetch == nil {
		fetch = DefaultFetch
	}
	if api == nil {
		api = DefaultAPI
	}
	if !repoRe.MatchString(repo) || !sha1Re.MatchString(sha) {
		return nil, errors.New("invalid pending commit")
	}
	base := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s", repo, sha)
	marker, err := fetch(base+"/"+MarkerName, 15*time.Second)
	if err != nil {
		return nil, err
	}
	tag := strings.TrimSuffix(string(marker), "\n")
	raw, err := fetch(base+"/"+ManifestName, 15*time.Second)
	if err != nil {
		return nil, err
	}
	gen, err := ManifestGeneration(repo, sha, tag, raw)
	if err != nil {
		return nil, err
	}
	run, err := api(fmt.Sprintf("repos/%s/actions/runs/%d/attempts/%d", repo, gen.RunID, gen.Attempt))
	if err != nil {
		return nil, err
	}
	tagRef, err := api(fmt.Sprintf("repos/%s/git/ref/tags/%s", repo, tag))
	if err != nil {
		return nil, err
	}
	if _, err := VerifyStagedGeneration(repo, sha, tag, raw, marker, tagRef, run); err != nil {
		return nil, err
	}
	commit, err := api(fmt.Sprintf("repos/%s/git/commits/%s", repo, sha))
	if err != nil {
		return nil, err
	}
	parents, _ := commit["parents"].([]any)
	if len(parents) != 1 {
		return nil, errors.New("pending generation does not have exactly one parent")
	}
	pm, _ := parents[0].(map[string]any)
	parent, _ := pm["sha"].(string)
	if !sha1Re.MatchString(parent) {
		return nil, errors.New("pending generation does not have exactly one parent")
	}
	if commit["sha"] != sha {
		return nil, errors.New("pending commit identity differs")
	}
	msg, _ := commit["message"].(string)
	artM := artifactMsgRe.FindAllStringSubmatch(msg, -1)
	digM := manifestMsgRe.FindAllStringSubmatch(msg, -1)
	if len(artM) != 1 || len(digM) != 1 || digM[0][1] != gen.Digest {
		return nil, errors.New("pending commit lacks the original artifact or manifest binding")
	}
	artID := artM[0][1]
	meta, err := api(fmt.Sprintf("repos/%s/actions/artifacts/%s", repo, artID))
	if err != nil {
		return nil, err
	}
	metaID, _ := meta["id"].(float64)
	artNum, _ := strconv.ParseInt(artID, 10, 64)
	expired, expOK := meta["expired"].(bool)
	wfRun, _ := meta["workflow_run"].(map[string]any)
	wfRunID, _ := wfRun["id"].(float64)
	if int64(metaID) != artNum || meta["name"] != ArtifactName || !expOK || expired || int64(wfRunID) != gen.RunID {
		return nil, errors.New("original candidate artifact unavailable or belongs to another run")
	}
	rel, err := api(fmt.Sprintf("repos/%s/git/ref/heads/release", repo))
	if err != nil {
		return nil, err
	}
	relObj, _ := rel["object"].(map[string]any)
	relSHA, _ := relObj["sha"].(string)
	if relSHA != sha && relSHA != parent {
		return nil, errors.New("pending generation has a stale release CAS parent")
	}
	treeObj, _ := commit["tree"].(map[string]any)
	treeSHA, _ := treeObj["sha"].(string)
	if !sha1Re.MatchString(treeSHA) {
		return nil, errors.New("pending generation tree missing")
	}
	tree, err := api(fmt.Sprintf("repos/%s/git/trees/%s", repo, treeSHA))
	if err != nil {
		return nil, err
	}
	if trunc, _ := tree["truncated"].(bool); trunc {
		return nil, errors.New("pending generation tree is truncated")
	}
	mode := "legacy"
	if items, ok := tree["tree"].([]any); ok {
		for _, item := range items {
			if m, ok := item.(map[string]any); ok && m["path"] == "normalized" && m["type"] == "tree" {
				mode = "v42"
				break
			}
		}
	}
	return map[string]string{
		"pending_sha":         sha,
		"pending_tag":         tag,
		"pending_run_id":      strconv.FormatInt(gen.RunID, 10),
		"pending_parent":      parent,
		"pending_artifact_id": artID,
		"pending_mode":        mode,
		"pending_digest":      gen.Digest,
	}, nil
}

func releaseAPI(path string, allowMissing bool) (any, error) {
	return releaseAPIWithSleep(path, allowMissing, time.Sleep)
}

func releaseAPIWithSleep(path string, allowMissing bool, sleep func(time.Duration)) (any, error) {
	var last error
	for _, delay := range retryDelays {
		if delay > 0 {
			sleep(delay)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		cmd := exec.CommandContext(ctx, "gh", "api", path)
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		cancel()
		if err != nil {
			if allowMissing && strings.Contains(stderr.String(), "(HTTP 404)") {
				return nil, nil
			}
			last = fmt.Errorf("release API request failed: %s: %w: %s", path, err, stderr.String())
			if transientGitHubError(last.Error()) {
				continue
			}
			return nil, last
		}
		var out any
		if err := json.Unmarshal([]byte(stdout.String()), &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, last
}

func releaseView(repo, tag string) (map[string]any, error) {
	prefix := fmt.Sprintf("repos/%s/releases", repo)
	rawMeta, err := releaseAPI(prefix+"/tags/"+tag, true)
	if err != nil {
		return nil, err
	}
	var metadata map[string]any
	if rawMeta == nil {
		var matches []map[string]any
		complete := false
		for page := 1; page <= 20; page++ {
			rawRows, err := releaseAPI(fmt.Sprintf("%s?per_page=100&page=%d", prefix, page), false)
			if err != nil {
				return nil, err
			}
			rows, ok := rawRows.([]any)
			if !ok {
				return nil, errors.New("invalid release listing")
			}
			for _, item := range rows {
				if m, ok := item.(map[string]any); ok && m["tag_name"] == tag {
					matches = append(matches, m)
				}
			}
			if len(rows) < 100 {
				complete = true
				break
			}
		}
		if !complete {
			return nil, errors.New("release listing exceeded recovery bound")
		}
		if len(matches) == 0 {
			return nil, nil
		}
		if len(matches) != 1 {
			return nil, errors.New("ambiguous snapshot release tag")
		}
		metadata = matches[0]
	} else {
		var ok bool
		metadata, ok = rawMeta.(map[string]any)
		if !ok {
			return nil, errors.New("invalid release metadata")
		}
	}
	idFloat, idOK := metadata["id"].(float64)
	if !idOK || idFloat != float64(int64(idFloat)) {
		return nil, errors.New("invalid release metadata")
	}
	var assets []any
	complete := false
	for page := 1; page <= 10; page++ {
		rawRows, err := releaseAPI(fmt.Sprintf("%s/%d/assets?per_page=100&page=%d", prefix, int64(idFloat), page), false)
		if err != nil {
			return nil, err
		}
		rows, ok := rawRows.([]any)
		if !ok {
			return nil, errors.New("invalid release asset listing")
		}
		assets = append(assets, rows...)
		if len(rows) < 100 {
			complete = true
			break
		}
	}
	if !complete {
		return nil, errors.New("release asset listing exceeded recovery bound")
	}
	return map[string]any{
		"tagName":      metadata["tag_name"],
		"isDraft":      metadata["draft"],
		"isPrerelease": metadata["prerelease"],
		"assets":       assets,
	}, nil
}

func releaseCommand(repo string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	full := append([]string{"release"}, args...)
	full = append(full, "--repo", repo)
	cmd := exec.CommandContext(ctx, "gh", full...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			fmt.Println("Release write response timed out; verifying remote state")
		} else {
			fmt.Println("Release write response not confirmed; verifying remote state")
		}
	}
}

func assetMap(metadata map[string]any, tag string) (map[string]map[string]any, error) {
	pre, preOK := metadata["isPrerelease"].(bool)
	if metadata["tagName"] != tag || !preOK || pre {
		return nil, errors.New("release metadata tag or prerelease state differs")
	}
	rawAssets, ok := metadata["assets"].([]any)
	if !ok {
		return nil, errors.New("release inventory unavailable")
	}
	out := make(map[string]map[string]any, len(rawAssets))
	for _, item := range rawAssets {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("invalid or duplicate release asset")
		}
		name, ok := m["name"].(string)
		if !ok || name == "" || out[name] != nil {
			return nil, errors.New("invalid or duplicate release asset")
		}
		out[name] = m
	}
	return out, nil
}

func verifyReleaseAsset(repo, tag, path string, asset map[string]any, expected replay.ReleaseAsset) error {
	name := filepath.Base(path)
	sz, szOK := asset["size"].(float64)
	state, hasState := asset["state"].(string)
	if !szOK || sz != float64(expected.Bytes) || (hasState && state != "" && state != "uploaded") {
		return fmt.Errorf("release asset size or upload state mismatch: %s", name)
	}
	if digest, ok := asset["digest"].(string); ok && digest != "" {
		if digest != "sha256:"+expected.SHA256 {
			return fmt.Errorf("release asset digest mismatch: %s", name)
		}
		return nil
	}
	tmp, err := os.MkdirTemp("", "pubgen-asset-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "gh", "release", "download", tag, "--repo", repo, "--pattern", name, "--dir", tmp).Run(); err != nil {
		return err
	}
	got, err := replay.DescribeAsset(filepath.Join(tmp, name), expected.Bytes)
	if err != nil || got != expected {
		return fmt.Errorf("release asset bytes mismatch: %s", name)
	}
	return nil
}

func observeSnapshot(read func() (map[string]any, error), ready func(map[string]any) (bool, error), sleep func(time.Duration), delays []time.Duration) (map[string]any, error) {
	for _, d := range delays {
		if d > 0 {
			sleep(d)
		}
		view, err := read()
		if err != nil {
			return nil, err
		}
		if view != nil {
			ok, err := ready(view)
			if err != nil {
				return nil, err
			}
			if ok {
				return view, nil
			}
		}
	}
	return nil, nil
}

// ReconcileSnapshot implements Wave 2 idempotent snapshot reconciliation (never replaces a published snapshot).
func ReconcileSnapshot(
	tag string,
	paths []string,
	read func() (map[string]any, error),
	create func() error,
	upload func([]string) error,
	publish func() error,
	verify func(string, map[string]any) error,
	sleep func(time.Duration),
) error {
	if sleep == nil {
		sleep = time.Sleep
	}
	if !ValidTag(tag) {
		return errors.New("invalid snapshot tag")
	}
	expected := make(map[string]string, len(paths))
	for _, p := range paths {
		n := filepath.Base(p)
		if expected[n] != "" {
			return errors.New("invalid snapshot inventory")
		}
		expected[n] = p
	}
	if len(expected) == 0 {
		return errors.New("invalid snapshot inventory")
	}
	checked := func(view map[string]any) (map[string]map[string]any, bool, error) {
		assets, err := assetMap(view, tag)
		if err != nil {
			return nil, false, err
		}
		draft, ok := view["isDraft"].(bool)
		if !ok {
			return nil, false, errors.New("invalid snapshot draft state")
		}
		for name := range assets {
			if _, want := expected[name]; !want {
				return nil, false, errors.New("unexpected existing snapshot asset")
			}
		}
		if !draft && len(assets) != len(expected) {
			return nil, false, errors.New("published snapshot inventory differs; refusing mutation")
		}
		return assets, draft, nil
	}
	readyAny := func(view map[string]any) (bool, error) {
		_, _, err := checked(view)
		return err == nil, err
	}
	view, err := observeSnapshot(read, readyAny, sleep, []time.Duration{0, 2 * time.Second, 4 * time.Second})
	if err != nil {
		return err
	}
	stdDelays := []time.Duration{0, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second}
	for attempt := 0; view == nil && attempt < len(retryDelays); attempt++ {
		if attempt > 0 {
			sleep(retryDelays[attempt])
		}
		if err := create(); err != nil && !transientGitHubError(err.Error()) {
			return err
		}
		view, err = observeSnapshot(read, readyAny, sleep, stdDelays)
		if err != nil {
			return err
		}
	}
	if view == nil {
		return errors.New("snapshot creation not observed")
	}
	existing, _, err := checked(view)
	if err != nil {
		return err
	}
	for name, asset := range existing {
		if err := verify(expected[name], asset); err != nil {
			return err
		}
	}
	var missing []string
	for _, p := range paths {
		if _, ok := existing[filepath.Base(p)]; !ok {
			missing = append(missing, p)
		}
	}
	for attempt := 0; len(missing) > 0 && attempt < len(retryDelays); attempt++ {
		if attempt > 0 {
			sleep(retryDelays[attempt])
		}
		if err := upload(missing); err != nil && !transientGitHubError(err.Error()) {
			return err
		}
		view, err = observeSnapshot(read, func(v map[string]any) (bool, error) {
			a, _, err := checked(v)
			if err != nil || len(a) != len(expected) {
				return false, err
			}
			for _, asset := range a {
				if st, ok := asset["state"].(string); ok && st != "" && st != "uploaded" {
					return false, nil
				}
			}
			return true, nil
		}, sleep, stdDelays)
		if err != nil {
			return err
		}
		if view == nil {
			view, err = read()
			if err != nil {
				return err
			}
			if view == nil {
				return errors.New("snapshot draft disappeared")
			}
		}
		cur, _, err := checked(view)
		if err != nil {
			return err
		}
		for name, asset := range cur {
			if err := verify(expected[name], asset); err != nil {
				return err
			}
		}
		missing = nil
		for _, p := range paths {
			if _, ok := cur[filepath.Base(p)]; !ok {
				missing = append(missing, p)
			}
		}
	}
	if len(missing) > 0 {
		return errors.New("snapshot asset write not observed: incomplete inventory")
	}
	view, err = observeSnapshot(read, func(v map[string]any) (bool, error) {
		a, _, err := checked(v)
		return err == nil && len(a) == len(expected), err
	}, sleep, stdDelays)
	if err != nil {
		return err
	}
	if view == nil {
		return errors.New("snapshot asset inventory incomplete")
	}
	existing, draft, err := checked(view)
	if err != nil {
		return err
	}
	for name, p := range expected {
		if err := verify(p, existing[name]); err != nil {
			return err
		}
	}
	for attempt := 0; draft && attempt < len(retryDelays); attempt++ {
		if attempt > 0 {
			sleep(retryDelays[attempt])
		}
		if err := publish(); err != nil && !transientGitHubError(err.Error()) {
			return err
		}
		view, err = observeSnapshot(read, func(v map[string]any) (bool, error) {
			a, d, err := checked(v)
			return err == nil && !d && len(a) == len(expected), err
		}, sleep, stdDelays)
		if err != nil {
			return err
		}
		if view != nil {
			draft = false
		}
	}
	if view == nil {
		return errors.New("snapshot publication not observed")
	}
	existing, draft, err = checked(view)
	if err != nil {
		return err
	}
	if draft {
		return errors.New("snapshot publication not observed")
	}
	if len(existing) != len(expected) {
		return errors.New("final snapshot asset inventory differs")
	}
	for name, p := range expected {
		if err := verify(p, existing[name]); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileSnapshotLive binds ReconcileSnapshot to GitHub Releases & git ls-remote ref check.
func ReconcileSnapshotLive(repo, tag, expectedSHA, manifestPath string, paths []string) error {
	if !repoRe.MatchString(repo) || !ValidTag(tag) {
		return errors.New("invalid repository or snapshot tag")
	}
	expected := make(map[string]replay.ReleaseAsset, len(paths))
	if manifestPath != "" {
		if !sha1Re.MatchString(expectedSHA) {
			return errors.New("Missing staged snapshot SHA")
		}
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			return err
		}
		gen, err := ManifestGeneration(repo, expectedSHA, tag, raw)
		if err != nil {
			return err
		}
		var doc struct {
			Assets map[string]replay.ReleaseAsset `json:"assets"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || doc.Assets == nil {
			return errors.New("invalid release manifest assets")
		}
		for k, v := range doc.Assets {
			expected[k] = v
		}
		expected[filepath.Base(manifestPath)] = replay.ReleaseAsset{
			Bytes:  int64(len(raw)),
			SHA256: gen.Digest,
		}
		if len(expected) != len(paths) {
			return errors.New("local snapshot inventory differs from manifest")
		}
	}
	localAssets := make(map[string]replay.ReleaseAsset, len(paths))
	for _, p := range paths {
		desc, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			return err
		}
		name := filepath.Base(p)
		if len(expected) > 0 {
			want, ok := expected[name]
			if !ok || want != desc {
				return fmt.Errorf("local snapshot asset differs from manifest: %s", name)
			}
		}
		localAssets[p] = desc
	}

	checkRef := func() error {
		if expectedSHA == "" {
			return nil
		}
		ref := "refs/tags/" + tag
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "git", "ls-remote", "--exit-code", "--refs", fmt.Sprintf("https://github.com/%s.git", repo), ref).Output()
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(out)) != expectedSHA+"\t"+ref {
			return errors.New("snapshot tag differs from the staged commit")
		}
		return nil
	}
	read := func() (map[string]any, error) { return releaseView(repo, tag) }
	verify := func(p string, asset map[string]any) error {
		return verifyReleaseAsset(repo, tag, p, asset, localAssets[p])
	}
	beforeWrite := func() (map[string]any, error) {
		if err := checkRef(); err != nil {
			return nil, err
		}
		view, err := read()
		if err != nil || view == nil {
			return view, err
		}
		assets, err := assetMap(view, tag)
		if err != nil {
			return nil, err
		}
		for name, asset := range assets {
			for _, p := range paths {
				if filepath.Base(p) == name {
					if err := verify(p, asset); err != nil {
						return nil, err
					}
					break
				}
			}
		}
		return view, nil
	}
	create := func() error {
		view, err := beforeWrite()
		if err != nil {
			return err
		}
		if view == nil {
			releaseCommand(repo, "create", tag, "--verify-tag", "--latest=false", "--draft",
				"--title", "GeoIP v41 snapshot "+tag,
				"--notes", "Validated snapshot. Existing assets are never replaced.")
		}
		return nil
	}
	upload := func(req []string) error {
		view, err := beforeWrite()
		if err != nil {
			return err
		}
		if view == nil {
			return errors.New("snapshot draft disappeared before upload")
		}
		assets, err := assetMap(view, tag)
		if err != nil {
			return err
		}
		var missing []string
		for _, p := range req {
			if _, ok := assets[filepath.Base(p)]; !ok {
				missing = append(missing, p)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		if draft, _ := view["isDraft"].(bool); !draft {
			return errors.New("refusing to upload to a published snapshot")
		}
		args := append([]string{"upload", tag}, missing...)
		releaseCommand(repo, args...)
		return nil
	}
	publish := func() error {
		view, err := beforeWrite()
		if err != nil {
			return err
		}
		if view == nil {
			return errors.New("snapshot draft inventory differs before publication")
		}
		assets, err := assetMap(view, tag)
		if err != nil || len(assets) != len(paths) {
			return errors.New("snapshot draft inventory differs before publication")
		}
		if draft, _ := view["isDraft"].(bool); draft {
			releaseCommand(repo, "edit", tag, "--draft=false", "--latest=false")
		}
		return nil
	}

	if err := checkRef(); err != nil {
		return err
	}
	if err := ReconcileSnapshot(tag, paths, read, create, upload, publish, verify, nil); err != nil {
		return err
	}
	return checkRef()
}

// RollingFuncs supplies the operations needed for rolling release reconciliation.
type RollingFuncs struct {
	Read   func() (map[string]any, error)
	Create func() error
	Update func() error
	Delete func(int64) error
	Upload func(string) error
	Verify func(string, map[string]any) error
}

// ReconcileRolling replaces only assets that differ, one at a time.
func ReconcileRolling(tag string, paths []string, api RollingFuncs, sleep func(time.Duration)) error {
	if sleep == nil {
		sleep = time.Sleep
	}
	if tag == "" || len(paths) == 0 || api.Read == nil || api.Create == nil || api.Update == nil || api.Delete == nil || api.Upload == nil || api.Verify == nil {
		return errors.New("invalid rolling reconciliation options")
	}
	seen := map[string]bool{}
	for _, p := range paths {
		n := filepath.Base(p)
		if seen[n] {
			return errors.New("duplicate rolling asset name")
		}
		seen[n] = true
	}
	view, err := api.Read()
	if err != nil {
		return err
	}
	for attempt := 0; view == nil && attempt < len(retryDelays); attempt++ {
		if attempt > 0 {
			sleep(retryDelays[attempt])
		}
		err = api.Create()
		if err != nil && !transientGitHubError(err.Error()) {
			return err
		}
		view, err = api.Read()
		if err != nil {
			return err
		}
	}
	if view == nil {
		return errors.New("rolling release creation not observed")
	}
	if draft, ok := view["isDraft"].(bool); !ok || draft {
		return errors.New("rolling release unavailable")
	}
	for attempt := range retryDelays {
		if attempt > 0 {
			sleep(retryDelays[attempt])
		}
		err = api.Update()
		if err == nil {
			break
		}
		if !transientGitHubError(err.Error()) {
			return err
		}
	}
	if err != nil {
		return err
	}
	for _, p := range paths {
		verified := false
		for attempt := range retryDelays {
			if attempt > 0 {
				sleep(retryDelays[attempt])
			}
			view, err = api.Read()
			if err != nil {
				return err
			}
			if view == nil {
				return errors.New("rolling release disappeared")
			}
			assets, err := assetMap(view, tag)
			if err != nil {
				return err
			}
			asset := assets[filepath.Base(p)]
			if asset != nil && api.Verify(p, asset) == nil {
				verified = true
				break
			}
			if asset != nil {
				id, ok := numericInt64(asset["id"])
				if !ok {
					return errors.New("invalid rolling asset id")
				}
				delErr := api.Delete(id)
				if delErr != nil && !errors.Is(delErr, ErrSnapshotTagNotFound) && !transientGitHubError(delErr.Error()) {
					return delErr
				}
				view, err = api.Read()
				if err != nil {
					return err
				}
				if view == nil {
					return errors.New("rolling release disappeared")
				}
				assets, err = assetMap(view, tag)
				if err != nil {
					return err
				}
				if current := assets[filepath.Base(p)]; current != nil {
					currentID, ok := numericInt64(current["id"])
					if !ok {
						return errors.New("invalid rolling asset id")
					}
					if currentID == id {
						continue
					}
					if api.Verify(p, current) == nil {
						verified = true
						break
					}
					continue
				}
			}
			upErr := api.Upload(p)
			if upErr != nil && !transientGitHubError(upErr.Error()) {
				return upErr
			}
			view, err = api.Read()
			if err != nil {
				return err
			}
			if view == nil {
				return errors.New("rolling release disappeared")
			}
			assets, err = assetMap(view, tag)
			if err != nil {
				return err
			}
			if a := assets[filepath.Base(p)]; a != nil && api.Verify(p, a) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return fmt.Errorf("rolling asset not verified: %s", filepath.Base(p))
		}
	}
	view, err = api.Read()
	if err != nil {
		return err
	}
	if view == nil {
		return errors.New("rolling release disappeared")
	}
	assets, err := assetMap(view, tag)
	if err != nil {
		return err
	}
	for _, p := range paths {
		a := assets[filepath.Base(p)]
		if a == nil {
			return fmt.Errorf("rolling asset missing: %s", filepath.Base(p))
		}
		if err := api.Verify(p, a); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileRollingLive binds rolling reconciliation to GitHub and local assets.
func ReconcileRollingLive(repo, root, mode, bodyFile, tag, name string) error {
	if !repoRe.MatchString(repo) || tag == "" || name == "" {
		return errors.New("invalid rolling release options")
	}
	if _, err := os.ReadFile(bodyFile); err != nil {
		return err
	}
	rel, err := RollingPathsForCandidate(root, mode)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(rel))
	local := map[string]replay.ReleaseAsset{}
	for _, p := range rel {
		p = filepath.Join(root, p)
		desc, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			return err
		}
		paths = append(paths, p)
		local[p] = desc
	}
	command := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
		defer cancel()
		args = append(append([]string{"release"}, args...), "--repo", repo)
		out, err := exec.CommandContext(ctx, "gh", args...).CombinedOutput()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("release write failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return ReconcileRolling(tag, paths, RollingFuncs{
		Read: func() (map[string]any, error) { return releaseView(repo, tag) },
		Create: func() error {
			return command("create", tag, "--latest=false", "--title", name, "--notes-file", bodyFile)
		},
		Update: func() error { return command("edit", tag, "--latest=false", "--title", name, "--notes-file", bodyFile) },
		Delete: func(id int64) error {
			return ghDelete("repos/"+repo+"/releases/assets/"+strconv.FormatInt(id, 10), true)
		},
		Upload: func(p string) error { return command("upload", tag, p, "--clobber") },
		Verify: func(p string, a map[string]any) error {
			if a["state"] != "uploaded" || a["digest"] != "sha256:"+local[p].SHA256 {
				return fmt.Errorf("rolling asset state or digest mismatch: %s", filepath.Base(p))
			}
			return verifyReleaseAsset(repo, tag, p, a, local[p])
		},
	}, nil)
}

// VerifyRollingInventory checks every asset in latest-geoip-client-v41 against local files.
func VerifyRollingInventory(repo, root, mode string) error {
	if !repoRe.MatchString(repo) {
		return errors.New("invalid repository")
	}
	const tag = "latest-geoip-client-v41"
	view, err := releaseView(repo, tag)
	if err != nil {
		return err
	}
	if view == nil {
		return errors.New("rolling release unavailable")
	}
	if draft, ok := view["isDraft"].(bool); !ok || draft {
		return errors.New("rolling release unavailable")
	}
	assets, err := assetMap(view, tag)
	if err != nil {
		return err
	}
	paths, err := RollingPathsForCandidate(root, mode)
	if err != nil {
		return err
	}
	for _, rel := range paths {
		p := filepath.Join(root, rel)
		name := filepath.Base(p)
		asset, ok := assets[name]
		if !ok {
			return fmt.Errorf("rolling asset missing: %s", name)
		}
		desc, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			return err
		}
		if err := verifyReleaseAsset(repo, tag, p, asset, desc); err != nil {
			return err
		}
	}
	return nil
}

// RollingAssetPruneAPI exposes only the GitHub operations needed to prune a
// rolling release's assets.
type RollingAssetPruneAPI interface {
	GetRollingRelease(repo, tag string) (map[string]any, error)
	DeleteRollingAsset(repo string, id int64) error
}

// RollingAssetPruneFuncs is a function adapter useful for callers and tests.
type RollingAssetPruneFuncs struct {
	Get    func(repo, tag string) (map[string]any, error)
	Delete func(repo string, id int64) error
}

func (f RollingAssetPruneFuncs) GetRollingRelease(repo, tag string) (map[string]any, error) {
	return f.Get(repo, tag)
}
func (f RollingAssetPruneFuncs) DeleteRollingAsset(repo string, id int64) error {
	return f.Delete(repo, id)
}

// RollingAssetPruneResult describes one deterministic pruning pass.
type RollingAssetPruneResult struct {
	Kept    []string `json:"kept"`
	Deleted []string `json:"deleted"`
	Errors  []string `json:"errors"`
	DryRun  bool     `json:"dry_run"`
}

// PruneRollingAssets removes only release assets outside the candidate's
// canonical rolling inventory. It refuses drafts, missing releases, and
// malformed asset metadata so uncertain assets are never deleted.
func PruneRollingAssets(repo, root, mode string, dryRun bool, api RollingAssetPruneAPI) (RollingAssetPruneResult, error) {
	result := RollingAssetPruneResult{DryRun: dryRun}
	if !repoRe.MatchString(repo) || api == nil {
		return result, errors.New("invalid rolling asset pruning options")
	}
	paths, err := RollingPathsForCandidate(root, mode)
	if err != nil {
		return result, err
	}
	allowed := make(map[string]bool, len(paths))
	for _, p := range paths {
		allowed[filepath.Base(p)] = true
	}
	release, err := api.GetRollingRelease(repo, "latest-geoip-client-v41")
	if err != nil {
		return result, err
	}
	if release == nil || release["tag_name"] != "latest-geoip-client-v41" {
		return result, errors.New("rolling release unavailable")
	}
	if draft, ok := release["draft"].(bool); !ok || draft {
		return result, errors.New("rolling release unavailable")
	}
	assets, ok := release["assets"].([]any)
	if !ok {
		return result, errors.New("invalid rolling release asset inventory")
	}
	for _, raw := range assets {
		asset, ok := raw.(map[string]any)
		if !ok {
			result.Errors = append(result.Errors, "invalid asset metadata")
			continue
		}
		name, nameOK := asset["name"].(string)
		id, idOK := numericInt64(asset["id"])
		if !nameOK || name == "" || !idOK {
			result.Errors = append(result.Errors, "invalid asset metadata")
			continue
		}
		if allowed[name] {
			result.Kept = append(result.Kept, name)
			continue
		}
		if dryRun {
			result.Deleted = append(result.Deleted, name)
			continue
		}
		if err := api.DeleteRollingAsset(repo, id); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		result.Deleted = append(result.Deleted, name)
	}
	sort.Strings(result.Kept)
	sort.Strings(result.Deleted)
	sort.Strings(result.Errors)
	return result, nil
}

// DefaultRollingAssetPruneAPI uses gh api to inspect and delete release assets.
func DefaultRollingAssetPruneAPI() RollingAssetPruneAPI {
	return RollingAssetPruneFuncs{
		Get: func(repo, tag string) (map[string]any, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "gh", "api", "repos/"+repo+"/releases/tags/"+url.PathEscape(tag)).Output()
			if err != nil {
				return nil, err
			}
			var release map[string]any
			if err := json.Unmarshal(out, &release); err != nil {
				return nil, fmt.Errorf("unexpected rolling release payload: %w", err)
			}
			id, ok := release["id"].(float64)
			if !ok || id <= 0 || id != float64(int64(id)) {
				return nil, errors.New("invalid rolling release id")
			}
			out, err = exec.CommandContext(ctx, "gh", "api", "--paginate", "--slurp", fmt.Sprintf("repos/%s/releases/%d/assets?per_page=100", repo, int64(id))).Output()
			if err != nil {
				return nil, err
			}
			var pages [][]any
			if err := json.Unmarshal(out, &pages); err != nil {
				return nil, fmt.Errorf("unexpected rolling release assets payload: %w", err)
			}
			assets := []any{}
			for _, page := range pages {
				assets = append(assets, page...)
			}
			release["assets"] = assets
			return release, nil
		},
		Delete: func(repo string, id int64) error {
			return ghDelete("repos/"+repo+"/releases/assets/"+strconv.FormatInt(id, 10), false)
		},
	}
}
