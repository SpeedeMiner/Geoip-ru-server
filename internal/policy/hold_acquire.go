package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
)

const (
	HoldStateFile       = "v42-review-state.json"
	HoldStateRef        = "v42-maintenance-state"
	HoldReleaseManifest = "geoip_RU_v41_release_manifest.json"
	HoldDATName         = "geoip_RU.dat"
	HoldCanonicalRepo   = "SpeedeMiner/Geoip-ru-server"
	holdMaxRows         = 25
	holdManifestMax     = 16384
)

var (
	holdAllowedHosts = map[string]bool{
		"api.github.com":            true,
		"raw.githubusercontent.com": true,
	}
	holdRunURLRe = regexp.MustCompile(`^https://github\.com/` + regexp.QuoteMeta(HoldCanonicalRepo) + `/actions/runs/([0-9]+)$`)
)

// HoldContext is the immutable context written to context.json for verified HOLD evaluation.
type HoldContext struct {
	EffectiveAsOf    string            `json:"effective_as_of"`
	PreviousRelease  string            `json:"previous_release"`
	PublishedAt      map[string]string `json:"published_at"`
	ReleaseManifests map[string]string `json:"release_manifests"`
	StateCommit      string            `json:"state_commit"`
	StateSHA256      string            `json:"state_sha256"`
}

// HoldPrepareOptions configures PrepareHoldInputs.
type HoldPrepareOptions struct {
	OutputDir            string
	Repository           string
	PolicyPath           string
	ReplayPolicyManifest string
	Fetch                func(rawURL string, cap int64) ([]byte, error)
	Now                  func() time.Time
}

// HoldReport mirrors the temporary_hold diagnostic object emitted when policy entries are non-empty.
type HoldReport struct {
	Authorized   []string          `json:"authorized"`
	Context      *HoldContext      `json:"context"`
	Denied       map[string]string `json:"denied"`
	PolicySHA256 string            `json:"policy_sha256"`
	Schema       int               `json:"schema"`
}

// DefaultHoldFetch downloads an HTTPS JSON/binary input from api.github.com or raw.githubusercontent.com.
func DefaultHoldFetch(rawURL string, cap int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || !holdAllowedHosts[u.Hostname()] || u.User != nil {
		return nil, errors.New("unexpected HOLD input URL")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Geoip-v42-HOLD")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL != nil {
		final := resp.Request.URL
		if final.Scheme != "https" || !holdAllowedHosts[final.Hostname()] || final.User != nil {
			return nil, errors.New("unexpected HOLD input redirect")
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HOLD input HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > cap {
		return nil, errors.New("oversized downloaded HOLD input")
	}
	return raw, nil
}

func readHoldBounded(path string, cap int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, cap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > cap {
		return nil, errors.New("oversized HOLD input")
	}
	return raw, nil
}

func loadHoldPolicyEntries(policyPath string) (map[string]json.RawMessage, string, error) {
	raw, err := readHoldBounded(policyPath, holdMaxBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]json.RawMessage{}, "", nil
		}
		return nil, "", err
	}
	var doc struct {
		Schema  int                        `json:"schema"`
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := policyUniqueJSON(raw, &doc); err != nil {
		return nil, "", errors.New("invalid HOLD policy schema")
	}
	if err := strictHoldObject(raw, &doc); err != nil || doc.Schema != 1 || doc.Entries == nil {
		return nil, "", errors.New("invalid HOLD policy schema")
	}
	if len(doc.Entries) > holdMaxRows {
		return nil, "", errors.New("invalid or oversized HOLD policy")
	}
	sum := sha256.Sum256(raw)
	return doc.Entries, hex.EncodeToString(sum[:]), nil
}

func parseHoldManifestAsset(raw []byte) (workflowRun string, runAttempt int, datSize int64, datSHA string, err error) {
	var manifest struct {
		WorkflowRun string                     `json:"workflow_run"`
		RunAttempt  int                        `json:"run_attempt"`
		Assets      map[string]json.RawMessage `json:"assets"`
	}
	if err := policyUniqueJSON(raw, &manifest); err != nil {
		return "", 0, 0, "", errors.New("invalid previous DAT manifest binding")
	}
	rawAsset, ok := manifest.Assets[HoldDATName]
	if !ok {
		return "", 0, 0, "", errors.New("invalid previous DAT manifest binding")
	}
	var asset struct {
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	if err := strictHoldObject(rawAsset, &asset); err != nil || asset.Bytes < 1 || asset.Bytes > holdMaxBytes || !holdDigest.MatchString(asset.SHA256) {
		return "", 0, 0, "", errors.New("invalid previous DAT manifest binding")
	}
	return manifest.WorkflowRun, manifest.RunAttempt, asset.Bytes, asset.SHA256, nil
}

func holdContextEqual(a, b HoldContext) bool {
	if a.EffectiveAsOf != b.EffectiveAsOf || a.PreviousRelease != b.PreviousRelease ||
		a.StateCommit != b.StateCommit || a.StateSHA256 != b.StateSHA256 ||
		len(a.ReleaseManifests) != len(b.ReleaseManifests) || len(a.PublishedAt) != len(b.PublishedAt) {
		return false
	}
	for k, v := range a.ReleaseManifests {
		if b.ReleaseManifests[k] != v {
			return false
		}
	}
	for k, v := range a.PublishedAt {
		if b.PublishedAt[k] != v {
			return false
		}
	}
	return true
}

func formatHoldUTC(t time.Time) string {
	return fileutil.FormatUTC(t, true)
}

// PrepareHoldInputs captures and verifies immutable HOLD inputs from published GitHub refs.
// Returns (nil, nil) without network access or creating OutputDir when the HOLD policy is empty.
func PrepareHoldInputs(opts HoldPrepareOptions) (*HoldContext, error) {
	approvals, _, err := loadHoldPolicyEntries(opts.PolicyPath)
	if err != nil {
		return nil, err
	}
	if len(approvals) == 0 {
		return nil, nil
	}
	if opts.Repository != HoldCanonicalRepo {
		return nil, errors.New("HOLD inputs must come from the canonical repository")
	}
	fetch := opts.Fetch
	if fetch == nil {
		fetch = DefaultHoldFetch
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	api := "https://api.github.com/repos/" + opts.Repository
	rawBase := "https://raw.githubusercontent.com/" + opts.Repository

	var expected *HoldContext
	if opts.ReplayPolicyManifest != "" {
		raw, rerr := readHoldBounded(opts.ReplayPolicyManifest, holdMaxBytes)
		if rerr != nil {
			return nil, rerr
		}
		var doc struct {
			TemporaryHold *struct {
				Context *HoldContext `json:"context"`
			} `json:"temporary_hold"`
		}
		if err := policyUniqueJSON(raw, &doc); err != nil {
			return nil, err
		}
		if doc.TemporaryHold == nil || doc.TemporaryHold.Context == nil {
			return nil, nil
		}
		expected = doc.TemporaryHold.Context
	}

	apiJSON := func(path string) (map[string]any, error) {
		raw, ferr := fetch(api+path, holdMaxBytes)
		if ferr != nil {
			return nil, ferr
		}
		var out map[string]any
		if err := policyUniqueJSON(raw, &out); err != nil {
			return nil, err
		}
		return out, nil
	}

	refSHA := func(path string) (string, error) {
		doc, err := apiJSON("/git/ref/" + path)
		if err != nil {
			return "", err
		}
		obj, ok := doc["object"].(map[string]any)
		if !ok {
			return "", errors.New("invalid GitHub commit ref")
		}
		objType, _ := obj["type"].(string)
		objSHA, _ := obj["sha"].(string)
		if objType == "tag" {
			tagDoc, terr := apiJSON("/git/tags/" + objSHA)
			if terr != nil {
				return "", terr
			}
			obj, ok = tagDoc["object"].(map[string]any)
			if !ok {
				return "", errors.New("invalid GitHub commit ref")
			}
			objType, _ = obj["type"].(string)
			objSHA, _ = obj["sha"].(string)
		}
		if objType != "commit" || !holdRef.MatchString(objSHA) {
			return "", errors.New("invalid GitHub commit ref")
		}
		return objSHA, nil
	}

	var nowStr, prior, stateRef string
	if expected == nil {
		nowStr = formatHoldUTC(nowFn())
		prior, err = refSHA("heads/release")
		if err != nil {
			return nil, err
		}
		stateRef, err = refSHA("heads/" + HoldStateRef)
		if err != nil {
			return nil, err
		}
	} else {
		parsedNow, perr := policyUTC(expected.EffectiveAsOf)
		if perr != nil {
			return nil, perr
		}
		nowStr = formatHoldUTC(parsedNow)
		prior = expected.PreviousRelease
		stateRef = expected.StateCommit
	}
	if !holdRef.MatchString(prior) || !holdRef.MatchString(stateRef) {
		return nil, errors.New("invalid pinned input ref")
	}

	type initialPin struct {
		tag string
		sha string
	}
	initialPins := make(map[string]initialPin)
	refSet := map[string]bool{prior: true}
	for _, raw := range approvals {
		var approval policyHoldApproval
		if err := strictHoldObject(raw, &approval); err != nil {
			return nil, errors.New("invalid approval release reference")
		}
		if !holdRef.MatchString(approval.Release) || !holdTag.MatchString(approval.Tag) || !holdDigest.MatchString(approval.Manifest) {
			return nil, errors.New("invalid approval release reference")
		}
		p := initialPin{tag: approval.Tag, sha: approval.Manifest}
		if prev, dup := initialPins[approval.Release]; dup && prev != p {
			return nil, errors.New("conflicting initial release pins")
		}
		initialPins[approval.Release] = p
		refSet[approval.Release] = true
	}
	refs := make([]string, 0, len(refSet))
	for r := range refSet {
		refs = append(refs, r)
	}
	sort.Strings(refs)

	if err := os.MkdirAll(filepath.Dir(opts.OutputDir), 0o755); err != nil {
		return nil, err
	}
	if err := os.Mkdir(opts.OutputDir, 0o755); err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(opts.OutputDir)
		}
	}()

	pins := make(map[string]string, len(refs))
	publishedAt := make(map[string]string, len(refs))
	for _, ref := range refs {
		manRaw, ferr := fetch(fmt.Sprintf("%s/%s/%s", rawBase, ref, HoldReleaseManifest), holdManifestMax)
		if ferr != nil {
			return nil, ferr
		}
		wfRun, attempt, datSize, datSHA, merr := parseHoldManifestAsset(manRaw)
		if merr != nil {
			return nil, merr
		}
		match := holdRunURLRe.FindStringSubmatch(wfRun)
		if match == nil || attempt < 1 {
			return nil, errors.New("invalid published workflow identity")
		}
		tag := fmt.Sprintf("geoip-v41-snapshot-%s.%d", match[1], attempt)
		manSum := sha256.Sum256(manRaw)
		manPin := hex.EncodeToString(manSum[:])
		if ip, ok := initialPins[ref]; ok && (ip.tag != tag || ip.sha != manPin) {
			return nil, errors.New("approval does not bind a published snapshot")
		}
		if expected == nil {
			tagSHA, terr := refSHA("tags/" + tag)
			if terr != nil || tagSHA != ref {
				return nil, errors.New("snapshot tag does not match release commit")
			}
			relDoc, rerr := apiJSON("/releases/tags/" + tag)
			if rerr != nil {
				return nil, rerr
			}
			draft, _ := relDoc["draft"].(bool)
			tagName, _ := relDoc["tag_name"].(string)
			pubStr, _ := relDoc["published_at"].(string)
			if draft || tagName != tag {
				return nil, errors.New("snapshot is not published")
			}
			pubTime, perr := policyUTC(pubStr)
			if perr != nil {
				return nil, perr
			}
			publishedAt[ref] = formatHoldUTC(pubTime)
		} else {
			if expected.ReleaseManifests[ref] != manPin {
				return nil, errors.New("replay release manifest digest mismatch")
			}
			pubTime, perr := policyUTC(expected.PublishedAt[ref])
			if perr != nil {
				return nil, perr
			}
			publishedAt[ref] = formatHoldUTC(pubTime)
		}
		payload, derr := fetch(fmt.Sprintf("%s/%s/%s", rawBase, ref, HoldDATName), datSize)
		if derr != nil {
			return nil, derr
		}
		pSum := sha256.Sum256(payload)
		if int64(len(payload)) != datSize || hex.EncodeToString(pSum[:]) != datSHA {
			return nil, errors.New("downloaded release DAT digest mismatch")
		}
		refDir := filepath.Join(opts.OutputDir, ref)
		if err := os.Mkdir(refDir, 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(refDir, HoldReleaseManifest), manRaw, 0o644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(refDir, HoldDATName), payload, 0o644); err != nil {
			return nil, err
		}
		pins[ref] = manPin
	}

	stateRaw, err := fetch(fmt.Sprintf("%s/%s/%s", rawBase, stateRef, HoldStateFile), holdMaxBytes)
	if err != nil {
		return nil, err
	}
	stateSum := sha256.Sum256(stateRaw)
	ctx := &HoldContext{
		EffectiveAsOf:    nowStr,
		PreviousRelease:  prior,
		StateCommit:      stateRef,
		StateSHA256:      hex.EncodeToString(stateSum[:]),
		ReleaseManifests: pins,
		PublishedAt:      publishedAt,
	}
	if expected != nil && !holdContextEqual(*ctx, *expected) {
		return nil, errors.New("replay HOLD context mismatch")
	}
	if err := os.WriteFile(filepath.Join(opts.OutputDir, HoldStateFile), stateRaw, 0o644); err != nil {
		return nil, err
	}
	ctxBytes, err := json.Marshal(ctx)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.OutputDir, "context.json"), append(ctxBytes, '\n'), 0o644); err != nil {
		return nil, err
	}
	cleanup = false
	return ctx, nil
}
