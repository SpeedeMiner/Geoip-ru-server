package upstream

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
)

const (
	MetadataCap     = 4 << 20
	MaxValidatorAge = 15 * time.Minute
	AssetCap        = 64 << 20
	GitHubAPI       = "https://api.github.com/repos/"

	DiagnosticUnavailableStatus = "diagnostic-unavailable"
	HxehexRepo                  = "hxehex/russia-mobile-internet-whitelist"
)

var (
	partRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	sha1Re   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tokenRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

	// RetiredV42 feeds excluded from v42 profile.
	RetiredV42 = map[string]bool{
		"davoyan-geoip.dat":              true,
		"digne-geoip.dat":                true,
		"escapingworm-operator-cidr.txt": true,
		"golukon-geoip.dat":              true,
		"grimbird-geoip.dat":             true,
		"hxehex-cidrwhitelist.txt":       true,
		"hxehex-ipwhitelist.txt":         true,
		"kirill-geoip.dat":               true,
		"kyoresuas-ru-standard-ipv4.txt": true,
		"kyoresuas-ru-standard-ipv6.txt": true,
		"kyoresuas-services.json":        true,
	}

	// TextPrefixFeeds holds family (0 = both) and conservative distinct-CIDR floors.
	TextPrefixFeeds = map[string]struct {
		Family  int
		Minimum int
	}{
		"escapingworm-operator-cidr.txt": {0, 40},
		"kyoresuas-ru-standard-ipv4.txt": {4, 300},
		"kyoresuas-ru-standard-ipv6.txt": {6, 35},
		"w1zardz-ru-ipv4.txt":            {4, 450},
	}

	HxehexFiles = map[string]string{
		"hxehex-cidrwhitelist.txt": "cidrwhitelist.txt",
		"hxehex-ipwhitelist.txt":   "ipwhitelist.txt",
	}

	AdvisoryDAT = map[string]struct {
		Repo     string
		Selector string
		Value    string
		Path     string
	}{
		"digne-geoip.dat":   {"DigneZzZ/routing", "branch", "main", "v2ray/geoip.dat"},
		"golukon-geoip.dat": {"golukon/russia-only-geoip", "branch", "release", "geoip.dat"},
		"kirill-geoip.dat":  {"kirilllavrov/RU-domain-list-for-whitelist", "release", "latest", "geoip.dat"},
	}
)

// AdvisoryURL returns the canonical metadata URL for an advisory DAT feed.
func AdvisoryURL(name string) string {
	spec := AdvisoryDAT[name]
	suffix := "branches/" + spec.Value
	if spec.Selector != "branch" {
		suffix = "releases/latest"
	}
	return GitHubAPI + spec.Repo + "/" + suffix
}

// Placeholder returns the exact provenance-bound unavailable diagnostic placeholder.
func Placeholder(fetchURL string) []byte {
	return []byte(fmt.Sprintf("# Optional source unavailable during this build: %s\n", fetchURL))
}

func isAdvisoryGroup(g CatalogGroup) bool {
	if len(g.Files) != 1 {
		return false
	}
	for name, path := range g.Files {
		spec, ok := AdvisoryDAT[name]
		if !ok {
			return false
		}
		if g.Repo != spec.Repo || path != spec.Path {
			return false
		}
		if spec.Selector == "branch" && g.Branch == spec.Value && g.Release == "" {
			return true
		}
		if spec.Selector == "release" && g.Release == spec.Value && g.Branch == "" {
			return true
		}
	}
	return false
}

func isHxehexDiagnosticGroup(g CatalogGroup) bool {
	if g.Repo != HxehexRepo || g.Branch != "main" || g.Release != "" || len(g.Files) != len(HxehexFiles) {
		return false
	}
	for k, v := range HxehexFiles {
		if g.Files[k] != v {
			return false
		}
	}
	return true
}

// SafePath validates GitHub/local relative paths.
func SafePath(value string) bool {
	if value == "" {
		return false
	}
	for _, p := range strings.Split(value, "/") {
		if !partRe.MatchString(p) || p == "." || p == ".." {
			return false
		}
	}
	return true
}

// TransferError distinguishes remote outages from malformed metadata or hash mismatches.
type TransferError struct {
	URL string
	Err error
}

func (e *TransferError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("upstream transfer failed: %s: %v", e.URL, e.Err)
	}
	return "upstream transfer failed: " + e.URL
}

func (e *TransferError) Unwrap() error { return e.Err }

// CatalogGroup matches an entry in .github/data/v41-upstream-sources.json.
type CatalogGroup struct {
	Repo    string            `json:"repository"`
	Branch  string            `json:"branch,omitempty"`
	Release string            `json:"release,omitempty"`
	Files   map[string]string `json:"files"`
}

// ResolvedEntry is one verified upstream file locator returned by Resolve.
type ResolvedEntry struct {
	Local       string
	URL         string
	Size        int64
	GitHash     string
	ReleaseHash string
}

// SelectProfile filters catalog groups, preserving historical profiles.
func SelectProfile(groups []CatalogGroup, profile string) ([]CatalogGroup, error) {
	if profile == CoreProfile || profile == DiscoveryProfile {
		return selectShadowProfile(groups, profile)
	}
	if profile == "legacy" {
		return groups, nil
	}
	if profile != "v42" && profile != "reference" {
		return nil, errors.New("invalid upstream profile")
	}
	var out []CatalogGroup
	for _, g := range groups {
		files := make(map[string]string)
		for k, v := range g.Files {
			if RetiredV42[k] == (profile == "reference") {
				files[k] = v
			}
		}
		if len(files) > 0 {
			ng := g
			ng.Files = files
			out = append(out, ng)
		}
	}
	return out, nil
}

// ValidateTextPrefixFeed validates UTF-8 aligned non-default CIDRs and distinct-CIDR floor.
func ValidateTextPrefixFeed(name string, data []byte) (v4, v6 int, err error) {
	spec, ok := TextPrefixFeeds[name]
	if !ok {
		return 0, 0, fmt.Errorf("unknown text prefix feed %q", name)
	}
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	seen := make(map[netip.Prefix]bool)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		token := raw
		if idx := strings.IndexByte(token, '#'); idx >= 0 {
			token = token[:idx]
		}
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		addrPart, bitsPart, hasSlash := strings.Cut(token, "/")
		if !hasSlash || strings.ContainsRune(addrPart, '%') || !isDigits(bitsPart) {
			return 0, 0, fmt.Errorf("%s:%d: expected an aligned non-default CIDR", name, i+1)
		}
		p, perr := netip.ParsePrefix(token)
		if perr != nil || p != p.Masked() || p.Bits() == 0 {
			return 0, 0, fmt.Errorf("%s:%d: expected an aligned non-default CIDR", name, i+1)
		}
		if spec.Family == 4 && !p.Addr().Is4() {
			return 0, 0, fmt.Errorf("%s:%d: expected an aligned non-default IPv4 CIDR", name, i+1)
		}
		if spec.Family == 6 && !p.Addr().Is6() {
			return 0, 0, fmt.Errorf("%s:%d: expected an aligned non-default IPv6 CIDR", name, i+1)
		}
		if !seen[p] {
			seen[p] = true
			if p.Addr().Is4() {
				v4++
			} else {
				v6++
			}
		}
	}
	if len(seen) < spec.Minimum {
		return 0, 0, fmt.Errorf("%s: only %d distinct CIDRs; minimum=%d", name, len(seen), spec.Minimum)
	}
	return v4, v6, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validHeader(v string) bool {
	if len(v) == 0 || len(v) > 1024 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < ' ' || v[i] > '~' {
			return false
		}
	}
	return true
}

type httpCacheRecord struct {
	FetchedAt  float64           `json:"fetched_at"`
	Validators map[string]string `json:"validators"`
	Body       string            `json:"body"`
	SHA256     string            `json:"sha256"`
}

func loadHTTPRecord(path string) (*httpCacheRecord, []byte, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 2*MetadataCap))
	if err != nil {
		return nil, nil, err
	}
	var rec httpCacheRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, nil, err
	}
	body, err := base64.StdEncoding.DecodeString(rec.Body)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(body)
	if len(body) == 0 || len(body) > MetadataCap || hex.EncodeToString(sum[:]) != rec.SHA256 {
		return nil, nil, errors.New("invalid cached upstream metadata")
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, nil, errors.New("invalid cached upstream metadata")
	}
	if len(rec.Validators) == 0 {
		return nil, nil, errors.New("invalid cached HTTP validators")
	}
	for k, v := range rec.Validators {
		if (k != "etag" && k != "last-modified") || !validHeader(v) {
			return nil, nil, errors.New("invalid cached HTTP validators")
		}
	}
	return &rec, body, nil
}

// RevalidateFunc executes a conditional HTTPS GET and returns (status, lowercase response headers).
type RevalidateFunc func(fetchURL, output string, headers map[string]string) (int, map[string]string, error)

// ConditionalMetadata fetches metadata using a private, URL/auth-scoped HTTP validator cache.
func ConditionalMetadata(fetchURL, output, cacheDir string, transfer RevalidateFunc, clock func() time.Time) error {
	if clock == nil {
		clock = time.Now
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	if err := checkPrivateCacheDir(cacheDir); err != nil {
		return err
	}
	tokenSum := sha256.Sum256([]byte(os.Getenv("GH_TOKEN")))
	keySum := sha256.Sum256([]byte("v41-http-metadata-v1\x00" + hex.EncodeToString(tokenSum[:]) + "\x00" + fetchURL))
	recordPath := filepath.Join(cacheDir, hex.EncodeToString(keySum[:]))

	rec, recBody, err := loadHTTPRecord(recordPath)
	if err != nil {
		return err
	}
	now := float64(clock().UnixNano()) / 1e9
	validators := map[string]string{}
	if rec != nil && now-rec.FetchedAt >= 0 && now-rec.FetchedAt <= MaxValidatorAge.Seconds() {
		validators = rec.Validators
	}
	cond := map[string]string{}
	if etag, ok := validators["etag"]; ok {
		cond["If-None-Match"] = etag
	} else if lm, ok := validators["last-modified"]; ok {
		cond["If-Modified-Since"] = lm
	}
	status, headers, err := transfer(fetchURL, output, cond)
	if err != nil {
		return err
	}
	if status == http.StatusNotModified {
		after := float64(clock().UnixNano()) / 1e9
		if len(cond) == 0 || rec == nil || after-rec.FetchedAt < 0 || after-rec.FetchedAt > MaxValidatorAge.Seconds() {
			return errors.New("unverified or stale HTTP 304 for upstream metadata")
		}
		for k, v := range validators {
			if got, ok := headers[k]; ok && got != v {
				return errors.New("unverified or stale HTTP 304 for upstream metadata")
			}
		}
		if strings.Contains(strings.ToLower(headers["cache-control"]), "no-store") {
			return errors.New("unverified or stale HTTP 304 for upstream metadata")
		}
		return os.WriteFile(output, recBody, 0o600)
	}
	if status != http.StatusOK {
		return errors.New("unexpected HTTP status for upstream metadata")
	}
	body, err := os.ReadFile(output)
	if err != nil {
		return err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return errors.New("invalid upstream metadata object")
	}
	fresh := map[string]string{}
	for _, name := range []string{"etag", "last-modified"} {
		if v := headers[name]; validHeader(v) {
			fresh[name] = v
		}
	}
	if len(fresh) == 0 || strings.Contains(strings.ToLower(headers["cache-control"]), "no-store") {
		_ = os.Remove(recordPath)
		return nil
	}
	sum := sha256.Sum256(body)
	doc := httpCacheRecord{
		FetchedAt:  now,
		Validators: fresh,
		Body:       base64.StdEncoding.EncodeToString(body),
		SHA256:     hex.EncodeToString(sum[:]),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(cacheDir, ".meta-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	part := filepath.Join(tmpDir, "record")
	if err := os.WriteFile(part, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(part, recordPath)
}

func newHTTPSClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("redirect must use HTTPS")
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func httpTransfer(fetchURL, output string, capBytes int64, metadata bool, extraHeaders map[string]string) (int, map[string]string, error) {
	u, err := url.Parse(fetchURL)
	if err != nil || u.Scheme != "https" {
		return 0, nil, fmt.Errorf("upstream URL must use HTTPS: %s", fetchURL)
	}
	token := ""
	if metadata {
		token = os.Getenv("GH_TOKEN")
		if token != "" && !tokenRe.MatchString(token) {
			return 0, nil, errors.New("invalid GitHub API token format")
		}
	}
	client := newHTTPSClient(150 * time.Second)
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		status, hdrs, err := func() (int, map[string]string, error) {
			req, err := http.NewRequest(http.MethodGet, fetchURL, nil)
			if err != nil {
				return 0, nil, err
			}
			req.Header.Set("User-Agent", "GeoIP-v41/1")
			for k, v := range extraHeaders {
				req.Header.Set(k, v)
			}
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := client.Do(req)
			if err != nil {
				return 0, nil, &TransferError{URL: fetchURL, Err: err}
			}
			defer resp.Body.Close()
			normHdrs := make(map[string]string, len(resp.Header))
			for k, vs := range resp.Header {
				if len(vs) > 0 {
					normHdrs[strings.ToLower(k)] = strings.TrimSpace(vs[len(vs)-1])
				}
			}
			if resp.StatusCode == http.StatusNotModified && extraHeaders != nil {
				return resp.StatusCode, normHdrs, nil
			}
			if resp.StatusCode != http.StatusOK {
				return resp.StatusCode, normHdrs, &TransferError{URL: fetchURL, Err: fmt.Errorf("HTTP %d", resp.StatusCode)}
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
			if err != nil {
				return resp.StatusCode, normHdrs, &TransferError{URL: fetchURL, Err: err}
			}
			if len(data) == 0 {
				return resp.StatusCode, normHdrs, &TransferError{URL: fetchURL}
			}
			if int64(len(data)) > capBytes {
				return resp.StatusCode, normHdrs, fmt.Errorf("oversized response: %s", fetchURL)
			}
			if err := os.WriteFile(output, data, 0o600); err != nil {
				return resp.StatusCode, normHdrs, err
			}
			return resp.StatusCode, normHdrs, nil
		}()
		if err == nil {
			return status, hdrs, nil
		}
		lastErr = err
		var te *TransferError
		if !errors.As(err, &te) {
			return status, hdrs, err
		}
		if attempt < 3 {
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
		}
	}
	return 0, nil, lastErr
}

// TransferFunc fetches url to output within capBytes.
type TransferFunc func(fetchURL, output string, capBytes int64, metadata bool) error

// DefaultTransfer executes HTTPS downloads with retries.
func DefaultTransfer(fetchURL, output string, capBytes int64, metadata bool) error {
	_, _, err := httpTransfer(fetchURL, output, capBytes, metadata, nil)
	return err
}

func defaultRevalidate(fetchURL, output string, headers map[string]string) (int, map[string]string, error) {
	hdrs := map[string]string{"Cache-Control": "no-cache"}
	for k, v := range headers {
		hdrs[k] = v
	}
	return httpTransfer(fetchURL, output, MetadataCap, true, hdrs)
}

// Resolve resolves a CatalogGroup against the GitHub API using get.
func Resolve(group CatalogGroup, get func(string) (map[string]any, error)) ([]ResolvedEntry, error) {
	if !SafePath(group.Repo) || strings.Count(group.Repo, "/") != 1 || len(group.Files) == 0 {
		return nil, errors.New("invalid source repository or files")
	}
	for k, v := range group.Files {
		if !SafePath(k) || strings.ContainsRune(k, '/') || !SafePath(v) {
			return nil, fmt.Errorf("invalid source path in %s", group.Repo)
		}
	}
	keys := make([]string, 0, len(group.Files))
	for k := range group.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if group.Branch != "" && group.Release == "" && SafePath(group.Branch) {
		branchURL := GitHubAPI + group.Repo + "/branches/" + url.PathEscape(group.Branch)
		branch, err := get(branchURL)
		if err != nil {
			return nil, err
		}
		commitObj, _ := branch["commit"].(map[string]any)
		commit, _ := commitObj["sha"].(string)
		inner, _ := commitObj["commit"].(map[string]any)
		treeObj, _ := inner["tree"].(map[string]any)
		rootSHA, _ := treeObj["sha"].(string)
		if !sha1Re.MatchString(commit) || !sha1Re.MatchString(rootSHA) {
			return nil, fmt.Errorf("invalid Git commit/tree in %s", group.Repo)
		}
		cache := map[string]map[string]map[string]any{}
		lookup := func(root, path string) (map[string]any, error) {
			cur := root
			parts := strings.Split(path, "/")
			for i, comp := range parts {
				listing, ok := cache[cur]
				if !ok {
					treeData, err := get(GitHubAPI + group.Repo + "/git/trees/" + cur)
					if err != nil {
						return nil, err
					}
					trunc, _ := treeData["truncated"].(bool)
					gotSHA, _ := treeData["sha"].(string)
					if trunc || gotSHA != cur {
						return nil, fmt.Errorf("unusable Git tree in %s", group.Repo)
					}
					listing = map[string]map[string]any{}
					items, _ := treeData["tree"].([]any)
					for _, raw := range items {
						if m, ok := raw.(map[string]any); ok {
							if p, ok := m["path"].(string); ok {
								listing[p] = m
							}
						}
					}
					cache[cur] = listing
				}
				entry, ok := listing[comp]
				if !ok {
					return nil, fmt.Errorf("missing Git path %s/%s", group.Repo, path)
				}
				if i+1 == len(parts) {
					return entry, nil
				}
				typ, _ := entry["type"].(string)
				next, _ := entry["sha"].(string)
				if typ != "tree" || !sha1Re.MatchString(next) {
					return nil, fmt.Errorf("not a Git directory: %s/%s", group.Repo, path)
				}
				cur = next
			}
			return nil, errors.New("unreachable")
		}
		out := make([]ResolvedEntry, 0, len(keys))
		for _, local := range keys {
			path := group.Files[local]
			x, err := lookup(rootSHA, path)
			if err != nil {
				return nil, err
			}
			typ, _ := x["type"].(string)
			mode, _ := x["mode"].(string)
			blobSHA, _ := x["sha"].(string)
			sizeF, _ := x["size"].(float64)
			if typ != "blob" || (mode != "100644" && mode != "100755") || !sha1Re.MatchString(blobSHA) {
				return nil, fmt.Errorf("not an ordinary Git blob: %s/%s", group.Repo, path)
			}
			out = append(out, ResolvedEntry{
				Local:   local,
				URL:     fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", group.Repo, commit, path),
				Size:    int64(sizeF),
				GitHash: blobSHA,
			})
		}
		return out, nil
	}

	if group.Release == "latest" && group.Branch == "" {
		rel, err := get(GitHubAPI + group.Repo + "/releases/latest")
		if err != nil {
			return nil, err
		}
		tag, _ := rel["tag_name"].(string)
		draft, _ := rel["draft"].(bool)
		pre, _ := rel["prerelease"].(bool)
		if !SafePath(tag) || tag == "latest" || draft || pre {
			return nil, fmt.Errorf("invalid stable release in %s", group.Repo)
		}
		assets := map[string]map[string]any{}
		if rawAssets, ok := rel["assets"].([]any); ok {
			for _, item := range rawAssets {
				if m, ok := item.(map[string]any); ok {
					if name, ok := m["name"].(string); ok {
						assets[name] = m
					}
				}
			}
		}
		out := make([]ResolvedEntry, 0, len(keys))
		for _, local := range keys {
			path := group.Files[local]
			x, ok := assets[path]
			if !ok {
				return nil, fmt.Errorf("missing release asset in %s: %s", group.Repo, path)
			}
			wantURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", group.Repo, url.PathEscape(tag), path)
			gotURL, _ := x["browser_download_url"].(string)
			state, _ := x["state"].(string)
			digest, _ := x["digest"].(string)
			sizeF, _ := x["size"].(float64)
			if gotURL != wantURL || state != "uploaded" || !strings.HasPrefix(digest, "sha256:") || !sha256Re.MatchString(digest[7:]) {
				return nil, fmt.Errorf("no verifiable release asset in %s: %s", group.Repo, path)
			}
			out = append(out, ResolvedEntry{
				Local:       local,
				URL:         wantURL,
				Size:        int64(sizeF),
				ReleaseHash: digest[7:],
			})
		}
		return out, nil
	}

	return nil, fmt.Errorf("invalid upstream selector in %s", group.Repo)
}

// FetchOptions configures Fetch.
type FetchOptions struct {
	CatalogPath    string
	ProvenancePath string
	RootDir        string
	Profile        string
	Transfer       TransferFunc
	CacheDir       string
	Log            io.Writer
}

// Fetch resolves, downloads, verifies, atomically installs upstream sources and appends provenance.
func Fetch(opts FetchOptions) error {
	if opts.Profile == "" {
		opts.Profile = "legacy"
	}
	if opts.RootDir == "" {
		opts.RootDir = "."
	}
	isDefault := opts.Transfer == nil
	transfer := opts.Transfer
	if transfer == nil {
		transfer = DefaultTransfer
	}
	cacheDir := opts.CacheDir
	if cacheDir == "" && isDefault {
		cacheDir = os.Getenv("V41_HTTP_CACHE_DIR")
	}
	raw, err := os.ReadFile(opts.CatalogPath)
	if err != nil {
		return err
	}
	var groups []CatalogGroup
	if err := json.Unmarshal(raw, &groups); err != nil || len(groups) == 0 {
		return errors.New("empty upstream catalog")
	}
	shadow := opts.Profile == CoreProfile || opts.Profile == DiscoveryProfile
	discovery := opts.Profile == DiscoveryProfile
	if shadow {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&groups); err != nil {
			return err
		}
		if err := requireFreshShadow(opts.RootDir, opts.ProvenancePath); err != nil {
			return err
		}
	}
	groups, err = SelectProfile(groups, opts.Profile)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range groups {
		for name := range g.Files {
			if seen[name] || !SafePath(name) || strings.ContainsRune(name, '/') {
				return errors.New("duplicate or invalid source filename")
			}
			seen[name] = true
		}
	}
	staging, err := os.MkdirTemp(opts.RootDir, ".upstream-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)

	type groupResult struct {
		rows []string
		err  error
	}
	results := make([]groupResult, len(groups))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var logMu sync.Mutex
	logf := func(format string, args ...any) {
		if opts.Log != nil {
			logMu.Lock()
			fmt.Fprintf(opts.Log, format+"\n", args...)
			logMu.Unlock()
		}
	}

	for pos, grp := range groups {
		wg.Add(1)
		go func(position int, group CatalogGroup) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var rows []string
			get := func(fetchURL string) (map[string]any, error) {
				metaPath := filepath.Join(staging, fmt.Sprintf("metadata-%d.json", position))
				if cacheDir != "" && isDefault {
					if err := ConditionalMetadata(fetchURL, metaPath, cacheDir, defaultRevalidate, nil); err != nil {
						return nil, err
					}
				} else {
					if err := transfer(fetchURL, metaPath, MetadataCap, true); err != nil {
						return nil, err
					}
				}
				b, err := os.ReadFile(metaPath)
				if err != nil {
					return nil, err
				}
				var obj map[string]any
				if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
					return nil, fmt.Errorf("invalid metadata JSON from %s", fetchURL)
				}
				return obj, nil
			}
			unavailable := func(name, fetchURL string) {
				_ = os.WriteFile(filepath.Join(staging, name), Placeholder(fetchURL), 0o644)
				rows = append(rows, fmt.Sprintf("ROLLING %s\t%s\t%s\t-\t0\t%s\n", name, name, fetchURL, DiagnosticUnavailableStatus))
				logf("::warning::%s: diagnostic input unavailable, no routing change", name)
			}

			discoveryUnavailable := func(te *TransferError) groupResult {
				rows := make([]string, 0, len(group.Files))
				names := make([]string, 0, len(group.Files))
				for name := range group.Files {
					names = append(names, name)
					if err := os.Remove(filepath.Join(staging, name)); err != nil && !os.IsNotExist(err) {
						return groupResult{err: err}
					}
				}
				sort.Strings(names)
				for _, name := range names {
					rows = append(rows, fmt.Sprintf("ROLLING %s\t%s\t%s\t-\t0\t%s\n", name, name, te.URL, DiscoveryUnavailableStatus))
					logf("::warning::%s: discovery input unavailable, no routing change", name)
				}
				return groupResult{rows: rows}
			}

			advisory := isAdvisoryGroup(group)
			diagnostic := isHxehexDiagnosticGroup(group)
			entries, rerr := Resolve(group, get)
			if rerr != nil {
				var te *TransferError
				isTE := errors.As(rerr, &te)
				if discovery && isTE {
					results[position] = discoveryUnavailable(te)
					return
				}
				if !advisory && (!diagnostic || !isTE) {
					results[position] = groupResult{err: rerr}
					return
				}
				for name := range group.Files {
					u := ""
					if advisory {
						u = AdvisoryURL(name)
					} else if te != nil {
						u = te.URL
					}
					unavailable(name, u)
				}
				results[position] = groupResult{rows: rows}
				return
			}

			for _, e := range entries {
				if advisory && e.Size >= 0 && e.Size <= 100 {
					unavailable(e.Local, AdvisoryURL(e.Local))
					continue
				}
				if e.Size <= 0 || e.Size > AssetCap {
					results[position] = groupResult{err: fmt.Errorf("duplicate or invalid source: %s", e.Local)}
					return
				}
				part := filepath.Join(staging, e.Local)
				if terr := transfer(e.URL, part, e.Size, false); terr != nil {
					var te *TransferError
					if discovery && errors.As(terr, &te) {
						results[position] = discoveryUnavailable(te)
						return
					}
					if errors.As(terr, &te) && (diagnostic || advisory) {
						u := e.URL
						if advisory {
							u = AdvisoryURL(e.Local)
						}
						unavailable(e.Local, u)
						continue
					}
					results[position] = groupResult{err: terr}
					return
				}
				data, err := os.ReadFile(part)
				if err != nil {
					results[position] = groupResult{err: err}
					return
				}
				sha256Sum := sha256.Sum256(data)
				actualSHA := hex.EncodeToString(sha256Sum[:])
				gitMismatch := false
				if e.GitHash != "" {
					header := fmt.Sprintf("blob %d\x00", e.Size)
					h := sha1.New()
					_, _ = h.Write([]byte(header))
					_, _ = h.Write(data)
					gitMismatch = hex.EncodeToString(h.Sum(nil)) != e.GitHash
				}
				if int64(len(data)) != e.Size || (e.ReleaseHash != "" && actualSHA != e.ReleaseHash) || gitMismatch {
					if advisory {
						unavailable(e.Local, AdvisoryURL(e.Local))
						continue
					}
					results[position] = groupResult{err: fmt.Errorf("upstream identity mismatch: %s (%s)", e.Local, e.URL)}
					return
				}
				if advisory {
					cats, derr := emit.DecodeDAT(data)
					nonEmpty := false
					for _, sp := range cats {
						if !sp.IsEmpty() {
							nonEmpty = true
							break
						}
					}
					if derr != nil || !nonEmpty {
						unavailable(e.Local, AdvisoryURL(e.Local))
						continue
					}
				}
				if _, ok := TextPrefixFeeds[e.Local]; ok {
					v4, v6, verr := ValidateTextPrefixFeed(e.Local, data)
					if verr != nil {
						results[position] = groupResult{err: verr}
						return
					}
					logf("%s: validated distinct CIDRs IPv4=%d, IPv6=%d", e.Local, v4, v6)
				}
				rows = append(rows, fmt.Sprintf("ROLLING %s\t%s\t%s\t%s\t%d\tdownloaded\n", e.Local, e.Local, e.URL, actualSHA, e.Size))
				logf("%s: %d bytes sha256=%s %s", e.Local, e.Size, actualSHA, e.URL)
			}
			results[position] = groupResult{rows: rows}
		}(pos, grp)
	}
	wg.Wait()
	for _, r := range results {
		if r.err != nil {
			return r.err
		}
	}

	if discovery {
		for name := range seen {
			if _, err := os.Lstat(filepath.Join(staging, name)); os.IsNotExist(err) {
				delete(seen, name)
			} else if err != nil {
				return err
			}
		}
		if seen["v2fly-geoip.dat"] != seen["v2fly-geoip.dat.sha256sum"] {
			return errors.New("incomplete v2fly discovery pair")
		}
	}
	if seen["v2fly-geoip.dat"] && seen["v2fly-geoip.dat.sha256sum"] {
		sidecarRaw, err := os.ReadFile(filepath.Join(staging, "v2fly-geoip.dat.sha256sum"))
		if err != nil {
			return err
		}
		fields := strings.Fields(string(sidecarRaw))
		datBytes, err := os.ReadFile(filepath.Join(staging, "v2fly-geoip.dat"))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(datBytes)
		if len(fields) != 2 || (fields[1] != "geoip.dat" && fields[1] != "*geoip.dat") || fields[0] != hex.EncodeToString(sum[:]) {
			return errors.New("v2fly checksum sidecar does not match its GeoIP DAT")
		}
	}

	sortedNames := make([]string, 0, len(seen))
	for name := range seen {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)
	for _, name := range sortedNames {
		if err := os.Rename(filepath.Join(staging, name), filepath.Join(opts.RootDir, name)); err != nil {
			return err
		}
	}
	pf, err := os.OpenFile(opts.ProvenancePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if shadow {
		buf.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	}
	for _, r := range results {
		for _, row := range r.rows {
			buf.WriteString(row)
		}
	}
	_, werr := pf.Write(buf.Bytes())
	cerr := pf.Close()
	return errors.Join(werr, cerr)
}
