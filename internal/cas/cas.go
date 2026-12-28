package cas

import (
	"bytes"
	"context"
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
	"sync/atomic"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	Repo                    = "SpeedeMiner/Geoip-ru-server"
	Tag                     = "locked-inputs-cas"
	API                     = "repos/" + Repo + "/releases"
	PublicBase              = "https://github.com/" + Repo + "/releases/download"
	RawBase                 = "https://raw.githubusercontent.com/" + Repo
	MaxTotal                = int64(2) << 30 // 2 GiB
	MaxAssets               = 900
	MaxAutoSnapshots        = 30
	MaxPruneSnapshotsPerRun = 20
	MaxIndex                = 32768
	OrphanAge               = 7 * 24 * time.Hour
	MaxLogSize              = int64(32) << 20
)

var (
	HashRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	CommitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	SnapshotRe = regexp.MustCompile(`^(?:geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(?:0|[1-9][0-9]{0,5}))$`)
	ObjectRe   = regexp.MustCompile(`^sha256-([0-9a-f]{64})$`)
	IndexRe    = regexp.MustCompile(`^snapshot-([0-9a-f]{40})-([0-9a-f]{64})\.json$`)
	FilenameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	digestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	httpLineRe = regexp.MustCompile(`^HTTP/\d(?:\.\d)? (\d{3})(?: [^\r\n]*)?$`)
	jobLogRe   = regexp.MustCompile(`^actions/jobs/[1-9][0-9]{0,19}/logs$`)

	allowedPublicHosts = map[string]bool{
		"github.com":                           true,
		"raw.githubusercontent.com":            true,
		"release-assets.githubusercontent.com": true,
		"objects.githubusercontent.com":        true,
	}
)

// Pin identifies an exact immutable snapshot by tag, release commit, and manifest SHA-256.
type Pin struct {
	SnapshotTag    string
	ReleaseCommit  string
	ManifestSHA256 string
}

// ApprovedSeedPins lists independently reviewed public-export production snapshot pins.
var ApprovedSeedPins = map[Pin]bool{
	{
		SnapshotTag:    "geoip-v41-snapshot-49141398004.1",
		ReleaseCommit:  "a98546dfc097dbbc289a2a5f60dcda0709000e08",
		ManifestSHA256: "acc130a23d194b1d19d4a99f11a947342d35e0d951e98352cb947e1f3e5d6556",
	}: true,
}

// Index mirrors the canonical snapshot-<commit>-<digest>.json CAS index object.
type Index struct {
	Objects               map[string]replay.ReleaseAsset `json:"objects"`
	ReleaseCommit         string                         `json:"release_commit"`
	ReleaseManifestSHA256 string                         `json:"release_manifest_sha256"`
	Schema                int                            `json:"schema"`
	SnapshotTag           string                         `json:"snapshot_tag"`
	SourceCommit          string                         `json:"source_commit"`
}

// AssetMeta retains only stable CAS asset metadata fields (ignoring download_count).
type AssetMeta struct {
	CreatedAt string `json:"created_at"`
	Digest    string `json:"digest"`
	ID        int64  `json:"id"`
	Size      int64  `json:"size"`
	State     string `json:"state"`
	UpdatedAt string `json:"updated_at"`
}

// Transport abstracts network, git, gh CLI, clock, and env operations for testing.
type Transport interface {
	PublicFetch(rawURL, dest string, cap int64, allowMissing bool) (bool, error)
	DirectFetch(rawURL, dest string, cap int64) error
	PublicTagCommit(tag, workDir string) (string, error)
	GH(args ...string) (stdout, stderr string, exitCode int, err error)
	DownloadJobLog(path string) (string, error)
	Now() time.Time
	Sleep(d time.Duration)
	Getenv(key string) string
}

// DefaultTransport implements Transport using pure-Go net/http and git/gh CLIs.
type DefaultTransport struct {
	HTTPRequests  atomic.Int64
	GitRefLookups atomic.Int64
	sleepFn       func(time.Duration)
}

// NewDefaultTransport returns a production Transport.
func NewDefaultTransport() *DefaultTransport {
	return &DefaultTransport{}
}

func (t *DefaultTransport) Now() time.Time         { return time.Now().UTC() }
func (t *DefaultTransport) Sleep(d time.Duration)  { time.Sleep(d) }
func (t *DefaultTransport) Getenv(k string) string { return os.Getenv(k) }

func (t *DefaultTransport) PublicFetch(rawURL, dest string, cap int64, allowMissing bool) (bool, error) {
	if !strings.HasPrefix(rawURL, PublicBase+"/") && !strings.HasPrefix(rawURL, RawBase+"/") {
		return false, errors.New("unexpected transport URL")
	}
	client := &http.Client{
		Timeout: 180 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for attempt := range 6 {
		cur := rawURL
		var retryAfter time.Duration
		var attemptErr error
		for range 5 {
			u, err := url.Parse(cur)
			if err != nil || u.Scheme != "https" || !allowedPublicHosts[u.Host] || u.Fragment != "" || u.User != nil {
				return false, errors.New("unexpected transport host")
			}
			req, err := http.NewRequest(http.MethodGet, cur, nil)
			if err != nil {
				return false, err
			}
			req.Header.Set("User-Agent", "GeoIP-CAS")
			t.HTTPRequests.Add(1)
			resp, err := client.Do(req)
			if err != nil {
				_ = os.Remove(dest)
				attemptErr = err
				break
			}
			code := resp.StatusCode
			if code == 301 || code == 302 || code == 303 || code == 307 || code == 308 {
				loc := resp.Header.Get("Location")
				_ = resp.Body.Close()
				if loc == "" {
					return false, errors.New("missing redirect URL")
				}
				cur = loc
				continue
			}
			if code == http.StatusNotFound && allowMissing {
				_ = resp.Body.Close()
				return false, nil
			}
			if code != http.StatusOK {
				_ = resp.Body.Close()
				if retryablePublicStatus(code) {
					attemptErr = fmt.Errorf("public transport HTTP %d on %s", code, u.Host)
					retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
					_ = os.Remove(dest)
					break
				}
				return false, fmt.Errorf("public transport HTTP %d on %s", code, u.Host)
			}
			f, oerr := os.Create(dest)
			if oerr != nil {
				_ = resp.Body.Close()
				return false, oerr
			}
			n, cerr := io.Copy(f, io.LimitReader(resp.Body, cap+1))
			_ = resp.Body.Close()
			ferr := f.Close()
			if cerr != nil {
				_ = os.Remove(dest)
				attemptErr = errors.Join(cerr, ferr)
				break
			}
			if ferr != nil {
				_ = os.Remove(dest)
				return false, ferr
			}
			if n <= 0 || n > cap {
				_ = os.Remove(dest)
				return false, errors.New("empty or oversized transport response")
			}
			return true, nil
		}
		if attemptErr == nil {
			return false, errors.New("too many public transport redirects")
		}
		if attempt == 5 {
			return false, fmt.Errorf("%w (after %d attempts)", attemptErr, attempt+1)
		}
		delay := 2 * time.Second << attempt
		if retryAfter > delay {
			delay = retryAfter
		}
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		if t.sleepFn != nil {
			t.sleepFn(delay)
		} else {
			t.Sleep(delay)
		}
	}
	return false, errors.New("public transport retry exhausted")
}

func retryablePublicStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func parseRetryAfter(value string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds <= 0 {
		return 0
	}
	if seconds >= 30 {
		return 30 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

// DirectFetch downloads an HTTPS URL following HTTPS-only redirects without auth headers.
func (t *DefaultTransport) DirectFetch(rawURL, dest string, cap int64) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid direct fetch URL")
	}
	client := &http.Client{
		Timeout: 90 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("unsafe redirect scheme")
			}
			req.Header.Del("Authorization")
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "GeoIP-ArchiveCache")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("direct fetch HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	n, cerr := io.Copy(f, io.LimitReader(resp.Body, cap+1))
	if err := errors.Join(cerr, f.Close()); err != nil {
		_ = os.Remove(dest)
		return err
	}
	if n <= 0 || n > cap {
		_ = os.Remove(dest)
		return errors.New("empty or oversized direct fetch response")
	}
	return nil
}

func (t *DefaultTransport) PublicTagCommit(tag, workDir string) (string, error) {
	if !SnapshotRe.MatchString(tag) {
		return "", errors.New("invalid snapshot tag")
	}
	ref := "refs/tags/" + tag
	t.GitRefLookups.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git",
		"-c", "credential.helper=",
		"-c", "http.followRedirects=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"ls-remote", "--exit-code", "--refs",
		"https://github.com/"+Repo+".git", ref,
	)
	cmd.Dir = workDir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + workDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_COUNT=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
	}
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New("public Git tag lookup failed")
	}
	lines := strings.Split(strings.TrimRight(string(out), "\r\n"), "\n")
	if len(lines) != 1 || lines[0] == "" {
		return "", errors.New("unexpected public Git ref inventory")
	}
	sha, actual, ok := strings.Cut(lines[0], "\t")
	if !ok || actual != ref || !CommitRe.MatchString(sha) {
		return "", errors.New("unexpected public Git ref identity")
	}
	return sha, nil
}

func (t *DefaultTransport) GH(args ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		subcmd := "command"
		if len(args) > 1 {
			subcmd = args[1]
		}
		return outBuf.String(), errBuf.String(), -1, fmt.Errorf("gh %s timed out after 180s: %w", subcmd, context.DeadlineExceeded)
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return outBuf.String(), errBuf.String(), exitCode, err
}

func (t *DefaultTransport) DownloadJobLog(path string) (string, error) {
	if !jobLogRe.MatchString(path) {
		return "", errors.New("invalid publication job log path")
	}
	token := os.Getenv("GH_TOKEN")
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			u := req.URL
			port := u.Port()
			if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (port != "" && port != "443") {
				return newResolutionFailure("unsafe publication log redirect")
			}
			req.Header.Del("Authorization")
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+Repo+"/"+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "GeoIP-CAS")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected publication log response HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxLogSize+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > MaxLogSize {
		return "", newResolutionFailure("oversized publication job log")
	}
	return string(raw), nil
}

// UniqueJSON decodes JSON while rejecting duplicate object keys at any depth and trailing tokens.
func UniqueJSON(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var visit func(depth int) error
	visit = func(depth int) error {
		if depth > 64 {
			return errors.New("excessive JSON nesting")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			keys := make(map[string]bool)
			for dec.More() {
				k, err := dec.Token()
				ks, ok := k.(string)
				if err != nil || !ok || keys[ks] {
					return errors.New("duplicate or invalid JSON key")
				}
				keys[ks] = true
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return json.Unmarshal(data, target)
}

// CanonicalIndexBytes returns compact sorted-key JSON with a trailing newline.
func CanonicalIndexBytes(idx Index) ([]byte, error) {
	b, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ValidatePin verifies snapshot tag, release commit SHA, and manifest SHA-256 format.
func ValidatePin(pin Pin) error {
	if !SnapshotRe.MatchString(pin.SnapshotTag) || !CommitRe.MatchString(pin.ReleaseCommit) || !HashRe.MatchString(pin.ManifestSHA256) {
		return errors.New("exact snapshot tag, release commit and independent manifest SHA-256 required")
	}
	return nil
}

// ObjectName returns the CAS asset name for a content-addressed object.
func ObjectName(spec replay.ReleaseAsset) string {
	return "sha256-" + spec.SHA256
}

// IndexName returns the CAS asset name for a snapshot index.
func IndexName(commit, digest string) string {
	return fmt.Sprintf("snapshot-%s-%s.json", commit, digest)
}

// VerifiedFetch fetches a public CAS/snapshot URL and validates its exact size and SHA-256.
func VerifiedFetch(tr Transport, rawURL, dest string, spec replay.ReleaseAsset) error {
	found, err := tr.PublicFetch(rawURL, dest, spec.Bytes, false)
	if err != nil || !found {
		if err == nil {
			err = errors.New("missing transport response")
		}
		return err
	}
	got, derr := replay.DescribeAsset(dest, spec.Bytes)
	if derr != nil || got != spec {
		return fmt.Errorf("asset identity mismatch: %s", filepath.Base(dest))
	}
	return nil
}

// PinnedIndex verifies the tag ref and fetches the independently pinned release manifest.
func PinnedIndex(pin Pin, workDir string, tr Transport) (Index, error) {
	if err := ValidatePin(pin); err != nil {
		return Index{}, err
	}
	actualCommit, err := tr.PublicTagCommit(pin.SnapshotTag, workDir)
	if err != nil {
		return Index{}, err
	}
	if actualCommit != pin.ReleaseCommit {
		return Index{}, errors.New("snapshot tag target mismatch")
	}
	manifestPath := filepath.Join(workDir, replay.ReleaseManifestName)
	found, err := tr.PublicFetch(RawBase+"/"+pin.ReleaseCommit+"/"+replay.ReleaseManifestName, manifestPath, replay.MaxManifestBytes, false)
	if err != nil || !found {
		if err == nil {
			err = errors.New("missing release manifest")
		}
		return Index{}, err
	}
	manifest, err := replay.ParseAndValidateReleaseManifest(manifestPath, pin.ManifestSHA256, true)
	if err != nil {
		return Index{}, err
	}
	if strings.HasPrefix(pin.SnapshotTag, "geoip-v41-snapshot-") {
		parts := strings.Split(strings.TrimPrefix(pin.SnapshotTag, "geoip-v41-snapshot-"), ".")
		if len(parts) != 2 {
			return Index{}, errors.New("snapshot run identity mismatch")
		}
		wantRun := fmt.Sprintf("https://github.com/%s/actions/runs/%s", Repo, parts[0])
		wantAttempt, aerr := strconv.Atoi(parts[1])
		if aerr != nil || manifest.WorkflowRun != wantRun || manifest.RunAttempt != wantAttempt {
			return Index{}, errors.New("snapshot run identity mismatch")
		}
	}
	entries := make(map[string]replay.ReleaseAsset, len(manifest.Assets)+1)
	for k, v := range manifest.Assets {
		entries[k] = v
	}
	manSpec, err := replay.DescribeAsset(manifestPath, replay.MaxManifestBytes)
	if err != nil {
		return Index{}, err
	}
	entries[replay.ReleaseManifestName] = manSpec
	return Index{
		Schema:                1,
		SnapshotTag:           pin.SnapshotTag,
		ReleaseCommit:         pin.ReleaseCommit,
		ReleaseManifestSHA256: pin.ManifestSHA256,
		SourceCommit:          manifest.SourceCommit,
		Objects:               entries,
	}, nil
}

func validIndexInventory(entries map[string]replay.ReleaseAsset) bool {
	inventories := [][]string{
		replay.LegacySnapshotAssets,
		replay.LegacySnapshotAssetsV2,
		replay.LegacyPlaintextSnapshotAssets,
		replay.SnapshotAssets,
		replay.LegacyRISSnapshotAssets,
		replay.LegacyPlaintextRISSnapshotAssets,
		replay.RISSnapshotAssets,
	}
	for _, inv := range inventories {
		if len(entries) != len(inv)+1 {
			continue
		}
		ok := true
		for _, name := range inv {
			if _, exists := entries[name]; !exists {
				ok = false
				break
			}
		}
		if ok {
			if _, exists := entries[replay.ReleaseManifestName]; exists {
				return true
			}
		}
	}
	return false
}

// ParseIndex strictly validates canonical CAS index bytes and name.
func ParseIndex(raw []byte, name string) (Index, error) {
	if len(raw) == 0 || len(raw) > MaxIndex || !IndexRe.MatchString(name) {
		return Index{}, errors.New("invalid index name or size")
	}
	var rawMap map[string]json.RawMessage
	if err := UniqueJSON(raw, &rawMap); err != nil {
		return Index{}, err
	}
	requiredKeys := []string{"objects", "release_commit", "release_manifest_sha256", "schema", "snapshot_tag", "source_commit"}
	if len(rawMap) != len(requiredKeys) {
		return Index{}, errors.New("invalid canonical index")
	}
	for _, k := range requiredKeys {
		if _, ok := rawMap[k]; !ok {
			return Index{}, errors.New("invalid canonical index")
		}
	}
	var schemaNum json.Number
	if err := json.Unmarshal(rawMap["schema"], &schemaNum); err != nil || schemaNum.String() != "1" {
		return Index{}, errors.New("invalid canonical index")
	}
	var idx Index
	if err := UniqueJSON(raw, &idx); err != nil {
		return Index{}, err
	}
	canon, err := CanonicalIndexBytes(idx)
	if err != nil || !bytes.Equal(raw, canon) {
		return Index{}, errors.New("invalid canonical index")
	}
	if err := ValidatePin(Pin{idx.SnapshotTag, idx.ReleaseCommit, idx.ReleaseManifestSHA256}); err != nil {
		return Index{}, err
	}
	if name != IndexName(idx.ReleaseCommit, idx.ReleaseManifestSHA256) || !CommitRe.MatchString(idx.SourceCommit) {
		return Index{}, errors.New("index identity mismatch")
	}
	if !validIndexInventory(idx.Objects) {
		return Index{}, errors.New("invalid object inventory")
	}
	for filename, spec := range idx.Objects {
		if !FilenameRe.MatchString(filename) || spec.Bytes <= 0 || spec.Bytes > replay.MaxAssetBytes || !HashRe.MatchString(spec.SHA256) {
			return Index{}, errors.New("invalid index object")
		}
	}
	manSpec, ok := idx.Objects[replay.ReleaseManifestName]
	if !ok || manSpec.SHA256 != idx.ReleaseManifestSHA256 || manSpec.Bytes > replay.MaxManifestBytes {
		return Index{}, errors.New("index does not bind original manifest")
	}
	return idx, nil
}

// Restore verifies the CAS index and all referenced objects before exclusively claiming outputDir.
func Restore(pin Pin, outputDir string, tr Transport) error {
	absOut, err := filepath.Abs(outputDir)
	if err != nil {
		return err
	}
	if _, lerr := os.Lstat(absOut); lerr == nil {
		return errors.New("output must be new")
	}
	parent := filepath.Dir(absOut)
	if info, serr := os.Stat(parent); serr != nil || !info.IsDir() {
		return errors.New("output must be new")
	}
	work, err := os.MkdirTemp(parent, ".cas-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	expected, err := PinnedIndex(pin, work, tr)
	if err != nil {
		return err
	}
	name := IndexName(pin.ReleaseCommit, pin.ManifestSHA256)
	remote := filepath.Join(work, name)
	found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/"+name, remote, MaxIndex, false)
	if err != nil || !found {
		if err == nil {
			err = errors.New("missing CAS index")
		}
		return err
	}
	raw, err := os.ReadFile(remote)
	if err != nil {
		return err
	}
	got, err := ParseIndex(raw, name)
	if err != nil {
		return err
	}
	if !indicesEqual(got, expected) {
		return errors.New("CAS index differs from trusted manifest")
	}
	stage := filepath.Join(work, "output")
	if err := os.Mkdir(stage, 0o700); err != nil {
		return err
	}
	for filename, spec := range expected.Objects {
		if err := VerifiedFetch(tr, PublicBase+"/"+Tag+"/"+ObjectName(spec), filepath.Join(stage, filename), spec); err != nil {
			return err
		}
	}
	if err := os.Mkdir(absOut, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		_ = os.RemoveAll(absOut)
		return err
	}
	for _, entry := range entries {
		if err := os.Link(filepath.Join(stage, entry.Name()), filepath.Join(absOut, entry.Name())); err != nil {
			_ = os.RemoveAll(absOut)
			return err
		}
	}
	return nil
}

func indicesEqual(a, b Index) bool {
	if a.Schema != b.Schema || a.SnapshotTag != b.SnapshotTag || a.ReleaseCommit != b.ReleaseCommit ||
		a.ReleaseManifestSHA256 != b.ReleaseManifestSHA256 || a.SourceCommit != b.SourceCommit ||
		len(a.Objects) != len(b.Objects) {
		return false
	}
	for k, va := range a.Objects {
		if vb, ok := b.Objects[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// RequireWriter ensures CAS writes only occur inside the trusted main workflow_dispatch run.
func RequireWriter(getenv func(string) string) error {
	if getenv("GITHUB_REPOSITORY") != Repo ||
		getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" ||
		getenv("GITHUB_REF") != "refs/heads/main" ||
		!CommitRe.MatchString(getenv("GITHUB_SHA")) ||
		getenv("GITHUB_WORKFLOW_REF") != Repo+"/.github/workflows/locked-inputs-cas.yml@refs/heads/main" {
		return errors.New("CAS write requires trusted main workflow")
	}
	return nil
}

// ServiceReleaseExists checks whether the locked-inputs-cas service release exists via metadata GET.
func ServiceReleaseExists(tr Transport) (bool, error) {
	stdout, _, code, _ := tr.GH("api", "--include", "--method", "GET", API+"/tags/"+Tag)
	lines := strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return false, errors.New("missing service release HTTP status")
	}
	m := httpLineRe.FindStringSubmatch(lines[0])
	if m == nil {
		return false, errors.New("missing service release HTTP status")
	}
	status := m[1]
	if status == "404" && code == 1 {
		return false, nil
	}
	if status == "200" && code == 0 {
		return true, nil
	}
	return false, fmt.Errorf("service release metadata HTTP %s", status)
}

// Inventory reads the full paginated CAS release asset list, creating the prerelease if requested.
func Inventory(create bool, tr Transport) (map[string]AssetMeta, error) {
	if create {
		exists, err := ServiceReleaseExists(tr)
		if err != nil {
			return nil, err
		}
		if !exists {
			if _, _, _, cerr := tr.GH("release", "create", Tag, "--repo", Repo,
				"--target", tr.Getenv("GITHUB_SHA"),
				"--prerelease", "--latest=false",
				"--title", "Locked GeoIP inputs CAS",
				"--notes", "Pinned replay archive only; not a live source or client release."); cerr != nil {
				return nil, cerr
			}
		}
	}
	relOut, _, _, err := tr.GH("api", API+"/tags/"+Tag)
	if err != nil {
		return nil, err
	}
	var release struct {
		TagName    string `json:"tag_name"`
		Prerelease bool   `json:"prerelease"`
		Draft      bool   `json:"draft"`
		Immutable  bool   `json:"immutable"`
		ID         int64  `json:"id"`
	}
	if err := UniqueJSON([]byte(relOut), &release); err != nil {
		return nil, err
	}
	if release.TagName != Tag || !release.Prerelease || release.Draft || release.Immutable || release.ID <= 0 {
		return nil, errors.New("unexpected service release identity")
	}
	pageOut, _, _, err := tr.GH("api", "--paginate", "--slurp", fmt.Sprintf("%s/%d/assets?per_page=100", API, release.ID))
	if err != nil {
		return nil, err
	}
	var pages [][]AssetMeta
	if err := UniqueJSON([]byte(pageOut), &pages); err != nil || len(pages) == 0 {
		return nil, errors.New("invalid paginated inventory")
	}
	assets := make(map[string]AssetMeta)
	ids := make(map[int64]bool)
	var rawPages [][]map[string]any
	_ = json.Unmarshal([]byte(pageOut), &rawPages)
	for pi, page := range pages {
		for ai, asset := range page {
			name, _ := rawPages[pi][ai]["name"].(string)
			if (!ObjectRe.MatchString(name) && !IndexRe.MatchString(name)) ||
				assets[name].ID != 0 || asset.ID <= 0 || ids[asset.ID] ||
				asset.Size < 0 || asset.Size > replay.MaxAssetBytes ||
				(asset.State != "uploaded" && asset.State != "starter") {
				return nil, errors.New("unexpected CAS inventory")
			}
			ids[asset.ID] = true
			assets[name] = asset
		}
	}
	return assets, nil
}

// Matches checks whether CAS release asset metadata matches a ReleaseAsset spec.
func Matches(asset AssetMeta, spec replay.ReleaseAsset) bool {
	return asset.State == "uploaded" && asset.Size == spec.Bytes && asset.Digest == "sha256:"+spec.SHA256
}

// storedIndices verifies every stored index and its object metadata before GC.
func storedIndices(assets map[string]AssetMeta, workDir string, tr Transport) (map[string]Index, map[string]bool, error) {
	stored := make(map[string]Index)
	refs := make(map[string]bool)
	refused := func(err error) (map[string]Index, map[string]bool, error) {
		return nil, nil, fmt.Errorf("GC refused: %w", err)
	}
	for name, asset := range assets {
		if !IndexRe.MatchString(name) {
			continue
		}
		if asset.State != "uploaded" || asset.Size <= 0 || asset.Size > MaxIndex || !digestRe.MatchString(asset.Digest) {
			return refused(errors.New("invalid stored manifest metadata"))
		}
		path := filepath.Join(workDir, name)
		spec := replay.ReleaseAsset{Bytes: asset.Size, SHA256: strings.TrimPrefix(asset.Digest, "sha256:")}
		if err := VerifiedFetch(tr, PublicBase+"/"+Tag+"/"+name, path, spec); err != nil {
			return refused(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return refused(err)
		}
		data, err := ParseIndex(raw, name)
		if err != nil {
			return refused(err)
		}
		expected, err := PinnedIndex(Pin{data.SnapshotTag, data.ReleaseCommit, data.ReleaseManifestSHA256}, workDir, tr)
		if err != nil {
			return refused(err)
		}
		if !indicesEqual(data, expected) {
			return refused(errors.New("stored index differs from pinned manifest"))
		}
		for _, ospec := range data.Objects {
			obj := ObjectName(ospec)
			existing, ok := assets[obj]
			if !ok || !Matches(existing, ospec) {
				return refused(errors.New("broken stored snapshot"))
			}
			refs[obj] = true
		}
		stored[name] = data
	}
	return stored, refs, nil
}

// PlanRetention selects old automatic indices and exclusively owned objects for removal.
func PlanRetention(assets map[string]AssetMeta, stored map[string]Index, pendingIdx string, pendingObjs map[string]bool, maxAuto, maxPrune int) ([]string, []string, error) {
	if maxAuto < 0 || maxPrune < 0 || !IndexRe.MatchString(pendingIdx) {
		return nil, nil, errors.New("GC refused: invalid retention parameters")
	}
	type candidate struct {
		name    string
		created time.Time
	}
	var candidates []candidate
	auto := 0
	for name, idx := range stored {
		pin := Pin{idx.SnapshotTag, idx.ReleaseCommit, idx.ReleaseManifestSHA256}
		if ApprovedSeedPins[pin] {
			continue
		}
		meta, ok := assets[name]
		if !ok {
			return nil, nil, errors.New("GC refused: missing stored index metadata")
		}
		created, err := time.Parse(time.RFC3339Nano, meta.CreatedAt)
		if err != nil {
			return nil, nil, fmt.Errorf("GC refused: invalid snapshot timestamp: %w", err)
		}
		auto++
		if name != pendingIdx {
			candidates = append(candidates, candidate{name, created})
		}
	}
	if _, exists := stored[pendingIdx]; !exists {
		approved := false
		for pin, allowed := range ApprovedSeedPins {
			if allowed && IndexName(pin.ReleaseCommit, pin.ManifestSHA256) == pendingIdx {
				approved = true
				break
			}
		}
		if !approved {
			auto++
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].created.Equal(candidates[j].created) {
			return candidates[i].name < candidates[j].name
		}
		return candidates[i].created.Before(candidates[j].created)
	})
	n := min(max(0, auto-maxAuto), maxPrune, len(candidates))
	var indices, objects []string
	removed := make(map[string]bool, n)
	for _, c := range candidates[:n] {
		indices = append(indices, c.name)
		removed[c.name] = true
	}
	kept := make(map[string]bool)
	for name, idx := range stored {
		if !removed[name] {
			for _, spec := range idx.Objects {
				kept[ObjectName(spec)] = true
			}
		}
	}
	prune := make(map[string]bool)
	for name := range removed {
		for _, spec := range stored[name].Objects {
			obj := ObjectName(spec)
			if !kept[obj] && !pendingObjs[obj] {
				prune[obj] = true
			}
		}
	}
	for obj := range prune {
		objects = append(objects, obj)
	}
	sort.Strings(objects)
	return indices, objects, nil
}

// OrphanNames returns sorted object names unreferenced by any stored index or pending set and older than OrphanAge.
func OrphanNames(assets map[string]AssetMeta, refs, pending map[string]bool, now time.Time) ([]string, error) {
	var result []string
	for name, asset := range assets {
		if !ObjectRe.MatchString(name) || refs[name] || pending[name] {
			continue
		}
		created, err := time.Parse(time.RFC3339Nano, asset.CreatedAt)
		if err != nil {
			return nil, errors.New("invalid asset timestamp")
		}
		updated, err := time.Parse(time.RFC3339Nano, asset.UpdatedAt)
		if err != nil {
			return nil, errors.New("invalid asset timestamp")
		}
		if updated.Before(created) || now.Before(updated) {
			return nil, errors.New("invalid asset timestamp")
		}
		if now.Sub(updated) > OrphanAge {
			result = append(result, name)
		}
	}
	sort.Strings(result)
	return result, nil
}

// CheckCapacity verifies adding pending objects stays within MaxAssets and MaxTotal.
func CheckCapacity(assets map[string]AssetMeta, pending map[string]replay.ReleaseAsset) (map[string]replay.ReleaseAsset, error) {
	added := make(map[string]replay.ReleaseAsset)
	var totalBytes int64
	for _, a := range assets {
		totalBytes += a.Size
	}
	var addedBytes int64
	for name, spec := range pending {
		if _, exists := assets[name]; !exists {
			added[name] = spec
			addedBytes += spec.Bytes
		}
	}
	if len(assets)+len(added) > MaxAssets || totalBytes+addedBytes > MaxTotal {
		return nil, errors.New("CAS capacity exceeded; approved snapshots must not be deleted")
	}
	return added, nil
}

func inventoriesEqual(a, b map[string]AssetMeta) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// Seed publishes a verified immutable snapshot into the locked-inputs-cas service release.
func Seed(pin Pin, automatic bool, tr Transport, stdout io.Writer) error {
	if stdout == nil {
		stdout = io.Discard
	}
	if err := RequireWriter(tr.Getenv); err != nil {
		return err
	}
	if err := ValidatePin(pin); err != nil {
		return err
	}
	if !automatic && !ApprovedSeedPins[pin] {
		return errors.New("snapshot is not approved for public CAS export")
	}
	started := tr.Now()
	work, err := os.MkdirTemp("", "cas-seed-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	expected, err := PinnedIndex(pin, work, tr)
	if err != nil {
		return err
	}
	staged := filepath.Join(work, "stage")
	if err := os.Mkdir(staged, 0o700); err != nil {
		return err
	}
	pending := make(map[string]replay.ReleaseAsset)
	var originalBytes int64
	filenames := make([]string, 0, len(expected.Objects))
	for filename := range expected.Objects {
		filenames = append(filenames, filename)
	}
	sort.Strings(filenames)
	for _, filename := range filenames {
		spec := expected.Objects[filename]
		originalBytes += spec.Bytes
		obj := ObjectName(spec)
		if prev, exists := pending[obj]; exists {
			if prev != spec {
				return errors.New("conflicting original asset identity")
			}
			dup := filepath.Join(work, "duplicate-asset")
			if err := VerifiedFetch(tr, PublicBase+"/"+pin.SnapshotTag+"/"+filename, dup, spec); err != nil {
				return err
			}
			_ = os.Remove(dup)
		} else {
			if err := VerifiedFetch(tr, PublicBase+"/"+pin.SnapshotTag+"/"+filename, filepath.Join(staged, obj), spec); err != nil {
				return err
			}
			pending[obj] = spec
		}
	}
	if automatic {
		if err := AuthorizeExport(expected, staged, tr); err != nil {
			return errors.New("automatic public CAS export policy rejected snapshot")
		}
	}
	idxName := IndexName(pin.ReleaseCommit, pin.ManifestSHA256)
	canon, err := CanonicalIndexBytes(expected)
	if err != nil {
		return err
	}
	idxPath := filepath.Join(staged, idxName)
	if err := os.WriteFile(idxPath, canon, 0o600); err != nil {
		return err
	}
	if _, err := ParseIndex(canon, idxName); err != nil {
		return err
	}
	idxSpec, err := replay.DescribeAsset(idxPath, MaxIndex)
	if err != nil {
		return err
	}
	pending[idxName] = idxSpec

	assets, err := Inventory(true, tr)
	if err != nil {
		return err
	}
	stored, refs, err := storedIndices(assets, work, tr)
	if err != nil {
		return err
	}
	starterDeletions := make([]string, 0)
	for obj, spec := range pending {
		if existing, ok := assets[obj]; ok {
			if existing.State == "starter" {
				starterDeletions = append(starterDeletions, obj)
				continue
			}
			if existing.State != "uploaded" || !Matches(existing, spec) {
				return errors.New("existing object differs; no overwrite")
			}
			if obj != idxName {
				if err := VerifiedFetch(tr, PublicBase+"/"+Tag+"/"+obj, filepath.Join(work, "check-"+obj), spec); err != nil {
					return err
				}
			}
		}
	}
	pendingSet := make(map[string]bool, len(pending))
	for k := range pending {
		pendingSet[k] = true
	}
	pruneIndices, pruneObjects, err := PlanRetention(assets, stored, idxName, pendingSet, MaxAutoSnapshots, MaxPruneSnapshotsPerRun)
	if err != nil {
		return err
	}
	orphans, err := OrphanNames(assets, refs, pendingSet, tr.Now())
	if err != nil {
		return err
	}
	objects := make(map[string]bool, len(pruneObjects)+len(orphans))
	for _, obj := range append(pruneObjects, orphans...) {
		objects[obj] = true
	}
	deleteObjects := make([]string, 0, len(objects))
	for obj := range objects {
		deleteObjects = append(deleteObjects, obj)
	}
	sort.Strings(deleteObjects)
	sort.Strings(starterDeletions)
	deletions := append(append(append([]string(nil), pruneIndices...), deleteObjects...), starterDeletions...)
	removed := make(map[string]bool, len(deletions))
	for _, name := range deletions {
		removed[name] = true
	}
	projected := make(map[string]AssetMeta, len(assets))
	for k, v := range assets {
		if !removed[k] {
			projected[k] = v
		}
	}
	toUpload, err := CheckCapacity(projected, pending)
	if err != nil {
		return err
	}
	if len(deletions) > 0 {
		cur, err := Inventory(false, tr)
		if err != nil {
			return err
		}
		if !inventoriesEqual(cur, assets) {
			return errors.New("CAS inventory changed during cleanup")
		}
		for _, obj := range deletions {
			if _, _, _, derr := tr.GH("api", "--method", "DELETE", fmt.Sprintf("%s/assets/%d", API, assets[obj].ID)); derr != nil {
				return derr
			}
			delete(assets, obj)
		}
		after, err := Inventory(false, tr)
		if err != nil {
			return err
		}
		if !inventoriesEqual(after, assets) {
			return errors.New("CAS inventory changed during cleanup")
		}
		if len(pruneIndices) > 0 || len(deleteObjects) > 0 {
			fmt.Fprintf(stdout, "CAS prune: removed %d snapshots, %d objects (%d orphans)\n", len(pruneIndices), len(deleteObjects), len(orphans))
		}
		if len(starterDeletions) > 0 {
			fmt.Fprintf(stdout, "CAS cleanup: removed %d starter assets\n", len(starterDeletions))
		}
	}
	order := make([]string, 0, len(pending))
	for obj := range pending {
		if obj != idxName {
			order = append(order, obj)
		}
	}
	sort.Strings(order)
	order = append(order, idxName)
	for _, obj := range order {
		cur, err := Inventory(false, tr)
		if err != nil {
			return err
		}
		if !inventoriesEqual(cur, assets) {
			return errors.New("CAS inventory changed before upload")
		}
		if _, need := toUpload[obj]; !need {
			continue
		}
		var after map[string]AssetMeta
		uploaded := false
		for attempt := 0; attempt < 3; attempt++ {
			_, _, _, uerr := tr.GH("release", "upload", Tag, filepath.Join(staged, obj), "--repo", Repo)
			if uerr == nil {
				after, err = Inventory(false, tr)
				if err != nil {
					return err
				}
				if len(after) != len(assets)+1 || !Matches(after[obj], pending[obj]) {
					return errors.New("CAS inventory changed after upload")
				}
				for k, va := range assets {
					if vb, ok := after[k]; !ok || va != vb {
						return errors.New("CAS inventory changed after upload")
					}
				}
				uploaded = true
				break
			}
			if attempt == 2 {
				return uerr
			}
			cur, ierr := Inventory(false, tr)
			if ierr != nil {
				return ierr
			}
			for k, va := range assets {
				if vb, ok := cur[k]; !ok || va != vb {
					return errors.New("CAS inventory changed after upload")
				}
			}
			if len(cur) < len(assets) || len(cur) > len(assets)+1 {
				return errors.New("CAS inventory changed after upload")
			}
			for k := range cur {
				if _, ok := assets[k]; !ok && k != obj {
					return errors.New("CAS inventory changed after upload")
				}
			}
			if existing, ok := cur[obj]; ok {
				switch existing.State {
				case "uploaded":
					if !Matches(existing, pending[obj]) {
						return errors.New("CAS inventory changed after upload")
					}
					after = cur
					uploaded = true
				case "starter":
					if _, _, _, derr := tr.GH("api", "--method", "DELETE", fmt.Sprintf("%s/assets/%d", API, existing.ID)); derr != nil {
						return derr
					}
					afterDelete, derr := Inventory(false, tr)
					if derr != nil {
						return derr
					}
					if !inventoriesEqual(afterDelete, assets) {
						return errors.New("CAS inventory changed after upload")
					}
				default:
					return errors.New("CAS inventory changed after upload")
				}
			}
			if uploaded {
				break
			}
			tr.Sleep([]time.Duration{5 * time.Second, 15 * time.Second}[attempt])
		}
		if !uploaded {
			return errors.New("CAS upload retry exhausted")
		}
		if err := VerifiedFetch(tr, PublicBase+"/"+Tag+"/"+obj, filepath.Join(work, "uploaded-"+obj), pending[obj]); err != nil {
			return err
		}
		assets = after
	}
	if err := Restore(pin, filepath.Join(work, "readback"), tr); err != nil {
		return err
	}
	var totalBytes, uniqueBytes int64
	for _, a := range assets {
		totalBytes += a.Size
	}
	for k, s := range pending {
		if k != idxName {
			uniqueBytes += s.Bytes
		}
	}
	fmt.Fprintf(stdout, "CAS inventory: %d assets, %d bytes\n", len(assets), totalBytes)
	fmt.Fprintf(stdout, "CAS seed wall_seconds=%.3f original_bytes=%d unique_object_bytes=%d\n",
		tr.Now().Sub(started).Seconds(), originalBytes, uniqueBytes)
	if len(assets)*5 >= MaxAssets*4 || totalBytes*5 >= MaxTotal*4 {
		fmt.Fprintln(stdout, "::warning::CAS inventory at or above 80% capacity")
	}
	return nil
}
