package cas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type fakeTransport struct {
	tagCommits  map[string]string
	files       map[string][]byte
	missing     map[string]bool
	failURL     map[string]error
	directFiles map[string][]byte
	directCalls int
	publicCalls int
	ghFn        func(args ...string) (string, string, int, error)
	logFn       func(path string) (string, error)
	now         time.Time
	env         map[string]string
	sleepCalled int
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{
		tagCommits:  map[string]string{},
		files:       map[string][]byte{},
		missing:     map[string]bool{},
		failURL:     map[string]error{},
		directFiles: map[string][]byte{},
		now:         time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		env:         map[string]string{},
	}
}

func (f *fakeTransport) PublicFetch(rawURL, dest string, cap int64, allowMissing bool) (bool, error) {
	f.publicCalls++
	if err, ok := f.failURL[rawURL]; ok {
		return false, err
	}
	if f.missing[rawURL] {
		if allowMissing {
			return false, nil
		}
		return false, errors.New("public transport HTTP 404")
	}
	data, ok := f.files[rawURL]
	if !ok {
		if allowMissing {
			return false, nil
		}
		return false, fmt.Errorf("missing fake URL %s", rawURL)
	}
	if int64(len(data)) > cap {
		return false, errors.New("empty or oversized transport response")
	}
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

func (f *fakeTransport) DirectFetch(rawURL, dest string, cap int64) error {
	f.directCalls++
	data, ok := f.directFiles[rawURL]
	if !ok {
		return fmt.Errorf("missing direct URL %s", rawURL)
	}
	if int64(len(data)) > cap {
		return errors.New("oversized direct response")
	}
	return os.WriteFile(dest, data, 0o600)
}

func (f *fakeTransport) PublicTagCommit(tag, _ string) (string, error) {
	sha, ok := f.tagCommits[tag]
	if !ok {
		return "", errors.New("public Git tag lookup failed")
	}
	return sha, nil
}

func (f *fakeTransport) GH(args ...string) (string, string, int, error) {
	if f.ghFn != nil {
		return f.ghFn(args...)
	}
	return "", "unconfigured", 1, errors.New("unconfigured gh")
}

func (f *fakeTransport) DownloadJobLog(path string) (string, error) {
	if f.logFn != nil {
		return f.logFn(path)
	}
	return "", errors.New("unconfigured log")
}

func (f *fakeTransport) Now() time.Time         { return f.now }
func (f *fakeTransport) Sleep(time.Duration)    { f.sleepCalled++ }
func (f *fakeTransport) Getenv(k string) string { return f.env[k] }

func shaSpec(b []byte) replay.ReleaseAsset {
	s := sha256.Sum256(b)
	return replay.ReleaseAsset{Bytes: int64(len(b)), SHA256: hex.EncodeToString(s[:])}
}

func makeSnapshotFixture(t *testing.T, tr *fakeTransport, tag, commit, srcCommit string) (Pin, Index) {
	t.Helper()
	assets := map[string]replay.ReleaseAsset{}
	blobs := map[string][]byte{}
	for _, name := range replay.RISSnapshotAssets {
		body := []byte("asset-" + name)
		spec := shaSpec(body)
		assets[name] = spec
		blobs[ObjectName(spec)] = body
	}
	parts := strings.Split(strings.TrimPrefix(tag, "geoip-v41-snapshot-"), ".")
	runURL := fmt.Sprintf("https://github.com/%s/actions/runs/%s", Repo, parts[0])
	attempt := 1
	man := replay.ReleaseManifest{
		Schema:       replay.SchemaRIS,
		SourceCommit: srcCommit,
		WorkflowRun:  runURL,
		RunAttempt:   attempt,
		Assets:       assets,
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	manBytes = append(manBytes, '\n')
	manSpec := shaSpec(manBytes)
	pin := Pin{SnapshotTag: tag, ReleaseCommit: commit, ManifestSHA256: manSpec.SHA256}
	tr.tagCommits[tag] = commit
	tr.files[RawBase+"/"+commit+"/"+replay.ReleaseManifestName] = manBytes

	objects := map[string]replay.ReleaseAsset{replay.ReleaseManifestName: manSpec}
	for k, v := range assets {
		objects[k] = v
	}
	idx := Index{
		Schema:                1,
		SnapshotTag:           tag,
		ReleaseCommit:         commit,
		ReleaseManifestSHA256: manSpec.SHA256,
		SourceCommit:          srcCommit,
		Objects:               objects,
	}
	canon, _ := CanonicalIndexBytes(idx)
	tr.files[PublicBase+"/"+Tag+"/"+IndexName(commit, manSpec.SHA256)] = canon
	for objName, body := range blobs {
		tr.files[PublicBase+"/"+Tag+"/"+objName] = body
	}
	tr.files[PublicBase+"/"+Tag+"/"+ObjectName(manSpec)] = manBytes
	return pin, idx
}

func TestRestoreExactBytesAndFailClosedCases(t *testing.T) {
	tr := newFakeTransport()
	tag := "geoip-v41-snapshot-100.1"
	commit := strings.Repeat("a", 40)
	src := strings.Repeat("b", 40)
	pin, idx := makeSnapshotFixture(t, tr, tag, commit, src)

	out := filepath.Join(t.TempDir(), "restored")
	if err := Restore(pin, out, tr); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for name, spec := range idx.Objects {
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || shaSpec(got) != spec {
			t.Fatalf("mismatch for %s", name)
		}
	}

	// Refuse existing empty output directory.
	empty := filepath.Join(t.TempDir(), "empty")
	_ = os.Mkdir(empty, 0o700)
	if err := Restore(pin, empty, tr); err == nil {
		t.Fatal("expected Restore to refuse pre-existing directory")
	}

	// Corrupt object fails closed without creating output.
	anyName := "geoip_RU.dat"
	anyObj := PublicBase + "/" + Tag + "/" + ObjectName(idx.Objects[anyName])
	orig := tr.files[anyObj]
	tr.files[anyObj] = append([]byte("X"), orig[1:]...)
	badOut := filepath.Join(t.TempDir(), "bad")
	if err := Restore(pin, badOut, tr); err == nil {
		t.Fatal("expected corrupt object failure")
	}
	if _, err := os.Lstat(badOut); err == nil {
		t.Fatal("bad output should not exist")
	}
	tr.files[anyObj] = orig

	// Missing index fails closed.
	tr.missing[PublicBase+"/"+Tag+"/"+IndexName(commit, pin.ManifestSHA256)] = true
	if err := Restore(pin, badOut, tr); err == nil {
		t.Fatal("expected missing index failure")
	}
}

func TestParseIndexAcceptsLegacyPlaintextInventories(t *testing.T) {
	tr := newFakeTransport()
	tag := "geoip-v41-snapshot-100.1"
	commit := strings.Repeat("a", 40)
	pin, current := makeSnapshotFixture(t, tr, tag, commit, strings.Repeat("b", 40))
	indexName := IndexName(pin.ReleaseCommit, pin.ManifestSHA256)

	for _, inventory := range [][]string{replay.LegacyRISSnapshotAssets, replay.LegacySnapshotAssetsV2, replay.LegacyPlaintextRISSnapshotAssets, replay.LegacyPlaintextSnapshotAssets} {
		t.Run(fmt.Sprintf("assets=%d", len(inventory)), func(t *testing.T) {
			idx := current
			idx.Objects = map[string]replay.ReleaseAsset{replay.ReleaseManifestName: current.Objects[replay.ReleaseManifestName]}
			for _, asset := range inventory {
				idx.Objects[asset] = current.Objects[asset]
			}
			raw, err := CanonicalIndexBytes(idx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseIndex(raw, indexName); err != nil {
				t.Fatalf("ParseIndex rejected legacy inventory: %v", err)
			}
		})
	}
}

func TestParseIndexRejectsDuplicateKeysAndBadNames(t *testing.T) {
	tr := newFakeTransport()
	pin, idx := makeSnapshotFixture(t, tr, "geoip-v41-snapshot-200.1", strings.Repeat("c", 40), strings.Repeat("d", 40))
	name := IndexName(pin.ReleaseCommit, pin.ManifestSHA256)
	canon, _ := CanonicalIndexBytes(idx)
	if _, err := ParseIndex(canon, name); err != nil {
		t.Fatalf("expected valid canonical index: %v", err)
	}
	dup := `{"schema":1,"schema":1}`
	if _, err := ParseIndex([]byte(dup), name); err == nil {
		t.Fatal("expected duplicate JSON key rejection")
	}
	if _, err := ParseIndex(canon, "bad-name.json"); err == nil {
		t.Fatal("expected bad index name rejection")
	}
}

func TestCapacityAndGCBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	assets := map[string]AssetMeta{}
	for i := range MaxAssets - 1 {
		h := fmt.Sprintf("%064x", i)
		assets["sha256-"+h] = AssetMeta{ID: int64(i + 1), Size: 10, State: "uploaded", Digest: "sha256:" + h, CreatedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339)}
	}
	oneNew := map[string]replay.ReleaseAsset{"sha256-" + strings.Repeat("f", 64): {Bytes: 10, SHA256: strings.Repeat("f", 64)}}
	if _, err := CheckCapacity(assets, oneNew); err != nil {
		t.Fatalf("expected exact 900 capacity to pass: %v", err)
	}
	twoNew := map[string]replay.ReleaseAsset{
		"sha256-" + strings.Repeat("e", 64): {Bytes: 10, SHA256: strings.Repeat("e", 64)},
		"sha256-" + strings.Repeat("f", 64): {Bytes: 10, SHA256: strings.Repeat("f", 64)},
	}
	if _, err := CheckCapacity(assets, twoNew); err == nil {
		t.Fatal("expected 901 assets overflow rejection")
	}

	// GC boundary: exactly 7 days is NOT orphan; 7 days + 1s IS orphan.
	old := "sha256-" + strings.Repeat("1", 64)
	edge := "sha256-" + strings.Repeat("2", 64)
	refd := "sha256-" + strings.Repeat("3", 64)
	gcAssets := map[string]AssetMeta{
		old:  {ID: 1, Size: 1, CreatedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-(OrphanAge + time.Second)).Format(time.RFC3339)},
		edge: {ID: 2, Size: 1, CreatedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-OrphanAge).Format(time.RFC3339)},
		refd: {ID: 3, Size: 1, CreatedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)},
	}
	orphans, err := OrphanNames(gcAssets, map[string]bool{refd: true}, map[string]bool{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(orphans) != 1 || orphans[0] != old {
		t.Fatalf("unexpected orphans: %v", orphans)
	}
}

func TestPublicationPinAndResolve(t *testing.T) {
	tag := "geoip-v41-snapshot-500.1"
	commit := strings.Repeat("1", 40)
	digest := strings.Repeat("2", 64)
	goodLog := fmt.Sprintf(
		"2026-12-15T10:00:00Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED %s %s %s\n"+
			"2026-12-15T10:01:00Z PUBLICATION_GENERATION: VERIFIED %s %s\n",
		tag, commit, digest, tag, commit,
	)
	pin, err := PublicationPin(goodLog)
	if err != nil || pin != (Pin{tag, commit, digest}) {
		t.Fatalf("unexpected pin: %+v err=%v", pin, err)
	}
	// Missing markers returns IncompletePublicationLog for retry.
	var inc *IncompletePublicationLog
	if _, err := PublicationPin("hello\n"); !errors.As(err, &inc) {
		t.Fatalf("expected IncompletePublicationLog, got %v", err)
	}
	// Wrong order rejected.
	reversed := fmt.Sprintf(
		"2026-12-15T10:00:00Z PUBLICATION_GENERATION: VERIFIED %s %s\n"+
			"2026-12-15T10:01:00Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED %s %s %s\n",
		tag, commit, tag, commit, digest,
	)
	if _, err := PublicationPin(reversed); err == nil {
		t.Fatal("expected reversed marker rejection")
	}

	// End-to-end Resolve with transient log retry and commit trailer verification.
	tr := newFakeTransport()
	run := WorkflowRun{
		ID:         500,
		RunAttempt: 1,
		Path:       ProductionWorkflowPath,
		HeadBranch: "main",
		HeadSHA:    strings.Repeat("a", 40),
		Event:      "push",
		Status:     "completed",
		Conclusion: "success",
	}
	run.Repository.FullName = Repo
	run.HeadRepository.FullName = Repo
	runJSON, _ := json.Marshal(run)
	jobsJSON := fmt.Sprintf(`{"total_count":1,"jobs":[{"id":999,"name":"publish","status":"completed","conclusion":"success","steps":[{"name":%q,"conclusion":"success"},{"name":%q,"conclusion":"success"}]}]}`, StageStepName, CompleteStepName)
	commitJSON := fmt.Sprintf(`{"sha":%q,"commit":{"message":"release\n\nV41-Manifest-SHA256: %s\n"}}`, commit, digest)
	tr.ghFn = func(args ...string) (string, string, int, error) {
		p := args[1]
		switch {
		case strings.HasSuffix(p, "/attempts/1"):
			return string(runJSON), "", 0, nil
		case strings.Contains(p, "/jobs?"):
			return jobsJSON, "", 0, nil
		case strings.Contains(p, "/commits/"):
			return commitJSON, "", 0, nil
		}
		return "", "404", 1, errors.New("not found")
	}
	attempts := 0
	tr.logFn = func(string) (string, error) {
		attempts++
		if attempts == 1 {
			return "still streaming\n", nil
		}
		return goodLog, nil
	}
	var out bytes.Buffer
	resolved, err := Resolve(run, tr, &out)
	if err != nil || resolved == nil || *resolved != pin || attempts != 2 || tr.sleepCalled != 1 {
		t.Fatalf("Resolve mismatch: pin=%v err=%v attempts=%d sleeps=%d", resolved, err, attempts, tr.sleepCalled)
	}
}

func TestArchiveCacheDeduplicationCASAndCorruption(t *testing.T) {
	tmp := t.TempDir()
	store := filepath.Join(tmp, "store")
	_ = os.Mkdir(store, 0o700)
	payload := []byte("pinned compressed bytes")
	spec := shaSpec(payload)
	srcURL := "https://example.org/archive.tar.gz"
	casURL := PublicBase + "/" + Tag + "/" + ObjectName(spec)

	// 1. Local cache deduplicates across roles.
	tr := newFakeTransport()
	tr.directFiles[srcURL] = payload
	first := filepath.Join(tmp, "first")
	second := filepath.Join(tmp, "second")
	if err := AcquireArchive("role1", spec, srcURL, first, store, false, tr, nil); err != nil {
		t.Fatal(err)
	}
	if err := AcquireArchive("role2", spec, srcURL, second, store, false, tr, nil); err != nil {
		t.Fatal(err)
	}
	if tr.directCalls != 1 {
		t.Fatalf("expected 1 direct fetch, got %d", tr.directCalls)
	}

	// 2. Corrupt cache object fails closed with NO network fallback.
	_ = os.WriteFile(filepath.Join(store, spec.SHA256), bytes.Repeat([]byte("X"), len(payload)), 0o600)
	if err := AcquireArchive("role2", spec, srcURL, filepath.Join(tmp, "bad"), store, true, tr, nil); err == nil {
		t.Fatal("expected corrupt cache object failure")
	}
	if tr.directCalls != 1 || tr.publicCalls != 0 {
		t.Fatalf("corrupt cache must not fall back: direct=%d public=%d", tr.directCalls, tr.publicCalls)
	}

	// 3. CAS hit avoids direct fetch; CAS miss/error falls back to pinned source.
	for _, tc := range []string{"hit", "miss", "error"} {
		subStore := filepath.Join(tmp, "store-"+tc)
		_ = os.Mkdir(subStore, 0o700)
		ft := newFakeTransport()
		ft.directFiles[srcURL] = payload
		if tc == "hit" {
			ft.files[casURL] = payload
		} else if tc == "miss" {
			ft.missing[casURL] = true
		} else {
			ft.failURL[casURL] = errors.New("boom")
		}
		var log bytes.Buffer
		dest := filepath.Join(tmp, "out-"+tc)
		if err := AcquireArchive("arch", spec, srcURL, dest, subStore, true, ft, &log); err != nil {
			t.Fatalf("%s: %v", tc, err)
		}
		got, _ := os.ReadFile(dest)
		if !bytes.Equal(got, payload) {
			t.Fatalf("%s: payload mismatch", tc)
		}
		wantDirect := 1
		if tc == "hit" {
			wantDirect = 0
		}
		if ft.directCalls != wantDirect {
			t.Fatalf("%s: directCalls=%d want=%d", tc, ft.directCalls, wantDirect)
		}
	}
}

func TestDefaultTransportPublicFetchRejectsBadHostAndRedirects(t *testing.T) {
	tr := NewDefaultTransport()
	dest := filepath.Join(t.TempDir(), "x")
	if _, err := tr.PublicFetch("https://evil.invalid/foo", dest, 100, false); err == nil {
		t.Fatal("expected bad origin rejection")
	}
	// Ensure DirectFetch strips Authorization header across redirect.
	var sawAuth bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	_ = sawAuth
}

func TestWriterContextAndUnapprovedPin(t *testing.T) {
	env := map[string]string{
		"GITHUB_REPOSITORY":   Repo,
		"GITHUB_EVENT_NAME":   "workflow_dispatch",
		"GITHUB_REF":          "refs/heads/main",
		"GITHUB_SHA":          strings.Repeat("a", 40),
		"GITHUB_WORKFLOW_REF": Repo + "/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
	}
	if err := RequireWriter(func(k string) string { return env[k] }); err != nil {
		t.Fatalf("expected valid writer context: %v", err)
	}
	badEnv := map[string]string{"GITHUB_REPOSITORY": Repo, "GITHUB_EVENT_NAME": "pull_request"}
	if err := RequireWriter(func(k string) string { return badEnv[k] }); err == nil {
		t.Fatal("expected pull_request writer rejection")
	}
	tr := newFakeTransport()
	tr.env = env
	unapproved := Pin{"geoip-v41-snapshot-999.1", strings.Repeat("a", 40), strings.Repeat("b", 64)}
	if err := Seed(unapproved, false, tr, nil); err == nil || !strings.Contains(err.Error(), "not approved") {
		t.Fatalf("expected unapproved pin rejection, got %v", err)
	}
}

type publicFetchTestTransport struct{}

func (publicFetchTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("archive")), Header: make(http.Header), Request: req}, nil
}

type publicFetchRoundTripFunc func(*http.Request) (*http.Response, error)

func (f publicFetchRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type publicFetchErrorReader struct{}

func (publicFetchErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("temporary body read failure")
}

func publicFetchResponse(req *http.Request, code int, body string, headers http.Header) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: headers, Request: req}
}

func withPublicFetchTransport(t *testing.T, rt http.RoundTripper) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = rt
	t.Cleanup(func() { http.DefaultTransport = old })
}

func TestDefaultTransportPublicFetchRetriesTransientResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		codes  []int
		delays []time.Duration
	}{
		{name: "503 twice", codes: []int{503, 503, 200}, delays: []time.Duration{2 * time.Second, 4 * time.Second}},
		{name: "429", codes: []int{429, 200}, delays: []time.Duration{2 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if got := req.URL.String(); got != PublicBase+"/"+Tag+"/archive" {
					t.Errorf("request URL = %q", got)
				}
				return publicFetchResponse(req, tc.codes[calls-1], "payload", nil), nil
			}))
			var delays []time.Duration
			tr := NewDefaultTransport()
			tr.sleepFn = func(d time.Duration) { delays = append(delays, d) }
			dest := filepath.Join(t.TempDir(), "archive")
			found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", dest, 100, false)
			if err != nil || !found {
				t.Fatalf("PublicFetch = (%v, %v)", found, err)
			}
			got, err := os.ReadFile(dest)
			if err != nil || string(got) != "payload" {
				t.Fatalf("dest = %q, %v", got, err)
			}
			if calls != len(tc.codes) || tr.HTTPRequests.Load() != int64(len(tc.codes)) {
				t.Fatalf("calls=%d HTTPRequests=%d, want %d", calls, tr.HTTPRequests.Load(), len(tc.codes))
			}
			if !reflect.DeepEqual(delays, tc.delays) {
				t.Fatalf("backoff = %v, want %v", delays, tc.delays)
			}
		})
	}
}

func TestDefaultTransportPublicFetchPersistent503(t *testing.T) {
	calls := 0
	withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return publicFetchResponse(req, http.StatusServiceUnavailable, "busy", nil), nil
	}))
	tr := NewDefaultTransport()
	var delays []time.Duration
	tr.sleepFn = func(d time.Duration) { delays = append(delays, d) }
	dest := filepath.Join(t.TempDir(), "archive")
	found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", dest, 100, false)
	if found || err == nil || err.Error() != "public transport HTTP 503 on github.com (after 6 attempts)" {
		t.Fatalf("PublicFetch = (%v, %v)", found, err)
	}
	if calls != 6 || tr.HTTPRequests.Load() != 6 {
		t.Fatalf("calls=%d HTTPRequests=%d, want 6", calls, tr.HTTPRequests.Load())
	}
	wantDelays := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second}
	if !reflect.DeepEqual(delays, wantDelays) {
		t.Fatalf("backoff = %v, want %v", delays, wantDelays)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("dest remains after retries: stat error %v", err)
	}
}

func TestDefaultTransportPublicFetchPersistent503OnRedirectHost(t *testing.T) {
	calls := 0
	withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Host == "github.com" {
			headers := make(http.Header)
			headers.Set("Location", "https://release-assets.githubusercontent.com/download")
			return publicFetchResponse(req, http.StatusFound, "", headers), nil
		}
		if req.URL.Host != "release-assets.githubusercontent.com" {
			t.Errorf("request host = %q", req.URL.Host)
		}
		return publicFetchResponse(req, http.StatusServiceUnavailable, "busy", nil), nil
	}))
	tr := NewDefaultTransport()
	tr.sleepFn = func(time.Duration) {}
	found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", filepath.Join(t.TempDir(), "archive"), 100, false)
	wantErr := "public transport HTTP 503 on release-assets.githubusercontent.com (after 6 attempts)"
	if found || err == nil || err.Error() != wantErr {
		t.Fatalf("PublicFetch = (%v, %v), want error %q", found, err, wantErr)
	}
	if calls != 12 || tr.HTTPRequests.Load() != 12 {
		t.Fatalf("calls=%d HTTPRequests=%d, want 12", calls, tr.HTTPRequests.Load())
	}
}

func TestDefaultTransportPublicFetchDoesNotRetryNonTransientStatuses(t *testing.T) {
	for _, tc := range []struct {
		code         int
		allowMissing bool
		wantFound    bool
	}{
		{code: http.StatusNotFound},
		{code: http.StatusNotFound, allowMissing: true},
		{code: http.StatusForbidden},
	} {
		calls := 0
		withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return publicFetchResponse(req, tc.code, "", nil), nil
		}))
		tr := NewDefaultTransport()
		tr.sleepFn = func(time.Duration) { t.Error("unexpected retry") }
		found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", filepath.Join(t.TempDir(), "archive"), 100, tc.allowMissing)
		if found != tc.wantFound || calls != 1 || tr.HTTPRequests.Load() != 1 {
			t.Fatalf("status %d allowMissing=%v: found=%v calls=%d requests=%d", tc.code, tc.allowMissing, found, calls, tr.HTTPRequests.Load())
		}
		if tc.allowMissing && tc.code == http.StatusNotFound {
			if err != nil {
				t.Fatalf("allowMissing 404 error = %v", err)
			}
		} else if err == nil {
			t.Fatalf("status %d: expected error", tc.code)
		}
	}
}

func TestDefaultTransportPublicFetchRetryRestartsAtOriginalURL(t *testing.T) {
	origin := PublicBase + "/" + Tag + "/archive"
	target := "https://release-assets.githubusercontent.com/download"
	wantURLs := []string{origin, target, origin, target}
	codes := []int{302, 503, 302, 200}
	calls := 0
	withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls >= len(codes) {
			t.Fatalf("unexpected request %s", req.URL)
		}
		if got := req.URL.String(); got != wantURLs[calls] {
			t.Errorf("request %d URL = %q, want %q", calls+1, got, wantURLs[calls])
		}
		code := codes[calls]
		calls++
		headers := make(http.Header)
		if code == http.StatusFound {
			headers.Set("Location", target)
		}
		body := ""
		if code == http.StatusOK {
			body = "archive"
		}
		return publicFetchResponse(req, code, body, headers), nil
	}))
	tr := NewDefaultTransport()
	var delays []time.Duration
	tr.sleepFn = func(d time.Duration) { delays = append(delays, d) }
	dest := filepath.Join(t.TempDir(), "archive")
	found, err := tr.PublicFetch(origin, dest, 100, false)
	if err != nil || !found {
		t.Fatalf("PublicFetch = (%v, %v)", found, err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "archive" {
		t.Fatalf("dest = %q, %v", got, err)
	}
	if calls != 4 || tr.HTTPRequests.Load() != 4 || !reflect.DeepEqual(delays, []time.Duration{2 * time.Second}) {
		t.Fatalf("calls=%d requests=%d delays=%v", calls, tr.HTTPRequests.Load(), delays)
	}
}

func TestDefaultTransportPublicFetchRetriesRequestAndBodyReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   publicFetchRoundTripFunc
	}{
		{
			name: "client do",
			rt: func() publicFetchRoundTripFunc {
				calls := 0
				return func(req *http.Request) (*http.Response, error) {
					calls++
					if calls == 1 {
						return nil, errors.New("temporary connection failure")
					}
					return publicFetchResponse(req, http.StatusOK, "archive", nil), nil
				}
			}(),
		},
		{
			name: "io copy",
			rt: func() publicFetchRoundTripFunc {
				calls := 0
				return func(req *http.Request) (*http.Response, error) {
					calls++
					if calls == 1 {
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(publicFetchErrorReader{}), Header: make(http.Header), Request: req}, nil
					}
					return publicFetchResponse(req, http.StatusOK, "archive", nil), nil
				}
			}(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return tc.rt(req)
			}))
			tr := NewDefaultTransport()
			var delays []time.Duration
			tr.sleepFn = func(d time.Duration) { delays = append(delays, d) }
			dest := filepath.Join(t.TempDir(), "archive")
			found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", dest, 100, false)
			if err != nil || !found {
				t.Fatalf("PublicFetch = (%v, %v)", found, err)
			}
			got, err := os.ReadFile(dest)
			if err != nil || string(got) != "archive" {
				t.Fatalf("dest = %q, %v", got, err)
			}
			if calls != 2 || tr.HTTPRequests.Load() != 2 || !reflect.DeepEqual(delays, []time.Duration{2 * time.Second}) {
				t.Fatalf("calls=%d requests=%d delays=%v", calls, tr.HTTPRequests.Load(), delays)
			}
		})
	}
}

func TestDefaultTransportPublicFetchRetryAfterIsCapped(t *testing.T) {
	calls := 0
	withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		headers := make(http.Header)
		headers.Set("Retry-After", "45")
		if calls == 1 {
			return publicFetchResponse(req, http.StatusTooManyRequests, "busy", headers), nil
		}
		return publicFetchResponse(req, http.StatusOK, "archive", nil), nil
	}))
	tr := NewDefaultTransport()
	var delays []time.Duration
	tr.sleepFn = func(d time.Duration) { delays = append(delays, d) }
	if found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", filepath.Join(t.TempDir(), "archive"), 100, false); err != nil || !found {
		t.Fatalf("PublicFetch = (%v, %v)", found, err)
	}
	if !reflect.DeepEqual(delays, []time.Duration{30 * time.Second}) {
		t.Fatalf("backoff = %v, want [30s]", delays)
	}
}

func TestDefaultTransportPublicFetchValidationFailuresDoNotRetry(t *testing.T) {
	t.Run("oversized", func(t *testing.T) {
		calls := 0
		withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return publicFetchResponse(req, http.StatusOK, "too large", nil), nil
		}))
		tr := NewDefaultTransport()
		tr.sleepFn = func(time.Duration) { t.Error("unexpected retry") }
		if _, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", filepath.Join(t.TempDir(), "archive"), 2, false); err == nil || err.Error() != "empty or oversized transport response" {
			t.Fatalf("error = %v", err)
		}
		if calls != 1 || tr.HTTPRequests.Load() != 1 {
			t.Fatalf("calls=%d requests=%d", calls, tr.HTTPRequests.Load())
		}
	})
	t.Run("redirect to disallowed host", func(t *testing.T) {
		calls := 0
		withPublicFetchTransport(t, publicFetchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			headers := make(http.Header)
			headers.Set("Location", "https://evil.invalid/archive")
			return publicFetchResponse(req, http.StatusFound, "", headers), nil
		}))
		tr := NewDefaultTransport()
		tr.sleepFn = func(time.Duration) { t.Error("unexpected retry") }
		if _, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", filepath.Join(t.TempDir(), "archive"), 100, false); err == nil || err.Error() != "unexpected transport host" {
			t.Fatalf("error = %v", err)
		}
		if calls != 1 || tr.HTTPRequests.Load() != 1 {
			t.Fatalf("calls=%d requests=%d", calls, tr.HTTPRequests.Load())
		}
	})
}

func TestDefaultTransportConcurrentPublicFetch(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = publicFetchTestTransport{}
	t.Cleanup(func() { http.DefaultTransport = old })
	tr := NewDefaultTransport()
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			path := filepath.Join(dir, fmt.Sprint(i))
			found, err := tr.PublicFetch(PublicBase+"/"+Tag+"/archive", path, 7, false)
			if err != nil || !found {
				t.Errorf("public fetch: found=%v err=%v", found, err)
				return
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != "archive" {
				t.Errorf("archive bytes: %q, %v", raw, err)
			}
		})
	}
	wg.Wait()
	if got := tr.HTTPRequests.Load(); got != 8 {
		t.Fatalf("public requests: got %d, want 8", got)
	}
}

func TestPlanRetention(t *testing.T) {
	var approved Pin
	for p, allowed := range ApprovedSeedPins {
		if allowed {
			approved = p
			break
		}
	}
	if approved == (Pin{}) {
		t.Fatal("expected an approved pin")
	}
	name := func(i int) string { return IndexName(fmt.Sprintf("%040x", i), fmt.Sprintf("%064x", i)) }
	spec := func(i int) replay.ReleaseAsset { return replay.ReleaseAsset{Bytes: 1, SHA256: fmt.Sprintf("%064x", i)} }
	assets := map[string]AssetMeta{}
	stored := map[string]Index{}
	add := func(n string, p Pin, date string, ids ...int) {
		idx := Index{SnapshotTag: p.SnapshotTag, ReleaseCommit: p.ReleaseCommit, ReleaseManifestSHA256: p.ManifestSHA256, Objects: map[string]replay.ReleaseAsset{}}
		for _, id := range ids {
			idx.Objects[fmt.Sprint(id)] = spec(id)
		}
		stored[n] = idx
		assets[n] = AssetMeta{CreatedAt: date}
	}
	pin := func(i int) Pin {
		return Pin{"geoip-v41-snapshot-1.1", fmt.Sprintf("%040x", i), fmt.Sprintf("%064x", i)}
	}
	add(IndexName(approved.ReleaseCommit, approved.ManifestSHA256), approved, "2000-01-01T00:00:00Z", 1)
	add(name(2), pin(2), "2026-01-01T00:00:00.000000001Z", 2, 3, 4)
	add(name(3), pin(3), "2026-01-01T00:00:00.000000001Z", 3, 5)
	add(name(4), pin(4), "2026-01-01T00:00:00.000000002Z", 2, 6)
	add(name(5), pin(5), "2025-01-01T00:00:00Z", 7)
	pending := map[string]bool{ObjectName(spec(4)): true}
	indices, objects, err := PlanRetention(assets, stored, name(5), pending, 1, 2)
	if err != nil || !reflect.DeepEqual(indices, []string{name(2), name(3)}) || !reflect.DeepEqual(objects, []string{ObjectName(spec(3)), ObjectName(spec(5))}) {
		t.Fatalf("indices=%v objects=%v err=%v", indices, objects, err)
	}
	// A new automatic index consumes a slot. The prune limit bounds backlog recovery.
	indices, _, err = PlanRetention(assets, stored, name(9), nil, 4, 1)
	if err != nil || !reflect.DeepEqual(indices, []string{name(5)}) {
		t.Fatalf("new pending slot: %v, %v", indices, err)
	}
	indices, _, err = PlanRetention(assets, stored, name(9), nil, 4, 20)
	if err != nil || !reflect.DeepEqual(indices, []string{name(5)}) {
		t.Fatalf("new pending slot: %v, %v", indices, err)
	}
	assets[name(4)] = AssetMeta{CreatedAt: "bad"}
	if _, _, err := PlanRetention(assets, stored, name(9), nil, 30, 20); err == nil {
		t.Fatal("invalid timestamp must refuse even without pruning")
	}
}

func TestSeedRetentionBatch(t *testing.T) {
	for _, fault := range []string{"", "legacy", "index", "pinned", "object"} {
		t.Run("fault="+fault, func(t *testing.T) {
			tr := newFakeTransport()
			tr.env = map[string]string{
				"GITHUB_REPOSITORY": Repo, "GITHUB_EVENT_NAME": "workflow_dispatch",
				"GITHUB_REF": "refs/heads/main", "GITHUB_SHA": strings.Repeat("a", 40),
				"GITHUB_WORKFLOW_REF": Repo + "/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
			}
			assets := map[string]AssetMeta{}
			nextID := int64(1)
			addAsset := func(name string, data []byte, created time.Time) {
				if _, exists := assets[name]; exists {
					return
				}
				spec := shaSpec(data)
				assets[name] = AssetMeta{ID: nextID, Size: spec.Bytes, Digest: "sha256:" + spec.SHA256,
					State: "uploaded", CreatedAt: created.Format(time.RFC3339Nano), UpdatedAt: created.Format(time.RFC3339Nano)}
				nextID++
				tr.files[PublicBase+"/"+Tag+"/"+name] = data
			}
			var firstName, firstObject string
			var firstIndex Index
			for i := 1; i <= MaxAutoSnapshots+1; i++ {
				pin, idx := makeSnapshotFixture(t, tr, fmt.Sprintf("geoip-v41-snapshot-%d.1", i),
					fmt.Sprintf("%040x", i), strings.Repeat("b", 40))
				name := IndexName(pin.ReleaseCommit, pin.ManifestSHA256)
				if i == 1 {
					firstName = name
					firstObject = ObjectName(idx.Objects[replay.ReleaseManifestName])
					firstIndex = idx
				}
				created := tr.now.Add(-time.Duration(100-i) * 24 * time.Hour)
				addAsset(name, tr.files[PublicBase+"/"+Tag+"/"+name], created)
				for _, spec := range idx.Objects {
					obj := ObjectName(spec)
					addAsset(obj, tr.files[PublicBase+"/"+Tag+"/"+obj], created)
				}
			}
			pin, idx := makeSnapshotFixture(t, tr, "geoip-v41-snapshot-999.1", strings.Repeat("c", 40), strings.Repeat("b", 40))
			ApprovedSeedPins[pin] = true
			t.Cleanup(func() { delete(ApprovedSeedPins, pin) })
			for filename, spec := range idx.Objects {
				obj := ObjectName(spec)
				tr.files[PublicBase+"/"+pin.SnapshotTag+"/"+filename] = tr.files[PublicBase+"/"+Tag+"/"+obj]
				addAsset(obj, tr.files[PublicBase+"/"+Tag+"/"+obj], tr.now)
			}
			if fault == "legacy" {
				legacyAssets := make(map[string]replay.ReleaseAsset, len(replay.LegacyRISSnapshotAssets))
				for _, asset := range replay.LegacyRISSnapshotAssets {
					legacyAssets[asset] = firstIndex.Objects[asset]
				}
				manifest := replay.ReleaseManifest{
					Schema: replay.SchemaRIS, SourceCommit: firstIndex.SourceCommit,
					WorkflowRun: fmt.Sprintf("https://github.com/%s/actions/runs/1", Repo), RunAttempt: 1,
					Assets: legacyAssets,
				}
				manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				manifestBytes = append(manifestBytes, '\n')
				manifestSpec := shaSpec(manifestBytes)
				legacy := firstIndex
				legacy.ReleaseManifestSHA256 = manifestSpec.SHA256
				legacy.Objects = map[string]replay.ReleaseAsset{replay.ReleaseManifestName: manifestSpec}
				for name, spec := range legacyAssets {
					legacy.Objects[name] = spec
				}
				raw, err := CanonicalIndexBytes(legacy)
				if err != nil {
					t.Fatal(err)
				}
				oldName := firstName
				firstName = IndexName(legacy.ReleaseCommit, legacy.ReleaseManifestSHA256)
				tr.files[RawBase+"/"+legacy.ReleaseCommit+"/"+replay.ReleaseManifestName] = manifestBytes
				tr.files[PublicBase+"/"+Tag+"/"+firstName] = raw
				tr.files[PublicBase+"/"+Tag+"/"+ObjectName(manifestSpec)] = manifestBytes
				delete(assets, firstName)
				delete(assets, oldName)
				addAsset(ObjectName(manifestSpec), manifestBytes, tr.now.Add(-99*24*time.Hour))
				addAsset(firstName, raw, tr.now.Add(-99*24*time.Hour))
			}
			oldStray := "sha256-" + strings.Repeat("e", 64)
			youngStray := "sha256-" + strings.Repeat("f", 64)
			addAsset(oldStray, []byte("old"), tr.now.Add(-OrphanAge-time.Second))
			addAsset(youngStray, []byte("young"), tr.now.Add(-time.Hour))
			switch fault {
			case "index":
				tr.files[PublicBase+"/"+Tag+"/"+firstName] = []byte("corrupt")
			case "pinned":
				url := PublicBase + "/" + Tag + "/" + firstName
				var bad Index
				if err := json.Unmarshal(tr.files[url], &bad); err != nil {
					t.Fatal(err)
				}
				bad.SourceCommit = strings.Repeat("d", 40)
				raw, _ := CanonicalIndexBytes(bad)
				delete(assets, firstName)
				addAsset(firstName, raw, tr.now.Add(-99*24*time.Hour))
			case "object":
				delete(assets, firstObject)
			}
			var events []string
			tr.ghFn = func(args ...string) (string, string, int, error) {
				if len(args) >= 2 && args[0] == "api" && args[1] == "--include" {
					return "HTTP/2.0 200 OK\r\n", "", 0, nil
				}
				if len(args) >= 2 && args[0] == "api" && args[1] == API+"/tags/"+Tag {
					return fmt.Sprintf(`{"tag_name":%q,"prerelease":true,"draft":false,"immutable":false,"id":1}`, Tag), "", 0, nil
				}
				if len(args) >= 2 && args[0] == "api" && args[1] == "--paginate" {
					events = append(events, "inventory")
					type named struct {
						AssetMeta
						Name string `json:"name"`
					}
					page := []named{}
					for name, meta := range assets {
						page = append(page, named{meta, name})
					}
					sort.Slice(page, func(i, j int) bool { return page[i].Name < page[j].Name })
					raw, _ := json.Marshal([][]named{page})
					return string(raw), "", 0, nil
				}
				if len(args) == 4 && args[0] == "api" && args[1] == "--method" && args[2] == "DELETE" {
					for name, meta := range assets {
						if args[3] == fmt.Sprintf("%s/assets/%d", API, meta.ID) {
							events = append(events, "delete:"+name)
							delete(assets, name)
							return "", "", 0, nil
						}
					}
				}
				if len(args) >= 4 && args[0] == "release" && args[1] == "upload" {
					raw, err := os.ReadFile(args[3])
					if err != nil {
						return "", "", 1, err
					}
					addAsset(filepath.Base(args[3]), raw, tr.now)
					return "", "", 0, nil
				}
				return "", "", 1, fmt.Errorf("unexpected gh: %v", args)
			}
			var out bytes.Buffer
			err := Seed(pin, false, tr, &out)
			if fault != "" && fault != "legacy" {
				if err == nil || !strings.Contains(err.Error(), "GC refused") {
					t.Fatalf("expected GC refusal, got %v", err)
				}
				for _, event := range events {
					if strings.HasPrefix(event, "delete:") {
						t.Fatalf("deleted after corruption: %v", events)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := assets[youngStray]; !ok {
				t.Fatal("young stray deleted")
			}
			if _, ok := assets[oldStray]; ok {
				t.Fatal("old orphan retained")
			}
			if !strings.Contains(out.String(), "CAS prune: removed 1 snapshots") {
				t.Fatalf("missing prune summary: %s", out.String())
			}
			if len(events) < 5 || events[0] != "inventory" || events[1] != "inventory" ||
				events[2] != "delete:"+firstName {
				t.Fatalf("unexpected batch start: %v", events)
			}
			i := 3
			for i < len(events) && strings.HasPrefix(events[i], "delete:sha256-") {
				i++
			}
			if i == 3 || i >= len(events) || events[i] != "inventory" {
				t.Fatalf("expected objects then one inventory: %v", events)
			}
		})
	}
}

func TestSeedStarterCleanupAndUploadRetries(t *testing.T) {
	for _, scenario := range []string{"existing-starter", "uploaded-mismatch", "retry-starter", "retry-uploaded"} {
		t.Run(scenario, func(t *testing.T) {
			tr := newFakeTransport()
			tr.env = map[string]string{
				"GITHUB_REPOSITORY": Repo, "GITHUB_EVENT_NAME": "workflow_dispatch",
				"GITHUB_REF": "refs/heads/main", "GITHUB_SHA": strings.Repeat("a", 40),
				"GITHUB_WORKFLOW_REF": Repo + "/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
			}
			pin, idx := makeSnapshotFixture(t, tr, "geoip-v41-snapshot-777.1", strings.Repeat("c", 40), strings.Repeat("b", 40))
			ApprovedSeedPins[pin] = true
			t.Cleanup(func() { delete(ApprovedSeedPins, pin) })
			for filename, spec := range idx.Objects {
				tr.files[PublicBase+"/"+pin.SnapshotTag+"/"+filename] = tr.files[PublicBase+"/"+Tag+"/"+ObjectName(spec)]
			}

			assets := map[string]AssetMeta{}
			nextID := int64(1)
			assetName := ""
			var assetSpec replay.ReleaseAsset
			for _, filename := range replay.RISSnapshotAssets {
				assetSpec = idx.Objects[filename]
				assetName = ObjectName(assetSpec)
				break
			}
			if scenario == "existing-starter" || scenario == "uploaded-mismatch" {
				state, digest, size := "starter", "", assetSpec.Bytes
				if scenario == "uploaded-mismatch" {
					state, digest, size = "uploaded", "sha256:"+strings.Repeat("0", 64), assetSpec.Bytes+1
				}
				assets[assetName] = AssetMeta{ID: nextID, Size: size, Digest: digest, State: state,
					CreatedAt: tr.now.Format(time.RFC3339Nano), UpdatedAt: tr.now.Format(time.RFC3339Nano)}
				nextID++
			}
			uploads, deletes := 0, 0
			targetUploads := 0
			tr.ghFn = func(args ...string) (string, string, int, error) {
				if len(args) >= 2 && args[0] == "api" && args[1] == "--include" {
					return "HTTP/2.0 200 OK\r\n", "", 0, nil
				}
				if len(args) >= 2 && args[0] == "api" && args[1] == API+"/tags/"+Tag {
					return fmt.Sprintf(`{"tag_name":%q,"prerelease":true,"draft":false,"immutable":false,"id":1}`, Tag), "", 0, nil
				}
				if len(args) >= 2 && args[0] == "api" && args[1] == "--paginate" {
					type named struct {
						AssetMeta
						Name string `json:"name"`
					}
					page := []named{}
					for name, meta := range assets {
						page = append(page, named{meta, name})
					}
					sort.Slice(page, func(i, j int) bool { return page[i].Name < page[j].Name })
					raw, _ := json.Marshal([][]named{page})
					return string(raw), "", 0, nil
				}
				if len(args) == 4 && args[0] == "api" && args[1] == "--method" && args[2] == "DELETE" {
					for name, meta := range assets {
						if args[3] == fmt.Sprintf("%s/assets/%d", API, meta.ID) {
							delete(assets, name)
							deletes++
							return "", "", 0, nil
						}
					}
				}
				if len(args) >= 4 && args[0] == "release" && args[1] == "upload" {
					uploads++
					name := filepath.Base(args[3])
					if name == assetName {
						targetUploads++
					}
					body, err := os.ReadFile(args[3])
					if err != nil {
						return "", "", 1, err
					}
					if scenario == "retry-starter" && name == assetName && targetUploads == 1 {
						assets[name] = AssetMeta{ID: nextID, Size: int64(len(body)), State: "starter"}
						nextID++
						return "", "interrupted", 1, errors.New("timeout")
					}
					if scenario == "retry-uploaded" && name == assetName && targetUploads == 1 {
						spec := shaSpec(body)
						assets[name] = AssetMeta{ID: nextID, Size: spec.Bytes, Digest: "sha256:" + spec.SHA256, State: "uploaded"}
						nextID++
						tr.files[PublicBase+"/"+Tag+"/"+name] = body
						return "", "response lost", 1, errors.New("timeout")
					}
					spec := shaSpec(body)
					assets[name] = AssetMeta{ID: nextID, Size: spec.Bytes, Digest: "sha256:" + spec.SHA256, State: "uploaded"}
					nextID++
					tr.files[PublicBase+"/"+Tag+"/"+name] = body
					return "", "", 0, nil
				}
				return "", "", 1, fmt.Errorf("unexpected gh: %v", args)
			}
			var out bytes.Buffer
			err := Seed(pin, false, tr, &out)
			if scenario == "uploaded-mismatch" {
				if err == nil || !strings.Contains(err.Error(), "existing object differs; no overwrite") {
					t.Fatalf("expected immutable mismatch refusal, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "existing-starter" {
				if deletes != 1 || uploads < 1 || !strings.Contains(out.String(), "CAS cleanup: removed 1 starter assets") {
					t.Fatalf("starter cleanup not reflected: deletes=%d uploads=%d output=%s", deletes, uploads, out.String())
				}
			}
			if scenario == "retry-starter" && (targetUploads != 2 || deletes != 1 || tr.sleepCalled != 1) {
				t.Fatalf("starter retry: target uploads=%d deletes=%d sleeps=%d (all uploads=%d)", targetUploads, deletes, tr.sleepCalled, uploads)
			}
			if scenario == "retry-uploaded" && (targetUploads != 1 || tr.sleepCalled != 0) {
				t.Fatalf("completed upload retried: target uploads=%d sleeps=%d (all uploads=%d)", targetUploads, tr.sleepCalled, uploads)
			}
		})
	}
}
