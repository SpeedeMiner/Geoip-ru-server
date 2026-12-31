package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const curlProxyEnv = "V41_CDN_TEST_CURL_PROXY"

// TestCurlProxyHelper is the curl executable used by the shell-script
// integration tests below. It forwards requests to their httptest.Server and
// implements only the curl options used by the verifier and purge scripts.
func TestCurlProxyHelper(t *testing.T) {
	if os.Getenv(curlProxyEnv) != "1" {
		return
	}
	var outPath, headersPath, target string
	writeStatus := false
	start := 1
	for start < len(os.Args) && os.Args[start] != "--" {
		start++
	}
	for i := start + 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--output":
			i++
			outPath = os.Args[i]
		case "--dump-header":
			i++
			headersPath = os.Args[i]
		case "--write-out":
			writeStatus = true
			i++
		case "--connect-timeout", "--max-time", "--max-filesize", "--proto", "--proto-redir":
			i++
		default:
			if strings.HasPrefix(os.Args[i], "-") {
				continue
			}
			target = os.Args[i]
		}
	}
	u, err := url.Parse(target)
	if err != nil || target == "" {
		os.Exit(2)
	}
	path := u.EscapedPath()
	if strings.Contains(u.Host, "purge.jsdelivr.net") {
		path = "/__purge" + path
	}
	request, err := http.NewRequest(http.MethodGet, os.Getenv("V41_CDN_TEST_ORIGIN")+path, nil)
	if err != nil {
		os.Exit(2)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		os.Exit(2)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		os.Exit(2)
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, body, 0o600); err != nil {
			os.Exit(2)
		}
	}
	if headersPath != "" {
		f, err := os.Create(headersPath)
		if err != nil {
			os.Exit(2)
		}
		_, _ = fmt.Fprintf(f, "HTTP/1.1 %d %s\r\n", response.StatusCode, response.Status)
		for key, values := range response.Header {
			for _, value := range values {
				_, _ = fmt.Fprintf(f, "%s: %s\r\n", key, value)
			}
		}
		_ = f.Close()
	}
	if writeStatus {
		_, _ = fmt.Fprint(os.Stdout, response.StatusCode)
	} else if outPath == "" {
		_, _ = os.Stdout.Write(body)
	}
	if response.StatusCode >= http.StatusBadRequest {
		os.Exit(22)
	}
	os.Exit(0)
}

func TestVerifyV41CDNReadbackRetryBehavior(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	const expected = "fresh-cdn-bytes"
	files := []string{"geoip_RU.dat"}

	tests := []struct {
		name            string
		aliasMode       string
		immutableMode   string
		wantExit        int
		wantPurge       bool
		maxPurges       int
		wantImmutable   bool
		wantSoftWarning bool
		wantStatus      string
	}{
		{name: "purge then probe then fresh", aliasMode: "fresh-after-purge", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 1},
		{name: "stale alias but immutable commit matches", aliasMode: "stale", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 2, wantImmutable: true, wantSoftWarning: true},
		{name: "stale alias and immutable mismatch", aliasMode: "stale", immutableMode: "stale", wantExit: 1, wantPurge: true, maxPurges: 2, wantImmutable: true},
		{name: "stale alias and immutable non-200", aliasMode: "stale", immutableMode: "http-error", wantExit: 1, wantPurge: true, maxPurges: 2, wantImmutable: true},
		{name: "throttle stops purge and falls back", aliasMode: "throttled", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 1, wantImmutable: true, wantSoftWarning: true},
		{name: "repeat purge throttled", aliasMode: "repeat-throttled", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 2, wantImmutable: true, wantSoftWarning: true, wantStatus: "throttled"},
		{name: "repeat purge fails", aliasMode: "repeat-failed", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 4, wantImmutable: true, wantSoftWarning: true, wantStatus: "not confirmed"},
		{name: "repeat purge confirmed", aliasMode: "stale", immutableMode: "fresh", wantExit: 0, wantPurge: true, maxPurges: 2, wantImmutable: true, wantSoftWarning: true, wantStatus: "confirmed"},
		{name: "alias non-200 throughout", aliasMode: "http-error", immutableMode: "fresh", wantExit: 1, wantPurge: false, wantImmutable: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			purges := 0
			immutableHits := 0
			var countsMu sync.Mutex
			var events []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				countsMu.Lock()
				defer countsMu.Unlock()
				switch {
				case strings.HasPrefix(r.URL.Path, "/__purge/"):
					purges++
					events = append(events, "purge")
					path := strings.TrimPrefix(r.URL.Path, "/__purge")
					if tt.aliasMode == "repeat-failed" && purges > 1 {
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
					} else if tt.aliasMode == "throttled" || (tt.aliasMode == "repeat-throttled" && purges > 1) {
						_, _ = fmt.Fprintf(w, `{"status":"finished","paths":{"%s":{"throttled":true,"providers":{"test":false}}}}`, path)
					} else {
						_, _ = fmt.Fprintf(w, `{"status":"finished","paths":{"%s":{"throttled":false,"providers":{"test":true}}}}`, path)
					}
				case strings.Contains(r.URL.Path, "@cdn/"):
					events = append(events, "probe")
					switch tt.aliasMode {
					case "fresh-after-purge":
						if purges == 0 {
							_, _ = io.WriteString(w, "stale-cdn-bytes")
							return
						}
						_, _ = io.WriteString(w, expected)
					case "stale", "throttled", "repeat-throttled", "repeat-failed":
						_, _ = io.WriteString(w, "stale-cdn-bytes")
					case "http-error":
						http.Error(w, "missing", http.StatusNotFound)
					}
				case strings.Contains(r.URL.Path, "@"+commit+"/"):
					events = append(events, "immutable")
					immutableHits++
					switch tt.immutableMode {
					case "fresh":
						_, _ = io.WriteString(w, expected)
					case "stale":
						_, _ = io.WriteString(w, "other-immutable-bytes")
					case "http-error":
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			root, err := filepath.Abs(filepath.Join("..", ".."))
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			scriptDir := filepath.Join(work, "scripts")
			if err := os.Mkdir(scriptDir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"verify_v41_cdn_readback.sh", "purge_v41_jsdelivr.sh"} {
				data, err := os.ReadFile(filepath.Join(root, ".github/scripts", name))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(scriptDir, name), data, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(scriptDir, "v41_cdn_files.sh"), []byte("readonly -a V41_CDN_FILES=(geoip_RU.dat)\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, name := range files {
				if err := os.WriteFile(filepath.Join(work, name), []byte(expected), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			curl := filepath.Join(work, "curl")
			if err := os.WriteFile(curl, []byte("#!/bin/sh\nexec \"$V41_CDN_TEST_BIN\" -test.run=TestCurlProxyHelper -- \"$@\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			summary := filepath.Join(work, "summary.md")
			purgeStatus := filepath.Join(work, "purge-status")
			verifyArgs := []string{"bash", filepath.Join(scriptDir, "verify_v41_cdn_readback.sh"), "public-targeted", purgeStatus, "0"}
			if tt.aliasMode != "http-error" {
				verifyArgs = append(verifyArgs, "geoip_RU.dat")
			}
			cmd := exec.Command(verifyArgs[0], verifyArgs[1:]...)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), "PATH="+work+string(os.PathListSeparator)+os.Getenv("PATH"), curlProxyEnv+"=1", "V41_CDN_TEST_BIN="+binary, "V41_CDN_TEST_ORIGIN="+srv.URL, "V41_CDN_SLEEP_CMD="+filepath.Join(work, "no-sleep"), "GITHUB_REPOSITORY=owner/repo", "CDN_SHA="+commit, "GITHUB_STEP_SUMMARY="+summary)
			if err := os.WriteFile(filepath.Join(work, "no-sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err = cmd.Run()
			gotExit := 0
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					gotExit = exit.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			if gotExit != tt.wantExit {
				t.Fatalf("exit=%d want=%d\nstdout:\n%s\nstderr:\n%s", gotExit, tt.wantExit, stdout.String(), stderr.String())
			}
			countsMu.Lock()
			gotPurges, gotImmutableHits := purges, immutableHits
			countsMu.Unlock()
			if (gotPurges > 0) != tt.wantPurge {
				t.Fatalf("purges=%d want any=%v", gotPurges, tt.wantPurge)
			}
			if gotPurges > tt.maxPurges {
				t.Fatalf("purges=%d exceeds limit=%d\nstdout:\n%s\nstderr:\n%s", gotPurges, tt.maxPurges, stdout.String(), stderr.String())
			}
			countsMu.Lock()
			gotEvents := append([]string(nil), events...)
			countsMu.Unlock()
			if tt.aliasMode == "fresh-after-purge" && (len(gotEvents) < 3 || !slices.Equal(gotEvents[:3], []string{"probe", "purge", "probe"})) {
				t.Fatalf("first purge was not followed by a read-back probe: %v", gotEvents)
			}
			for i := 1; i < len(gotEvents); i++ {
				if gotEvents[i-1] == "purge" && gotEvents[i] == "purge" && tt.aliasMode != "repeat-failed" {
					t.Fatalf("consecutive purge requests: %v", gotEvents)
				}
			}
			if tt.aliasMode == "throttled" || tt.wantStatus != "" {
				wantStatus := tt.wantStatus
				if wantStatus == "" {
					wantStatus = "throttled"
				}
				status, err := os.ReadFile(purgeStatus)
				if err != nil || strings.TrimSpace(string(status)) != wantStatus {
					t.Fatalf("purge status = %q, want %q, err=%v", status, wantStatus, err)
				}
			}
			if (gotImmutableHits > 0) != tt.wantImmutable {
				t.Fatalf("immutable hits=%d want any=%v", gotImmutableHits, tt.wantImmutable)
			}
			if tt.wantSoftWarning && !strings.Contains(stdout.String(), "alias is stale") {
				t.Fatalf("missing soft warning: %s", stdout.String())
			}
			if tt.wantSoftWarning {
				data, err := os.ReadFile(summary)
				if err != nil || !bytes.Contains(data, []byte("immutable commit")) {
					t.Fatalf("missing summary warning: %q, err=%v", data, err)
				}
			}
		})
	}
}
