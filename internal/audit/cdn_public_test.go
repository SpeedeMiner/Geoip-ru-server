package audit

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func buildMockCDNState(repo, cdnSHA, relSHA, tag string) (map[string][]byte, map[string]string) {
	payloads := map[string][]byte{
		"geoip_RU.dat":      []byte("dat-content"),
		"geoip_RU.srs":      []byte("srs-ru-content"),
		"geoip_PRIVATE.srs": []byte("srs-priv-content"),
		"geoip_RU.mrs":      []byte("mrs-ru-content"),
		"geoip_RU.txt":      []byte("77.88.0.0/18\n2a02:6b8::/32\n"),
		"geoip_RU_v4.txt":   []byte("77.88.0.0/18\n"),
		"geoip_RU_v6.txt":   []byte("2a02:6b8::/32\n"),
	}
	mrsSum := sha256.Sum256(payloads["geoip_RU.mrs"])
	payloads[CDNMRSSidecar] = []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(mrsSum[:]), CDNRUMRS))
	textSum := sha256.Sum256(payloads["geoip_RU.txt"])
	payloads["geoip_RU.txt.sha256sum"] = []byte(fmt.Sprintf("%s  geoip_RU.txt\n", hex.EncodeToString(textSum[:])))

	treeFiles := make([]map[string]any, 0, len(CDNFiles))
	flatFiles := make([]map[string]any, 0, len(CDNFiles))
	gitTree := make([]map[string]any, 0, len(CDNFiles))
	urls := make(map[string][]byte)

	for _, name := range CDNFiles {
		data := payloads[name]
		sum := sha256.Sum256(data)
		b64 := base64.StdEncoding.EncodeToString(sum[:])
		treeFiles = append(treeFiles, map[string]any{"name": name, "type": "file", "size": len(data), "hash": b64})
		flatFiles = append(flatFiles, map[string]any{"name": "/" + name, "size": len(data), "hash": b64})

		h1 := sha1.New()
		h1.Write([]byte(fmt.Sprintf("blob %d\x00", len(data))))
		h1.Write(data)
		gitTree = append(gitTree, map[string]any{"path": name, "type": "blob", "mode": "100644", "size": len(data), "sha": hex.EncodeToString(h1.Sum(nil))})

		urls[fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", repo, cdnSHA, name)] = data
		for _, host := range CDNEdges {
			urls[fmt.Sprintf("https://%s/gh/%s@cdn/%s", host, repo, name)] = data
		}
	}
	for _, name := range CDNBinaries {
		data := payloads[name]
		sum := sha256.Sum256(data)
		sc := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name))
		for _, base := range []string{
			fmt.Sprintf("https://raw.githubusercontent.com/%s/%s", repo, relSHA),
			fmt.Sprintf("https://github.com/%s/releases/download/latest-geoip-client-v41", repo),
			fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag),
		} {
			urls[base+"/"+name] = data
			urls[base+"/"+name+".sha256sum"] = sc
		}
	}
	urls[fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", repo, relSHA, CDNSnapshotMarker)] = []byte(tag + "\n")

	treeJSON, _ := json.Marshal(map[string]any{"files": treeFiles})
	flatJSON, _ := json.Marshal(map[string]any{"files": flatFiles})
	gitTreeJSON, _ := json.Marshal(map[string]any{"truncated": false, "tree": gitTree})

	urls[fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@cdn", repo)] = treeJSON
	urls[fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@cdn/flat", repo)] = flatJSON
	urls[fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@%s", repo, cdnSHA)] = treeJSON
	urls[fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@%s/flat", repo, cdnSHA)] = flatJSON
	urls[fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s", repo, cdnSHA)] = gitTreeJSON

	return urls, map[string]string{"cdn": cdnSHA, "release": relSHA, "tag": tag}
}

func TestCDNPublicAuditAndDiagnosePlanes(t *testing.T) {
	repo := "SpeedeMiner/Geoip-ru-server"
	cdnSHA := strings.Repeat("1", 40)
	relSHA := strings.Repeat("2", 40)
	tag := "v41.123"
	urls, refs := buildMockCDNState(repo, cdnSHA, relSHA, tag)

	fetch := func(u string, limit int) ([]byte, error) {
		b, ok := urls[u]
		if !ok {
			return nil, fmt.Errorf("404 %s", u)
		}
		if len(b) > limit {
			return nil, fmt.Errorf("exceeds limit")
		}
		return b, nil
	}
	getCommit := func(_ string, branch string) (string, error) { return refs[branch], nil }
	getTag := func(_ string, _ string) (string, error) { return relSHA, nil }

	// 1. Standard audit with edges, git tree, and snapshot verification.
	var out bytes.Buffer
	res, err := RunCDNPublic(CDNPublicOptions{
		Repo:           repo,
		Edges:          true,
		VerifyGitTree:  true,
		VerifySnapshot: true,
		Fetch:          fetch,
		GetCommit:      getCommit,
		GetTagCommit:   getTag,
	}, &out)
	if err != nil {
		t.Fatalf("standard CDN audit failed: %v", err)
	}
	if res["pinned_git_tree_verified"] != true || res["rolling_release_verified"] != true || res["versioned_snapshot_verified"] != tag {
		t.Fatalf("unexpected audit result: %+v", res)
	}

	// 2. Diagnose planes PASS.
	out.Reset()
	diag, err := RunCDNPublic(CDNPublicOptions{
		Repo:           repo,
		Edges:          true,
		VerifySnapshot: true,
		DiagnosePlanes: true,
		Fetch:          fetch,
		GetCommit:      getCommit,
		GetTagCommit:   getTag,
	}, &out)
	if err != nil {
		t.Fatalf("diagnose planes failed: %v", err)
	}
	if diag["status"] != "PASS" {
		t.Fatalf("expected PASS, got %+v", diag)
	}

	// 3. Fallback-only mode.
	out.Reset()
	fb, err := RunCDNPublic(CDNPublicOptions{
		Repo:         repo,
		FallbackOnly: true,
		Fetch:        fetch,
		GetCommit:    getCommit,
		GetTagCommit: getTag,
	}, &out)
	if err != nil {
		t.Fatalf("fallback-only failed: %v", err)
	}
	if fb["scope"] != "versioned GitHub fallback only" {
		t.Fatalf("unexpected fallback scope: %+v", fb)
	}

	// 4. Diagnose planes MISMATCH on one edge -> returns ErrCDNPlanesFailed.
	urls[fmt.Sprintf("https://fastly.jsdelivr.net/gh/%s@cdn/geoip_RU.dat", repo)] = []byte("stale-bytes")
	out.Reset()
	diagFail, err := RunCDNPublic(CDNPublicOptions{
		Repo:           repo,
		Edges:          true,
		DiagnosePlanes: true,
		Fetch:          fetch,
		GetCommit:      getCommit,
		GetTagCommit:   getTag,
	}, &out)
	if !errors.Is(err, ErrCDNPlanesFailed) {
		t.Fatalf("expected ErrCDNPlanesFailed, got %v", err)
	}
	if diagFail["status"] != "FAIL" {
		t.Fatalf("expected FAIL status, got %v", diagFail["status"])
	}
}

func TestCDNValidateReleaseLinks(t *testing.T) {
	repo := "SpeedeMiner/Geoip-ru-server"
	var links []string
	for _, f := range CDNFiles {
		links = append(links, fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@cdn/%s", repo, f))
	}
	if err := ValidateReleaseLinks(strings.Join(links, "\n"), repo); err != nil {
		t.Fatalf("expected valid links, got %v", err)
	}
	if err := ValidateReleaseLinks(strings.Join(links[:2], "\n"), repo); err == nil {
		t.Fatal("expected error for incomplete links")
	}
}
