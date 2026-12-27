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
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	CDNRUMRS          = "geoip_RU.mrs"
	CDNMRSSidecar     = "geoip_RU.mrs.sha256sum"
	CDNRUTxt          = "geoip_RU.txt"
	CDNRUTxtSidecar   = "geoip_RU.txt.sha256sum"
	CDNSnapshotMarker = "geoip_RU_ipverse_snapshot_tag.txt"
	CDNManifestName   = "geoip_RU_v41_manifest.json"
	CDNAssetSize      = 8 * 1024 * 1024
	CDNIndexSize      = 64 * 1024
)

var (
	CDNBinaries  = []string{"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.txt", "geoip_RU_v4.txt", "geoip_RU_v6.txt"}
	CDNFiles     = []string{"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", CDNRUTxt, CDNRUTxtSidecar, "geoip_RU_v4.txt", "geoip_RU_v6.txt"}
	CDNCanonical = []string{"cdn.jsdelivr.net"}
	CDNEdges     = []string{"cdn.jsdelivr.net", "fastly.jsdelivr.net", "gcore.jsdelivr.net"}

	cdnLegacyBinaries = []string{"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs"}
	cdnLegacySnapshot = []string{
		"geoip_RU.dat", "geoip_RU.dat.sha256sum",
		"geoip_RU.srs", "geoip_RU.srs.sha256sum",
		"geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum",
		"geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt",
		"geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz",
		"v41-registry-inputs.tar.gz", "v41-upstream-inputs.tar.gz",
		"v41-block-inputs.tar.gz",
	}
	cdnCurrentSnapshot = append(append([]string(nil), cdnLegacySnapshot...),
		"geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum", "v41-riswhois-inputs.tar.gz",
	)

	cdnRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	cdnSHARe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	cdnTagRe  = regexp.MustCompile(`^(?:v41\.(?:0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]{1,20}\.[0-9]{1,10})$`)

	ErrCDNPlanesFailed = errors.New("CDN diagnostic planes reported drift or failure")
)

// CDNFetchFunc fetches up to limit bytes from an HTTPS URL.
type CDNFetchFunc func(url string, limit int) ([]byte, error)

// CDNInventoryItem holds size and raw 32-byte SHA-256 digest.
type CDNInventoryItem struct {
	Size   int
	Digest [32]byte
}

// CDNPublicOptions configures RunCDNPublic.
type CDNPublicOptions struct {
	Repo               string
	CDNSHA             string
	ReleaseSHA         string
	Edges              bool
	CompareRelease     bool
	VerifySnapshot     bool
	SnapshotTag        string
	FallbackOnly       bool
	HistoricalSnapshot bool
	VerifyGitTree      bool
	DiagnosePlanes     bool
	Fetch              CDNFetchFunc
	GetCommit          func(repo, branch string) (string, error)
	GetTagCommit       func(repo, tag string) (string, error)
}

// FetchCDNHTTPS fetches a URL over HTTPS with a strict byte limit.
func FetchCDNHTTPS(url string, limit int) ([]byte, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GeoIP-v41 CDN audit / SpeedeMiner/Geoip-ru-server")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Scheme != "https" {
		return nil, fmt.Errorf("expected HTTPS 200 for %s", url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("response exceeds audit limit: %s", url)
	}
	return data, nil
}

// ValidateSnapshotTag validates a versioned v41 snapshot tag.
func ValidateSnapshotTag(tag string) (string, error) {
	if !cdnTagRe.MatchString(tag) {
		return "", fmt.Errorf("expected a versioned v41 snapshot tag, not the rolling alias")
	}
	return tag, nil
}

func defaultGetCommit(repo, branch string) (string, error) {
	ref := "refs/heads/" + branch
	cmd := exec.Command("git", "ls-remote", "--exit-code", "--refs", fmt.Sprintf("https://github.com/%s.git", repo), ref)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	if len(parts) != 2 || !cdnSHARe.MatchString(parts[0]) || parts[1] != ref {
		return "", fmt.Errorf("unexpected response for %s", ref)
	}
	return parts[0], nil
}

func defaultGetTagCommit(repo, tag string) (string, error) {
	vtag, err := ValidateSnapshotTag(tag)
	if err != nil {
		return "", err
	}
	ref := "refs/tags/" + vtag
	cmd := exec.Command("git", "ls-remote", "--exit-code", fmt.Sprintf("https://github.com/%s.git", repo), ref, ref+"^{}")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	res := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 || !cdnSHARe.MatchString(parts[0]) || (parts[1] != ref && parts[1] != ref+"^{}") {
			return "", fmt.Errorf("unexpected response for %s", ref)
		}
		if _, dup := res[parts[1]]; dup {
			return "", fmt.Errorf("unexpected response for %s", ref)
		}
		res[parts[1]] = parts[0]
	}
	if _, ok := res[ref]; !ok {
		return "", fmt.Errorf("missing tag ref %s", ref)
	}
	if peeled, ok := res[ref+"^{}"]; ok {
		return peeled, nil
	}
	return res[ref], nil
}

// ParseCDNInventory parses a jsDelivr tree or flat inventory JSON payload.
func ParseCDNInventory(payload []byte, flat bool) (map[string]CDNInventoryItem, error) {
	var doc struct {
		Files []struct {
			Name string `json:"name"`
			Type string `json:"type"`
			Size any    `json:"size"`
			Hash string `json:"hash"`
		} `json:"files"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	names := make(map[string]string, len(CDNFiles))
	for _, n := range CDNFiles {
		if flat {
			names["/"+n] = n
		} else {
			names[n] = n
		}
	}
	result := make(map[string]CDNInventoryItem, len(CDNFiles))
	for _, row := range doc.Files {
		canonical, ok := names[row.Name]
		if !ok {
			return nil, fmt.Errorf("unexpected or duplicate member in jsDelivr inventory")
		}
		if _, dup := result[canonical]; dup {
			return nil, fmt.Errorf("unexpected or duplicate member in jsDelivr inventory")
		}
		if !flat && row.Type != "file" {
			return nil, fmt.Errorf("jsDelivr inventory member is not a file: %s", row.Name)
		}
		sz, okSz := jsonExactInt(row.Size)
		digestBytes, err := base64.StdEncoding.DecodeString(row.Hash)
		if err != nil || !okSz || sz <= 0 || sz > CDNAssetSize || len(digestBytes) != 32 {
			return nil, fmt.Errorf("invalid size or SHA-256 in jsDelivr inventory: %s", row.Name)
		}
		var d [32]byte
		copy(d[:], digestBytes)
		result[canonical] = CDNInventoryItem{Size: sz, Digest: d}
	}
	if len(result) != len(CDNFiles) {
		return nil, fmt.Errorf("jsDelivr inventory is missing a client file")
	}
	return result, nil
}

// VerifyCDNGitTree confirms the pinned GitHub root tree matches the inventory.
func VerifyCDNGitTree(repo, commit string, inventory map[string]CDNInventoryItem, fetch CDNFetchFunc) error {
	url := fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s", repo, commit)
	raw, err := fetch(url, CDNIndexSize)
	if err != nil {
		return err
	}
	var doc struct {
		Truncated *bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Mode string `json:"mode"`
			Size any    `json:"size"`
		} `json:"tree"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if doc.Truncated == nil || *doc.Truncated {
		return fmt.Errorf("pinned GitHub CDN tree is truncated")
	}
	seen := make(map[string]int, len(inventory))
	for _, e := range doc.Tree {
		if _, ok := inventory[e.Path]; !ok || e.Type != "blob" || e.Mode != "100644" {
			return fmt.Errorf("pinned GitHub CDN tree has unexpected files or modes")
		}
		if _, dup := seen[e.Path]; dup {
			return fmt.Errorf("pinned GitHub CDN tree has unexpected files or modes")
		}
		sz, okSz := jsonExactInt(e.Size)
		if !okSz {
			return fmt.Errorf("pinned GitHub CDN tree differs from public inventory")
		}
		seen[e.Path] = sz
	}
	if len(seen) != len(inventory) {
		return fmt.Errorf("pinned GitHub CDN tree differs from public inventory")
	}
	for k, item := range inventory {
		if seen[k] != item.Size {
			return fmt.Errorf("pinned GitHub CDN tree differs from public inventory")
		}
	}
	return nil
}

// ValidateReleaseLinks requires exactly the canonical @cdn URLs in public documentation.
func ValidateReleaseLinks(content, repo string) error {
	re := regexp.MustCompile(`(?i)https://[a-z0-9-]+\.jsdelivr\.net/gh/` + regexp.QuoteMeta(repo) + `[@/][^"<>\s)]+`)
	links := re.FindAllString(content, -1)
	expected := make(map[string]bool, len(CDNFiles))
	for _, name := range CDNFiles {
		expected[fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@cdn/%s", repo, name)] = true
	}
	if len(links) != len(expected) {
		return fmt.Errorf("public client links must contain exactly the canonical @cdn URLs")
	}
	seen := make(map[string]bool, len(links))
	for _, l := range links {
		if !expected[l] || seen[l] {
			return fmt.Errorf("public client links must contain exactly the canonical @cdn URLs")
		}
		seen[l] = true
	}
	return nil
}

func verifyClientSidecars(inv map[string]CDNInventoryItem) error {
	for _, pair := range [][2]string{{CDNRUMRS, CDNMRSSidecar}, {CDNRUTxt, CDNRUTxtSidecar}} {
		asset := inv[pair[0]]
		expected := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(asset.Digest[:]), pair[0]))
		want := CDNInventoryItem{Size: len(expected), Digest: sha256.Sum256(expected)}
		if inv[pair[1]] != want {
			return fmt.Errorf("CDN sidecar does not match %s", pair[0])
		}
	}
	return nil
}

type cdnDownloadSource struct {
	base string
	desc string
}

func verifyCDNReleaseAssets(repo, release string, sources []cdnDownloadSource, expect map[string]CDNInventoryItem, fetch CDNFetchFunc, binaries []string) (map[string]map[string]any, error) {
	releaseBase := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s", repo, release)
	out := make(map[string]map[string]any, len(binaries))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	setErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for _, name := range binaries {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			data, err := fetch(releaseBase+"/"+name, CDNAssetSize)
			if err != nil {
				setErr(err)
				return
			}
			if len(data) == 0 {
				setErr(fmt.Errorf("empty promoted release file: %s", name))
				return
			}
			sum := sha256.Sum256(data)
			if expect != nil && (CDNInventoryItem{Size: len(data), Digest: sum}) != expect[name] {
				setErr(fmt.Errorf("promoted release bytes differ from CDN: %s", name))
				return
			}
			expectedSC := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name))
			if expect != nil && name == CDNRUMRS {
				wantSC := CDNInventoryItem{Size: len(expectedSC), Digest: sha256.Sum256(expectedSC)}
				if wantSC != expect[CDNMRSSidecar] {
					setErr(fmt.Errorf("promoted release checksum differs from CDN: %s", name))
					return
				}
			}
			scData, err := fetch(releaseBase+"/"+name+".sha256sum", 512)
			if err != nil || !bytes.Equal(scData, expectedSC) {
				setErr(fmt.Errorf("promoted release checksum differs: %s", name))
				return
			}
			for _, src := range sources {
				bData, err := fetch(src.base+"/"+name, CDNAssetSize)
				if err != nil || !bytes.Equal(bData, data) {
					setErr(fmt.Errorf("%s bytes differ: %s", src.desc, name))
					return
				}
				bSC, err := fetch(src.base+"/"+name+".sha256sum", 512)
				if err != nil || !bytes.Equal(bSC, expectedSC) {
					setErr(fmt.Errorf("%s checksum differs: %s", src.desc, name))
					return
				}
			}
			mu.Lock()
			out[name] = map[string]any{"bytes": len(data), "sha256": hex.EncodeToString(sum[:])}
			mu.Unlock()
		}(name)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func cdnHostsValid(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(CDNEdges))
	for _, h := range CDNEdges {
		allowed[h] = true
	}
	for _, h := range hosts {
		if !allowed[h] {
			return false
		}
	}
	return true
}

// AuditCDNFallback verifies GitHub's versioned snapshot fallback without querying CDN.
func AuditCDNFallback(repo, release, tag string, historical bool, fetch CDNFetchFunc) (map[string]any, error) {
	if fetch == nil {
		fetch = FetchCDNHTTPS
	}
	if !cdnRepoRe.MatchString(repo) || !cdnSHARe.MatchString(release) {
		return nil, fmt.Errorf("expected owner/repository and a full release commit SHA")
	}
	vtag, err := ValidateSnapshotTag(tag)
	if err != nil {
		return nil, err
	}
	binaries := CDNBinaries
	if historical {
		raw, err := fetch(fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", repo, release, CDNManifestName), 16384)
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, err
		}
		schema, okS := jsonExactInt(doc["schema"])
		assetsMap, okA := doc["assets"].(map[string]any)
		if !okS || !okA {
			return nil, fmt.Errorf("invalid historical release manifest inventory")
		}
		keys := make([]string, 0, len(assetsMap))
		for k := range assetsMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		leg := append([]string(nil), cdnLegacySnapshot...)
		sort.Strings(leg)
		cur := append([]string(nil), cdnCurrentSnapshot...)
		sort.Strings(cur)
		if schema == 1 && strings.Join(keys, ",") == strings.Join(leg, ",") {
			binaries = cdnLegacyBinaries
		} else if (schema != 2 && schema != 3) || (strings.Join(keys, ",") != strings.Join(cur, ",") && strings.Join(keys, ",") != strings.Join(leg, ",")) {
			return nil, fmt.Errorf("invalid historical release manifest inventory")
		}
	}
	src := cdnDownloadSource{
		base: fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, vtag),
		desc: "versioned GitHub snapshot",
	}
	files, err := verifyCDNReleaseAssets(repo, release, []cdnDownloadSource{src}, nil, fetch, binaries)
	if err != nil {
		return nil, err
	}
	scope := "versioned GitHub fallback only"
	if historical {
		scope = "specified historical GitHub snapshot only"
	}
	return map[string]any{
		"repo":                        repo,
		"release_commit":              release,
		"versioned_snapshot_verified": vtag,
		"files":                       files,
		"scope":                       scope,
	}, nil
}

// AuditCDN verifies jsDelivr inventories, raw GitHub CDN bytes, edge bytes, and optional release parity.
func AuditCDN(repo, commit string, hosts []string, releaseCommit, versionedTag string, verifyGitTree bool, fetch CDNFetchFunc) (map[string]any, error) {
	if fetch == nil {
		fetch = FetchCDNHTTPS
	}
	if !cdnRepoRe.MatchString(repo) || !cdnSHARe.MatchString(commit) {
		return nil, fmt.Errorf("expected owner/repository and a full cdn commit SHA")
	}
	if releaseCommit != "" && !cdnSHARe.MatchString(releaseCommit) {
		return nil, fmt.Errorf("expected a full release commit SHA")
	}
	if versionedTag != "" {
		if _, err := ValidateSnapshotTag(versionedTag); err != nil {
			return nil, err
		}
		if releaseCommit == "" {
			return nil, fmt.Errorf("versioned fallback requires a promoted release commit")
		}
	}
	if !cdnHostsValid(hosts) {
		return nil, fmt.Errorf("expected supported jsDelivr endpoints")
	}
	index := fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@cdn", repo)
	treeRaw, err := fetch(index, CDNIndexSize)
	if err != nil {
		return nil, err
	}
	tree, err := ParseCDNInventory(treeRaw, false)
	if err != nil {
		return nil, err
	}
	flatRaw, err := fetch(index+"/flat", CDNIndexSize)
	if err != nil {
		return nil, err
	}
	flat, err := ParseCDNInventory(flatRaw, true)
	if err != nil {
		return nil, err
	}
	for k, v := range tree {
		if flat[k] != v {
			return nil, fmt.Errorf("tree and flat jsDelivr inventories disagree")
		}
	}
	if err := verifyClientSidecars(tree); err != nil {
		return nil, err
	}
	if verifyGitTree {
		if err := VerifyCDNGitTree(repo, commit, tree, fetch); err != nil {
			return nil, err
		}
	}
	type checkItem struct {
		name   string
		source string
		url    string
	}
	var checks []checkItem
	for _, name := range CDNFiles {
		checks = append(checks, checkItem{
			name:   name,
			source: "raw.githubusercontent.com",
			url:    fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", repo, commit, name),
		})
		for _, h := range hosts {
			checks = append(checks, checkItem{
				name:   name,
				source: h,
				url:    fmt.Sprintf("https://%s/gh/%s@cdn/%s", h, repo, name),
			})
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	for _, c := range checks {
		wg.Add(1)
		go func(c checkItem) {
			defer wg.Done()
			data, err := fetch(c.url, CDNAssetSize)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			actual := CDNInventoryItem{Size: len(data), Digest: sha256.Sum256(data)}
			if actual != tree[c.name] {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("size or SHA-256 mismatch for %s at %s", c.name, c.source)
				}
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	verifiedHosts := append([]string{"raw.githubusercontent.com"}, hosts...)
	filesOut := make(map[string]any, len(tree))
	for name, item := range tree {
		filesOut[name] = map[string]any{"bytes": item.Size, "sha256": hex.EncodeToString(item.Digest[:])}
	}
	res := map[string]any{
		"repo":           repo,
		"cdn_commit":     commit,
		"inventory":      []string{"tree", "flat"},
		"verified_hosts": verifiedHosts,
		"files":          filesOut,
	}
	if verifyGitTree {
		res["pinned_git_tree_verified"] = true
	}
	if releaseCommit != "" {
		downloads := []cdnDownloadSource{{
			base: fmt.Sprintf("https://github.com/%s/releases/download/latest-geoip-client-v41", repo),
			desc: "rolling GitHub Release",
		}}
		if versionedTag != "" {
			downloads = append(downloads, cdnDownloadSource{
				base: fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, versionedTag),
				desc: "versioned GitHub snapshot",
			})
		}
		if _, err := verifyCDNReleaseAssets(repo, releaseCommit, downloads, tree, fetch, CDNBinaries); err != nil {
			return nil, err
		}
		res["release_commit"] = releaseCommit
		res["rolling_release_verified"] = true
		if versionedTag != "" {
			res["versioned_snapshot_verified"] = versionedTag
		}
	}
	return res, nil
}

// DiagnoseCDNPlanes reports independent readback planes against the pinned GitHub CDN tree.
func DiagnoseCDNPlanes(repo, commit string, hosts []string, releaseCommit, versionedTag string, fetch CDNFetchFunc) (map[string]any, error) {
	if fetch == nil {
		fetch = FetchCDNHTTPS
	}
	if !cdnRepoRe.MatchString(repo) || !cdnSHARe.MatchString(commit) {
		return nil, fmt.Errorf("expected owner/repository and a full cdn commit SHA")
	}
	if !cdnSHARe.MatchString(releaseCommit) {
		return nil, fmt.Errorf("expected a full release commit SHA")
	}
	if !cdnHostsValid(hosts) {
		return nil, fmt.Errorf("expected supported jsDelivr endpoints")
	}
	api := fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s", repo, commit)
	rawBase := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s", repo, commit)
	indexBase := fmt.Sprintf("https://data.jsdelivr.com/v1/package/gh/%s@", repo)

	type targetSpec struct {
		label string
		ref   string
		flat  bool
	}
	targets := []targetSpec{
		{"pinned_tree", commit, false},
		{"pinned_flat", commit, true},
		{"rolling_tree", "cdn", false},
		{"rolling_flat", "cdn", true},
	}

	buildExpectation := func() (map[string]CDNInventoryItem, error) {
		raw, err := fetch(api, CDNIndexSize)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Truncated *bool `json:"truncated"`
			Tree      []struct {
				Path string `json:"path"`
				Type string `json:"type"`
				Mode string `json:"mode"`
				Size any    `json:"size"`
				SHA  string `json:"sha"`
			} `json:"tree"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("invalid pinned GitHub CDN tree response")
		}
		if doc.Truncated == nil || *doc.Truncated {
			return nil, fmt.Errorf("pinned GitHub CDN tree is truncated")
		}
		allowed := make(map[string]bool, len(CDNFiles))
		for _, f := range CDNFiles {
			allowed[f] = true
		}
		type treeRow struct {
			size int
			sha  string
		}
		entries := make(map[string]treeRow, len(CDNFiles))
		for _, row := range doc.Tree {
			sz, okSz := jsonExactInt(row.Size)
			if !allowed[row.Path] || row.Type != "blob" || row.Mode != "100644" || !okSz || sz <= 0 || sz > CDNAssetSize || !cdnSHARe.MatchString(row.SHA) {
				return nil, fmt.Errorf("pinned GitHub CDN tree has unexpected entries")
			}
			if _, dup := entries[row.Path]; dup {
				return nil, fmt.Errorf("pinned GitHub CDN tree has unexpected entries")
			}
			entries[row.Path] = treeRow{size: sz, sha: row.SHA}
		}
		if len(entries) != len(CDNFiles) {
			return nil, fmt.Errorf("pinned GitHub CDN tree is missing a client file")
		}
		ref := make(map[string]CDNInventoryItem, len(CDNFiles))
		for _, name := range CDNFiles {
			data, err := fetch(rawBase+"/"+name, CDNAssetSize)
			if err != nil {
				return nil, err
			}
			hdr := fmt.Sprintf("blob %d\x00", len(data))
			h := sha1.New()
			h.Write([]byte(hdr))
			h.Write(data)
			gitOID := hex.EncodeToString(h.Sum(nil))
			if len(data) != entries[name].size || gitOID != entries[name].sha {
				return nil, fmt.Errorf("pinned GitHub Raw bytes do not match Git blob: %s", name)
			}
			ref[name] = CDNInventoryItem{Size: len(data), Digest: sha256.Sum256(data)}
		}
		if err := verifyClientSidecars(ref); err != nil {
			return nil, err
		}
		return ref, nil
	}

	expected, err := buildExpectation()
	if err != nil {
		cat := make(map[string]any, len(targets))
		for _, t := range targets {
			cat[t.label] = map[string]any{"status": "UNVERIFIED"}
		}
		del := make(map[string]any, len(hosts))
		for _, h := range hosts {
			del[h] = map[string]any{"status": "UNVERIFIED"}
		}
		return map[string]any{
			"repo":             repo,
			"status":           "FAIL",
			"cdn_commit":       commit,
			"release_commit":   releaseCommit,
			"pinned_reference": map[string]any{"status": "ERROR", "error": err.Error()},
			"catalog":          cat,
			"delivery":         del,
			"github_release":   map[string]any{"status": "UNVERIFIED"},
		}, nil
	}

	compareInv := func(obs, exp map[string]CDNInventoryItem) map[string]any {
		outcome := make(map[string]any, len(CDNFiles))
		allOK := true
		for _, name := range CDNFiles {
			item := obs[name]
			match := item == exp[name]
			if !match {
				allOK = false
			}
			outcome[name] = map[string]any{
				"bytes":          item.Size,
				"sha256":         hex.EncodeToString(item.Digest[:]),
				"matches_pinned": match,
			}
		}
		st := "MISMATCH"
		if allOK {
			st = "PASS"
		}
		return map[string]any{"status": st, "files": outcome}
	}

	catalog := make(map[string]any, len(targets))
	delivery := make(map[string]any, len(hosts))
	var ghRelease map[string]any

	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, t := range targets {
		wg.Add(1)
		go func(t targetSpec) {
			defer wg.Done()
			ep := indexBase + t.ref
			if t.flat {
				ep += "/flat"
			}
			raw, err := fetch(ep, CDNIndexSize)
			var res map[string]any
			if err != nil {
				res = map[string]any{"status": "ERROR", "error": err.Error()}
			} else if inv, err := ParseCDNInventory(raw, t.flat); err != nil {
				res = map[string]any{"status": "ERROR", "error": err.Error()}
			} else {
				res = compareInv(inv, expected)
			}
			mu.Lock()
			catalog[t.label] = res
			mu.Unlock()
		}(t)
	}

	edgeRes := make(map[string]map[string]map[string]any, len(hosts))
	for _, h := range hosts {
		edgeRes[h] = make(map[string]map[string]any, len(CDNFiles))
	}
	for _, h := range hosts {
		for _, name := range CDNFiles {
			wg.Add(1)
			go func(h, name string) {
				defer wg.Done()
				payload, err := fetch(fmt.Sprintf("https://%s/gh/%s@cdn/%s", h, repo, name), CDNAssetSize)
				var item map[string]any
				if err != nil {
					item = map[string]any{"status": "ERROR", "error": err.Error()}
				} else {
					actual := CDNInventoryItem{Size: len(payload), Digest: sha256.Sum256(payload)}
					st := "MISMATCH"
					if actual == expected[name] {
						st = "PASS"
					}
					item = map[string]any{"status": st, "bytes": actual.Size, "sha256": hex.EncodeToString(actual.Digest[:])}
				}
				mu.Lock()
				edgeRes[h][name] = item
				mu.Unlock()
			}(h, name)
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		urls := []cdnDownloadSource{{
			base: fmt.Sprintf("https://github.com/%s/releases/download/latest-geoip-client-v41", repo),
			desc: "rolling GitHub Release",
		}}
		if versionedTag != "" {
			urls = append(urls, cdnDownloadSource{
				base: fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, versionedTag),
				desc: "versioned GitHub snapshot",
			})
		}
		files, err := verifyCDNReleaseAssets(repo, releaseCommit, urls, expected, fetch, CDNBinaries)
		mu.Lock()
		if err != nil {
			ghRelease = map[string]any{"status": "ERROR", "error": err.Error()}
		} else {
			ghRelease = map[string]any{"status": "PASS", "observed": files}
		}
		mu.Unlock()
	}()

	wg.Wait()

	allPass := ghRelease["status"] == "PASS"
	for _, v := range catalog {
		if v.(map[string]any)["status"] != "PASS" {
			allPass = false
		}
	}
	for _, h := range hosts {
		st := "PASS"
		for _, f := range edgeRes[h] {
			if f["status"] == "ERROR" {
				st = "ERROR"
				break
			}
			if f["status"] == "MISMATCH" {
				st = "MISMATCH"
			}
		}
		if st != "PASS" {
			allPass = false
		}
		delivery[h] = map[string]any{"status": st, "files": edgeRes[h]}
	}
	overall := "FAIL"
	if allPass {
		overall = "PASS"
	}
	res := map[string]any{
		"repo":             repo,
		"status":           overall,
		"cdn_commit":       commit,
		"release_commit":   releaseCommit,
		"pinned_reference": compareInv(expected, expected),
		"catalog":          catalog,
		"delivery":         delivery,
		"github_release":   ghRelease,
	}
	if versionedTag != "" {
		res["snapshot_tag"] = versionedTag
	}
	return res, nil
}

// RunCDNPublic runs the standalone CDN public audit CLI workflow.
func RunCDNPublic(opts CDNPublicOptions, stdout io.Writer) (map[string]any, error) {
	if opts.Repo == "" {
		opts.Repo = "SpeedeMiner/Geoip-ru-server"
	}
	if opts.Fetch == nil {
		opts.Fetch = FetchCDNHTTPS
	}
	if opts.GetCommit == nil {
		opts.GetCommit = defaultGetCommit
	}
	if opts.GetTagCommit == nil {
		opts.GetTagCommit = defaultGetTagCommit
	}
	if !cdnRepoRe.MatchString(opts.Repo) {
		return nil, fmt.Errorf("--repo must be owner/repository")
	}
	if opts.CDNSHA != "" && !cdnSHARe.MatchString(opts.CDNSHA) {
		return nil, fmt.Errorf("--cdn-sha must be a full commit SHA")
	}
	if opts.ReleaseSHA != "" && !cdnSHARe.MatchString(opts.ReleaseSHA) {
		return nil, fmt.Errorf("--release-sha must be a full commit SHA")
	}
	if opts.SnapshotTag != "" {
		if _, err := ValidateSnapshotTag(opts.SnapshotTag); err != nil {
			return nil, fmt.Errorf("--snapshot-tag must be a versioned v41 snapshot tag")
		}
	}
	if opts.FallbackOnly && (opts.CDNSHA != "" || opts.Edges || opts.VerifyGitTree || opts.DiagnosePlanes) {
		return nil, fmt.Errorf("--fallback-only does not accept CDN options")
	}
	if opts.HistoricalSnapshot && !(opts.FallbackOnly && opts.ReleaseSHA != "" && opts.SnapshotTag != "") {
		return nil, fmt.Errorf("--historical-snapshot requires --fallback-only, --release-sha and --snapshot-tag")
	}

	verifySnapshot := opts.VerifySnapshot || opts.SnapshotTag != "" || opts.FallbackOnly
	compareRelease := opts.CompareRelease || opts.ReleaseSHA != "" || verifySnapshot || opts.DiagnosePlanes

	var commit string
	var err error
	if !opts.FallbackOnly {
		commit = opts.CDNSHA
		if commit == "" {
			commit, err = opts.GetCommit(opts.Repo, "cdn")
			if err != nil {
				return nil, err
			}
		}
	}
	var release string
	if opts.HistoricalSnapshot {
		release = opts.ReleaseSHA
	} else if compareRelease {
		release, err = opts.GetCommit(opts.Repo, "release")
		if err != nil {
			return nil, err
		}
	}
	if opts.ReleaseSHA != "" && opts.ReleaseSHA != release {
		return nil, fmt.Errorf("current release does not match expected release SHA")
	}
	var tag string
	if verifySnapshot {
		raw, err := opts.Fetch(fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", opts.Repo, release, CDNSnapshotMarker), 128)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSuffix(string(raw), "\n")
		vtag, err := ValidateSnapshotTag(trimmed)
		if err != nil {
			return nil, err
		}
		if string(raw) != vtag+"\n" {
			return nil, fmt.Errorf("noncanonical release snapshot marker")
		}
		if opts.SnapshotTag != "" && vtag != opts.SnapshotTag {
			return nil, fmt.Errorf("release snapshot marker does not match expected tag")
		}
		tagCommit, err := opts.GetTagCommit(opts.Repo, vtag)
		if err != nil {
			return nil, err
		}
		if tagCommit != release {
			return nil, fmt.Errorf("versioned snapshot tag does not point to expected release commit")
		}
		tag = vtag
	}

	hosts := CDNCanonical
	if opts.Edges {
		hosts = CDNEdges
	}
	var result map[string]any
	switch {
	case opts.FallbackOnly:
		result, err = AuditCDNFallback(opts.Repo, release, tag, opts.HistoricalSnapshot, opts.Fetch)
	case opts.DiagnosePlanes:
		result, err = DiagnoseCDNPlanes(opts.Repo, commit, hosts, release, tag, opts.Fetch)
	default:
		result, err = AuditCDN(opts.Repo, commit, hosts, release, tag, opts.VerifyGitTree, opts.Fetch)
	}
	if err != nil {
		return nil, err
	}

	if compareRelease && !opts.HistoricalSnapshot {
		curRel, err := opts.GetCommit(opts.Repo, "release")
		if err != nil || curRel != release {
			return nil, fmt.Errorf("release or CDN branch moved during audit; rerun the check")
		}
		if !opts.FallbackOnly {
			curCDN, err := opts.GetCommit(opts.Repo, "cdn")
			if err != nil || curCDN != commit {
				return nil, fmt.Errorf("release or CDN branch moved during audit; rerun the check")
			}
		}
	}
	if tag != "" {
		curTag, err := opts.GetTagCommit(opts.Repo, tag)
		if err != nil || curTag != release {
			return nil, fmt.Errorf("versioned snapshot tag moved during audit; rerun the check")
		}
	}

	outBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, err
	}
	outBytes = append(outBytes, '\n')
	if stdout != nil {
		_, _ = stdout.Write(outBytes)
	}
	if opts.DiagnosePlanes && result["status"] != "PASS" {
		return result, ErrCDNPlanesFailed
	}
	return result, nil
}
