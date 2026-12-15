package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	bfdProvenance          = "geoip_RU_input_provenance.tsv"
	bfdManifest            = "geoip_RU_release_manifest.json"
	bfdArchive             = "v41-block-inputs.tar.gz"
	bfdPolicy              = "geoip_RU_v41_manifest.json"
	bfdDAT                 = "geoip_RU.dat"
	bfdStats               = "geoip_RU_blocked_source_stats.txt"
	bfdTag                 = "geoip_RU_ipverse_snapshot_tag.txt"
	bfdFallback            = "EMPTY_FALLBACK_V38_PINNED_BASELINE"
	bfdLiveURL             = "https://antifilter.download/list/ipresolve.lst"
	bfdPinnedApproved      = "geoip_RU_v38_approved_blocked_baseline.txt"
	bfdPinnedResolver      = "geoip_RU_v38_pinned_antifilter-ipresolve.lst"
	bfdLayerMaxBytes       = 32 * 1024 * 1024
	bfdMinHostFeedApproved = 5000
	bfdMaxMemberBytes      = 128 * 1024 * 1024
)

var (
	bfdRequiredFeeds = []string{"antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-subnet.lst"}
	bfdResolverFeed  = bfdRequiredFeeds[1]
	bfdLayerOrder    = []string{"hard", "resolver", "effective"}
	bfdLayerFiles    = map[string]string{
		"hard":      "geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
		"resolver":  "geoip_RU_blocked_ipresolve_resolver_only.txt",
		"effective": "geoip_RU_v41_blocked_ip_exclusions.txt",
	}
	bfdEffectiveChecksum = bfdLayerFiles["effective"] + ".sha256sum"
	bfdTagRe             = regexp.MustCompile(`^(?:v41\.(?:0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]{1,20}\.[0-9]{1,10})\n$`)
	bfdStatsHeader       = []string{"SOURCE", "STATUS", "APPROVED_UNIQUE_PREFIXES", "INVALID_LINES"}
)

// BlockFeedDeltaOptions configures the advisory block-feed delta audit.
type BlockFeedDeltaOptions struct {
	Repository      string
	CandidateDir    string
	PreviousRelease string
	OutputPath      string
	SummaryPath     string
	ArchiveCache    string
	HistoryDepth    int
	Now             time.Time
	GitRemoteURL    string
	Stdout          io.Writer
}

// RunBlockFeedDelta computes an advisory Antifilter address-space delta report.
func RunBlockFeedDelta(repo, candidateDir, prevRelease, outPath, summaryPath string) error {
	return RunBlockFeedDeltaWithOptions(BlockFeedDeltaOptions{
		Repository:      repo,
		CandidateDir:    candidateDir,
		PreviousRelease: prevRelease,
		OutputPath:      outPath,
		SummaryPath:     summaryPath,
		HistoryDepth:    6,
	})
}

// RunBlockFeedDeltaWithOptions runs the full historical block-feed delta audit and writes JSON + summary.
func RunBlockFeedDeltaWithOptions(opts BlockFeedDeltaOptions) error {
	if opts.Repository == "" {
		return errors.New("repository is required")
	}
	if opts.CandidateDir == "" {
		return errors.New("candidate directory is required")
	}
	if opts.OutputPath == "" {
		return errors.New("output path is required")
	}
	depth := opts.HistoryDepth
	if depth == 0 {
		depth = 6
	}
	if depth < 1 || depth > 12 {
		return fmt.Errorf("invalid history depth %d (must be 1..12)", depth)
	}
	opts.HistoryDepth = depth
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	} else {
		opts.Now = opts.Now.UTC()
	}

	result, err := AuditBlockFeedHistory(opts)
	if err != nil {
		return err
	}

	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(opts.OutputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(raw)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		return err
	}

	summary := FormatBlockFeedDeltaSummary(result)
	if opts.Stdout != nil {
		_, _ = fmt.Fprintln(opts.Stdout, summary)
	}
	if opts.SummaryPath != "" {
		if err := appendSummary(opts.SummaryPath, summary+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func bfdSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func blockFeedSpace(data []byte, strict bool) (ipset.Space, error) {
	if strict && !utf8.Valid(data) {
		return ipset.Space{}, errors.New("invalid UTF-8 in strict block-feed layer")
	}
	text := string(data)
	var prefixes []netip.Prefix
	for _, rawLine := range splitLinesCompat(text) {
		p, ok, err := replay.ParseBlockedLine(rawLine)
		if err != nil {
			if strict {
				return ipset.Space{}, err
			}
			continue
		}
		if ok {
			prefixes = append(prefixes, p)
		}
	}
	return ipset.FromPrefixes(prefixes)
}

func splitLinesCompat(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func blockFeedDifference(oldSp, newSp ipset.Space) map[string]any {
	v4Added := newSp.V4.Subtract(oldSp.V4)
	v4Removed := oldSp.V4.Subtract(newSp.V4)
	v6Added := newSp.V6.Subtract(oldSp.V6)
	v6Removed := oldSp.V6.Subtract(newSp.V6)
	return map[string]any{
		"ipv4": map[string]any{
			"added": map[string]any{
				"addresses": v4Added.Count(),
				"cidrs":     prefixesToStrings(v4Added.ToCIDRs()),
			},
			"removed": map[string]any{
				"addresses": v4Removed.Count(),
				"cidrs":     prefixesToStrings(v4Removed.ToCIDRs()),
			},
		},
		"ipv6": map[string]any{
			"added": map[string]any{
				"addresses": v6Added.Count(),
				"cidrs":     prefixesToStrings(v6Added.ToCIDRs()),
			},
			"removed": map[string]any{
				"addresses": v6Removed.Count(),
				"cidrs":     prefixesToStrings(v6Removed.ToCIDRs()),
			},
		},
	}
}

func prefixesToStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func bfdVerifyRaw(root string) (map[string][]byte, error) {
	if _, err := replay.VerifyReleaseManifestAssets(
		root,
		filepath.Join(root, bfdManifest),
		[]string{bfdProvenance, bfdArchive},
		true,
	); err != nil {
		return nil, err
	}
	_, members, err := replay.CheckedBlockBundleMembers(
		filepath.Join(root, bfdProvenance),
		filepath.Join(root, bfdArchive),
	)
	if err != nil {
		return nil, err
	}
	feeds := make(map[string][]byte, 5)
	for _, name := range append(append([]string{}, bfdRequiredFeeds...), bfdPinnedApproved) {
		data, ok := members[name]
		if !ok {
			return nil, fmt.Errorf("missing verified block member: %s", name)
		}
		feeds[name] = data
	}
	if data, ok := members[bfdPinnedResolver]; ok {
		feeds[bfdPinnedResolver] = data
	}
	return feeds, nil
}

type bfdStatRow struct {
	Status string
	Count  int
}

func bfdReadStats(path string) (map[string]bfdStatRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("unexpected block-feed stats header: %w", err)
	}
	if len(header) != len(bfdStatsHeader) {
		return nil, errors.New("unexpected block-feed stats header")
	}
	for i := range bfdStatsHeader {
		if header[i] != bfdStatsHeader[i] {
			return nil, errors.New("unexpected block-feed stats header")
		}
	}
	out := make(map[string]bfdStatRow, 3)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) != 4 {
			return nil, errors.New("malformed block-feed stats row")
		}
		name, status := rec[0], rec[1]
		count, err1 := strconv.Atoi(rec[2])
		invalid, err2 := strconv.Atoi(rec[3])
		if err1 != nil || err2 != nil || count < 0 || invalid < 0 {
			return nil, fmt.Errorf("invalid count in block-feed stats for %s", name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("duplicate block-feed stats row: %s", name)
		}
		out[name] = bfdStatRow{Status: status, Count: count}
	}
	for _, req := range bfdRequiredFeeds {
		if _, ok := out[req]; !ok {
			return nil, fmt.Errorf("missing block-feed stats row: %s", req)
		}
	}
	return out, nil
}

func bfdIsHost(p netip.Prefix) bool {
	return (p.Addr().Is4() && p.Bits() == 32) || (p.Addr().Is6() && p.Bits() == 128)
}

func bfdResolverIdentity(root string, feeds map[string][]byte, asOf string) (map[string]any, error) {
	stats, err := bfdReadStats(filepath.Join(root, bfdStats))
	if err != nil {
		return nil, err
	}
	resStat := stats[bfdResolverFeed]

	provFile, err := os.Open(filepath.Join(root, bfdProvenance))
	if err != nil {
		return nil, err
	}
	defer provFile.Close()
	pr := csv.NewReader(provFile)
	pr.Comma = '\t'
	pr.FieldsPerRecord = -1
	pHeader, err := pr.Read()
	if err != nil {
		return nil, err
	}
	colIdx := make(map[string]int, len(pHeader))
	for i, h := range pHeader {
		colIdx[h] = i
	}
	localIdx, ok1 := colIdx["LOCAL_FILE"]
	urlIdx, ok2 := colIdx["FETCH_URL"]
	statusIdx, ok3 := colIdx["STATUS"]
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("unexpected resolver feed provenance header")
	}
	var matched []map[string]string
	for {
		rec, err := pr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if localIdx < len(rec) && rec[localIdx] == bfdResolverFeed {
			row := map[string]string{
				"LOCAL_FILE": rec[localIdx],
				"FETCH_URL":  "",
				"STATUS":     "",
			}
			if urlIdx < len(rec) {
				row["FETCH_URL"] = rec[urlIdx]
			}
			if statusIdx < len(rec) {
				row["STATUS"] = rec[statusIdx]
			}
			matched = append(matched, row)
		}
	}
	if len(matched) != 1 || matched[0]["FETCH_URL"] != bfdLiveURL {
		return nil, errors.New("unexpected resolver feed provenance")
	}
	row := matched[0]

	tmpDir, err := os.MkdirTemp("", "v41-audit-resolver-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	feedPath := filepath.Join(tmpDir, bfdResolverFeed)
	if err := os.WriteFile(feedPath, feeds[bfdResolverFeed], 0o600); err != nil {
		return nil, err
	}
	nets, lines, invalid, err := replay.ReadBlockedFeed(feedPath)
	if err != nil {
		return nil, err
	}

	if resStat.Status == bfdFallback {
		if (row["STATUS"] != "unavailable" && row["STATUS"] != "downloaded") || lines != 0 || len(nets) != 0 {
			return nil, errors.New("resolver fallback status does not match archived empty feed")
		}
		var histSHA any
		if h, ok := feeds[bfdPinnedResolver]; ok {
			histSHA = bfdSHA256Hex(h)
		}
		return map[string]any{
			"status":                            "DEGRADED_V38_FALLBACK",
			"empty_input_provenance":            row["STATUS"],
			"fallback_resolver_sha256":          histSHA,
			"fallback_approved_baseline_sha256": bfdSHA256Hex(feeds[bfdPinnedApproved]),
			"fallback_origin":                   "PINNED_V38_APPROVED_BASELINE",
			"upstream_freshness":                "UNKNOWN",
		}, nil
	}

	if row["STATUS"] != "downloaded" || resStat.Count == 0 {
		return nil, errors.New("AVAILABLE resolver stats without a downloaded feed")
	}
	unique := make(map[netip.Prefix]struct{}, len(nets))
	for _, p := range nets {
		unique[p] = struct{}{}
	}
	approved := 0
	for p := range unique {
		if bfdIsHost(p) {
			approved++
		}
	}
	maxInvalid := int(float64(lines) * 0.001)
	if maxInvalid < 10 {
		maxInvalid = 10
	}
	if approved < bfdMinHostFeedApproved || invalid > maxInvalid {
		return nil, fmt.Errorf("archived resolver feed not eligible as live: approved_unique_hosts=%d, invalid=%d/%d", approved, invalid, lines)
	}
	if resStat.Count != approved {
		return nil, errors.New("resolver stats disagree with archived host count")
	}
	var asOfVal any
	if asOf != "" {
		asOfVal = asOf
	}
	return map[string]any{
		"status":                     "LIVE_DOWNLOAD",
		"observed_no_later_than_utc": asOfVal,
		"raw_sha256":                 bfdSHA256Hex(feeds[bfdResolverFeed]),
		"upstream_freshness":         "UNKNOWN",
	}, nil
}

func bfdVerifiedLayers(root string) (map[string]ipset.Space, error) {
	if _, err := replay.VerifyReleaseManifestAssets(
		root,
		filepath.Join(root, bfdManifest),
		[]string{bfdPolicy, bfdDAT},
		true,
	); err != nil {
		return nil, err
	}
	policyBytes, err := os.ReadFile(filepath.Join(root, bfdPolicy))
	if err != nil {
		return nil, err
	}
	var policy struct {
		OutputSHA256          string            `json:"output_sha256"`
		InputProvenanceSHA256 string            `json:"input_provenance_sha256"`
		InputSHA256           map[string]string `json:"input_sha256"`
	}
	if err := json.Unmarshal(policyBytes, &policy); err != nil {
		return nil, err
	}
	direct, datSHA, err := gate.ReadStrictDAT(filepath.Join(root, bfdDAT))
	if err != nil {
		return nil, err
	}
	provBytes, err := os.ReadFile(filepath.Join(root, bfdProvenance))
	if err != nil {
		return nil, err
	}
	if policy.OutputSHA256 != datSHA || policy.InputProvenanceSHA256 != bfdSHA256Hex(provBytes) {
		return nil, errors.New("policy/DAT/provenance binding mismatch")
	}
	chkRaw, err := os.ReadFile(filepath.Join(root, bfdEffectiveChecksum))
	if err != nil {
		return nil, err
	}
	chkFields := strings.Fields(string(chkRaw))
	if len(chkFields) != 2 || chkFields[1] != bfdLayerFiles["effective"] {
		return nil, errors.New("unexpected effective-block checksum filename")
	}
	expected := map[string]string{
		"hard":      policy.InputSHA256["blocked_exact_and_legacy"],
		"resolver":  policy.InputSHA256["blocked_resolver_only"],
		"effective": chkFields[0],
	}
	result := map[string]ipset.Space{
		"DIRECT": direct["RU"],
	}
	for _, name := range bfdLayerOrder {
		filename := bfdLayerFiles[name]
		p := filepath.Join(root, filename)
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.Size() <= 0 || st.Size() > bfdLayerMaxBytes {
			return nil, fmt.Errorf("invalid layer size: %s", filename)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if bfdSHA256Hex(data) != expected[name] {
			return nil, fmt.Errorf("layer digest mismatch: %s", filename)
		}
		sp, err := blockFeedSpace(data, true)
		if err != nil {
			return nil, err
		}
		result[name] = sp
	}
	return result, nil
}

func bfdSelectLive(history []map[string]any) (map[string]any, []map[string]any) {
	inspected := make([]map[string]any, 0, len(history))
	for _, rec := range history {
		cp := make(map[string]any, len(rec))
		for k, v := range rec {
			if k != "feeds" {
				cp[k] = v
			}
		}
		inspected = append(inspected, cp)
		if rec["status"] == "LIVE_DOWNLOAD" {
			return rec, inspected
		}
	}
	return nil, inspected
}

func bfdBuildReport(
	current map[string]any,
	previous map[string]any,
	lastLive map[string]any,
	inspected []map[string]any,
	currentLayers map[string]ipset.Space,
	previousLayers map[string]ipset.Space,
	reportTime time.Time,
) (map[string]any, error) {
	curFeeds := current["feeds"].(map[string][]byte)
	feedsOut := make(map[string]any, len(bfdRequiredFeeds))

	for _, name := range bfdRequiredFeeds {
		ref := previous
		if name == bfdResolverFeed {
			ref = lastLive
		}
		target := curFeeds[name]
		var base []byte
		hasBase := false
		var baselineCommit any
		if ref != nil {
			baselineCommit = ref["release_commit"]
			if refFeeds, ok := ref["feeds"].(map[string][]byte); ok {
				if b, ok := refFeeds[name]; ok {
					base = b
					hasBase = true
				}
			}
		}
		liveTarget := name != bfdResolverFeed || current["status"] == "LIVE_DOWNLOAD"
		var baseSHA any
		if hasBase {
			baseSHA = bfdSHA256Hex(base)
		}
		row := map[string]any{
			"raw_sha256":          bfdSHA256Hex(target),
			"baseline":            baselineCommit,
			"baseline_raw_sha256": baseSHA,
			"address_delta":       nil,
		}
		if !liveTarget {
			row["verdict"] = "DEGRADED_NO_LIVE_CANDIDATE"
			row["fallback_resolver_sha256"] = current["fallback_resolver_sha256"]
			row["fallback_approved_baseline_sha256"] = current["fallback_approved_baseline_sha256"]
			row["fallback_origin"] = current["fallback_origin"]
			row["empty_input_provenance"] = current["empty_input_provenance"]
			if histRes, ok := curFeeds[bfdPinnedResolver]; ok && hasBase {
				baseSp, err := blockFeedSpace(base, false)
				if err != nil {
					return nil, err
				}
				histSp, err := blockFeedSpace(histRes, false)
				if err != nil {
					return nil, err
				}
				row["historical_resolver_vs_last_live"] = blockFeedDifference(baseSp, histSp)
			}
		} else if !hasBase {
			row["verdict"] = "NO_VERIFIED_BASELINE"
		} else {
			baseSp, err := blockFeedSpace(base, false)
			if err != nil {
				return nil, err
			}
			targetSp, err := blockFeedSpace(target, false)
			if err != nil {
				return nil, err
			}
			delta := blockFeedDifference(baseSp, targetSp)
			changed := deltaHasCIDRs(delta)
			if changed {
				row["verdict"] = "ADDRESS_SPACE_CHANGED"
			} else if bytes.Equal(target, base) {
				row["verdict"] = "IDENTICAL"
			} else {
				row["verdict"] = "EQUIVALENT_ADDRESS_SPACE"
			}
			row["address_delta"] = delta
		}
		feedsOut[name] = row
	}

	var layerDelta any
	if previousLayers != nil {
		ld := map[string]any{
			"DIRECT": blockFeedDifference(previousLayers["DIRECT"], currentLayers["DIRECT"]),
		}
		for _, name := range bfdLayerOrder {
			prevInter := spaceIntersect(previousLayers[name], previousLayers["DIRECT"])
			curInter := spaceIntersect(currentLayers[name], currentLayers["DIRECT"])
			ld[name] = map[string]any{
				"address_space":            blockFeedDifference(previousLayers[name], currentLayers[name]),
				"intersection_with_DIRECT": blockFeedDifference(prevInter, curInter),
			}
		}
		layerDelta = ld
	}

	var age any
	if lastLive != nil {
		if tsStr, ok := lastLive["observed_no_later_than_utc"].(string); ok && tsStr != "" {
			if parsed, err := time.Parse(time.RFC3339, tsStr); err == nil {
				elapsed := reportTime.Sub(parsed)
				if elapsed >= 0 {
					age = int(elapsed.Seconds())
				}
			}
		}
	}

	var lastLiveCommit any
	if lastLive != nil {
		lastLiveCommit = lastLive["release_commit"]
	}
	var prevCommit any
	if previous != nil {
		prevCommit = previous["release_commit"]
	}
	newerGaps := false
	for _, r := range inspected {
		if st, _ := r["status"].(string); st == "RELEASE_HISTORY_UNAVAILABLE" || st == "UNVERIFIED_RELEASE_INPUT" {
			newerGaps = true
			break
		}
	}

	return map[string]any{
		"schema":                            1,
		"mode":                              "REPORT_ONLY",
		"resolver_candidate_status":         current["status"],
		"published_history_checked":         inspected,
		"last_verified_live_release":        lastLiveCommit,
		"last_live_publication_age_seconds": age,
		"upstream_freshness":                "UNKNOWN",
		"previous_release":                  prevCommit,
		"newer_history_gaps":                newerGaps,
		"feeds":                             feedsOut,
		"layers_vs_previous_release":        layerDelta,
	}, nil
}

func deltaHasCIDRs(delta map[string]any) bool {
	for _, fam := range []string{"ipv4", "ipv6"} {
		fm, ok := delta[fam].(map[string]any)
		if !ok {
			continue
		}
		for _, side := range []string{"added", "removed"} {
			sm, ok := fm[side].(map[string]any)
			if !ok {
				continue
			}
			if cidrs, ok := sm["cidrs"].([]string); ok && len(cidrs) > 0 {
				return true
			}
		}
	}
	return false
}

func bfdGit(cwd string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = cwd
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.Bytes(), nil
}

func bfdDownloadArchive(repo, tag, dstPath string) error {
	url := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, bfdArchive)
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("non-https redirect blocked")
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("published block-input transfer failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("published block-input transfer failed: HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, bfdMaxMemberBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if int64(len(data)) > bfdMaxMemberBytes {
		return errors.New("published block-input archive exceeds size cap")
	}
	return os.WriteFile(dstPath, data, 0o600)
}

func bfdGetPublished(repo, historyDir, ref, folder, archiveCache string) (map[string]any, error) {
	if err := os.Mkdir(folder, 0o755); err != nil {
		return nil, err
	}
	for _, name := range []string{bfdProvenance, bfdManifest, bfdStats, bfdTag} {
		data, err := bfdGit(historyDir, "show", ref+":"+name)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	tagBytes, err := os.ReadFile(filepath.Join(folder, bfdTag))
	if err != nil {
		return nil, err
	}
	if !bfdTagRe.Match(tagBytes) {
		return nil, errors.New("invalid published snapshot tag")
	}
	tag := strings.TrimSpace(string(tagBytes))
	dstArchive := filepath.Join(folder, bfdArchive)
	if archiveCache != "" {
		cached := filepath.Join(archiveCache, ref+".tar.gz")
		st, err := os.Stat(cached)
		if err != nil {
			return nil, err
		}
		if st.Size() <= 0 || st.Size() > bfdMaxMemberBytes {
			return nil, errors.New("invalid cached archive size")
		}
		data, err := os.ReadFile(cached)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(dstArchive, data, 0o600); err != nil {
			return nil, err
		}
	} else {
		if err := bfdDownloadArchive(repo, tag, dstArchive); err != nil {
			return nil, err
		}
	}
	feeds, err := bfdVerifyRaw(folder)
	if err != nil {
		return nil, err
	}
	asOfBytes, err := bfdGit(historyDir, "show", "-s", "--format=%cI", ref, "--")
	if err != nil {
		return nil, err
	}
	asOf := strings.TrimSpace(string(asOfBytes))
	ident, err := bfdResolverIdentity(folder, feeds, asOf)
	if err != nil {
		return nil, err
	}
	ident["release_commit"] = ref
	ident["snapshot"] = tag
	ident["feeds"] = feeds
	return ident, nil
}

// AuditBlockFeedHistory inspects candidate and historical release block-feed inputs.
func AuditBlockFeedHistory(opts BlockFeedDeltaOptions) (map[string]any, error) {
	if !repoSlugRe.MatchString(opts.Repository) {
		return nil, fmt.Errorf("invalid repository %q", opts.Repository)
	}
	if opts.PreviousRelease != "" && !sha40Re.MatchString(opts.PreviousRelease) {
		return nil, fmt.Errorf("invalid previous release commit %q", opts.PreviousRelease)
	}
	depth := opts.HistoryDepth
	if depth == 0 {
		depth = 6
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	feeds, err := bfdVerifyRaw(opts.CandidateDir)
	if err != nil {
		return nil, err
	}
	current, err := bfdResolverIdentity(opts.CandidateDir, feeds, "")
	if err != nil {
		return nil, err
	}
	current["feeds"] = feeds

	currentLayers, err := bfdVerifiedLayers(opts.CandidateDir)
	if err != nil {
		return nil, err
	}

	var rows []map[string]any
	var previous map[string]any
	var previousLayers map[string]ipset.Space
	var refs []string

	tmpDir, err := os.MkdirTemp("", "v41-block-audit-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	remoteURL := opts.GitRemoteURL
	if remoteURL == "" {
		remoteURL = fmt.Sprintf("https://github.com/%s.git", opts.Repository)
	}
	fetchTarget := opts.PreviousRelease
	if fetchTarget == "" {
		fetchTarget = "refs/heads/release"
	}

	fetchOK := true
	if _, err := bfdGit(tmpDir, "init", "-q"); err != nil {
		fetchOK = false
	} else if _, err := bfdGit(tmpDir, "fetch", "-q", "--no-tags", fmt.Sprintf("--depth=%d", depth), remoteURL, fetchTarget); err != nil {
		fetchOK = false
	} else if out, err := bfdGit(tmpDir, "rev-list", "--first-parent", "FETCH_HEAD"); err != nil {
		fetchOK = false
	} else {
		for _, line := range splitLinesCompat(string(out)) {
			if line != "" {
				refs = append(refs, line)
			}
		}
		if len(refs) == 0 || (opts.PreviousRelease != "" && refs[0] != opts.PreviousRelease) {
			return nil, errors.New("release history does not start at the requested commit")
		}
	}
	if !fetchOK {
		refs = nil
		var pinnedVal any
		if opts.PreviousRelease != "" {
			pinnedVal = opts.PreviousRelease
		}
		rows = append(rows, map[string]any{
			"release_commit": pinnedVal,
			"status":         "RELEASE_HISTORY_UNAVAILABLE",
		})
	}

	for idx, ref := range refs {
		folder := filepath.Join(tmpDir, "snapshot-"+ref)
		record, err := bfdGetPublished(opts.Repository, tmpDir, ref, folder, opts.ArchiveCache)
		if err != nil {
			reason := err.Error()
			if len(reason) > 240 {
				reason = reason[:240]
			}
			rows = append(rows, map[string]any{
				"release_commit": ref,
				"status":         "UNVERIFIED_RELEASE_INPUT",
				"reason":         reason,
			})
			continue
		}
		rows = append(rows, record)
		if idx == 0 {
			previous = record
			layerFiles := []string{bfdPolicy, bfdDAT, bfdEffectiveChecksum}
			for _, name := range bfdLayerOrder {
				layerFiles = append(layerFiles, bfdLayerFiles[name])
			}
			var layerErr error
			for _, name := range layerFiles {
				data, gerr := bfdGit(tmpDir, "show", ref+":"+name)
				if gerr != nil {
					layerErr = gerr
					break
				}
				if werr := os.WriteFile(filepath.Join(folder, name), data, 0o600); werr != nil {
					layerErr = werr
					break
				}
			}
			if layerErr == nil {
				previousLayers, layerErr = bfdVerifiedLayers(folder)
			}
			if layerErr != nil {
				reason := layerErr.Error()
				if len(reason) > 240 {
					reason = reason[:240]
				}
				rows = append(rows, map[string]any{
					"release_commit": ref,
					"status":         "UNVERIFIED_PREVIOUS_LAYERS",
					"reason":         reason,
				})
			}
		}
		if record["status"] == "LIVE_DOWNLOAD" {
			break
		}
	}

	baseline, inspected := bfdSelectLive(rows)
	result, err := bfdBuildReport(current, previous, baseline, inspected, currentLayers, previousLayers, now)
	if err != nil {
		return nil, err
	}
	candDATSHA, err := sha256File(filepath.Join(opts.CandidateDir, bfdDAT))
	if err != nil {
		return nil, err
	}
	candProvSHA, err := sha256File(filepath.Join(opts.CandidateDir, bfdProvenance))
	if err != nil {
		return nil, err
	}
	result["candidate_dat_sha256"] = candDATSHA
	result["candidate_provenance_sha256"] = candProvSHA
	if len(refs) > 0 {
		result["comparison_release_commit"] = refs[0]
	} else if opts.PreviousRelease != "" {
		result["comparison_release_commit"] = opts.PreviousRelease
	} else {
		result["comparison_release_commit"] = nil
	}
	result["report_utc"] = now.Format(time.RFC3339)
	result["history_limit"] = depth
	return result, nil
}

// FormatBlockFeedDeltaSummary formats the advisory markdown table matching audit_v41_block_feed_delta.py.
func FormatBlockFeedDeltaSummary(result map[string]any) string {
	lastLive := "UNKNOWN"
	if s, ok := result["last_verified_live_release"].(string); ok && s != "" {
		lastLive = s
	}
	lines := []string{
		"### Antifilter address-space delta (advisory)",
		"",
		fmt.Sprintf("Last verified live resolver download: `%s`.", lastLive),
		"A verified download does not establish upstream freshness.",
		"",
		"| Feed | Verdict | IPv4 added / removed | IPv6 added / removed |",
		"| --- | --- | --- | --- |",
	}
	feedsMap, _ := result["feeds"].(map[string]any)
	for _, name := range bfdRequiredFeeds {
		row, ok := feedsMap[name].(map[string]any)
		if !ok {
			continue
		}
		delta, _ := row["address_delta"].(map[string]any)
		histDelta, _ := row["historical_resolver_vs_last_live"].(map[string]any)
		if delta == nil {
			delta = histDelta
		}
		v4Str, v6Str := "—", "—"
		if delta != nil {
			v4Str = fmtDeltaFamily(delta, "ipv4")
			v6Str = fmtDeltaFamily(delta, "ipv6")
		}
		verdict, _ := row["verdict"].(string)
		if histDelta != nil {
			verdict += " (v38 raw feed vs. last live)"
		}
		lines = append(lines, fmt.Sprintf("| `%s` | %s | %s | %s |", name, verdict, v4Str, v6Str))
	}
	if result["resolver_candidate_status"] == "DEGRADED_V38_FALLBACK" {
		lines = append(lines,
			"",
			"**Degraded candidate.** The build carried forward pinned v38 approved entries. "+
				"The historical comparison is not a live candidate delta.",
		)
	}
	if gaps, _ := result["newer_history_gaps"].(bool); gaps {
		lines = append(lines, "", "Newer release history contains unverified inputs. See the JSON for details.")
	}
	return strings.Join(lines, "\n") + "\n"
}

func fmtDeltaFamily(delta map[string]any, fam string) string {
	fm, _ := delta[fam].(map[string]any)
	added, _ := fm["added"].(map[string]any)
	removed, _ := fm["removed"].(map[string]any)
	aStr, _ := added["addresses"].(string)
	rStr, _ := removed["addresses"].(string)
	return fmt.Sprintf("+%s / −%s", aStr, rStr)
}
