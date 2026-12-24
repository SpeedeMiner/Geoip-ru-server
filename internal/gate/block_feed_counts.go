package gate

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const blockFeedFallback = "EMPTY_FALLBACK_V38_PINNED_BASELINE"

var (
	blockFeedRequired = []string{"antifilter-ip.lst", "antifilter-ipresolve.lst", "antifilter-subnet.lst"}
	blockFeedHeader   = []string{"SOURCE", "STATUS", "DATA_LINES", "VALID_UNIQUE_PREFIXES", "APPROVED_PREFIXES", "REVIEW_PREFIXES", "INVALID_LINES"}
	provTSVHeader     = []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}
	hex64Re           = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// BlockFeedCount describes one required live block feed status and approved count.
type BlockFeedCount struct {
	Status   string
	Approved int
}

// BlockFeedComparison is one JSON output line for block-feed-counts.
type BlockFeedComparison struct {
	Source    string `json:"source"`
	Previous  int    `json:"previous"`
	Candidate int    `json:"candidate"`
	Delta     int    `json:"delta"`
	Verdict   string `json:"verdict"`
}

// ReadBlockFeedStats reads and validates the required live block-feed stats rows.
func ReadBlockFeedStats(path string) (map[string]BlockFeedCount, error) {
	return readBlockFeedStats(path, blockFeedRequired)
}

func readBlockFeedStats(path string, required []string) (map[string]BlockFeedCount, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || !slices.Equal(header, blockFeedHeader) {
		return nil, fmt.Errorf("%s: unexpected blocked-feed stats header", path)
	}
	counts := map[string]BlockFeedCount{}
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
		name := row[0]
		if !slices.Contains(required, name) {
			continue
		}
		if _, dup := counts[name]; dup {
			return nil, fmt.Errorf("%s: duplicate or malformed stats row for %s", path, name)
		}
		status := row[1]
		lines, e1 := strconv.Atoi(row[2])
		unique, e2 := strconv.Atoi(row[3])
		approved, e3 := strconv.Atoi(row[4])
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, fmt.Errorf("%s: invalid counts for %s", path, name)
		}
		if approved < 0 || unique < approved || lines < unique {
			return nil, fmt.Errorf("%s: inconsistent counts for %s", path, name)
		}
		if status == blockFeedFallback {
			if name != "antifilter-ipresolve.lst" || approved != 0 || unique != 0 || lines != 0 {
				return nil, fmt.Errorf("%s: invalid fallback for %s", path, name)
			}
		} else if status != "AVAILABLE" {
			return nil, fmt.Errorf("%s: unknown status for %s: %s", path, name, status)
		}
		counts[name] = BlockFeedCount{Status: status, Approved: approved}
	}
	if len(counts) != len(required) {
		return nil, fmt.Errorf("%s: missing blocked-feed stats rows", path)
	}
	return counts, nil
}

func readBlockFeedHashes(path string, required []string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || !slices.Equal(header, provTSVHeader) {
		return nil, errors.New("unexpected input provenance header")
	}
	out := map[string]string{}
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
		name := row[1]
		if !slices.Contains(required, name) {
			continue
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("duplicate or malformed input provenance: %s", name)
		}
		if row[5] == "downloaded" && hex64Re.MatchString(row[3]) {
			out[name] = row[3]
		} else {
			out[name] = ""
		}
	}
	return out, nil
}

// BlockFeedReviewDigest computes the exact review digest bound to stats and feed bytes.
func BlockFeedReviewDigest(statsPath string, feeds [3]string) (string, error) {
	h := sha256.New()
	_, _ = h.Write([]byte("geoip-v41-block-feed-review-v1\n"))
	labels := []string{"stats", blockFeedRequired[0], blockFeedRequired[1], blockFeedRequired[2]}
	paths := []string{statsPath, feeds[0], feeds[1], feeds[2]}
	for i, label := range labels {
		sha, err := replay.SHA256FileHex(paths[i])
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s %s\n", label, sha)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateBlockFeedCounts compares candidate live block-feed counts against previous release stats.
func ValidateBlockFeedCounts(previousPath, candidatePath string, feeds [3]string, prevProv, candProv, reviewedSHA string, stdout io.Writer) error {
	return validateBlockFeedCounts(previousPath, candidatePath, blockFeedRequired, prevProv, candProv, reviewedSHA, stdout, func() (string, error) {
		return BlockFeedReviewDigest(candidatePath, feeds)
	})
}

// CoreBlockFeedReviewDigest binds a review to only the critical subnet feed and
// its candidate stats. Legacy review digests retain their original schema.
func CoreBlockFeedReviewDigest(statsPath, subnetPath string) (string, error) {
	h := sha256.New()
	_, _ = h.Write([]byte("geoip-v42-core-block-feed-review-v1\n"))
	for _, item := range [][2]string{{"stats", statsPath}, {"antifilter-subnet.lst", subnetPath}} {
		sha, err := replay.SHA256FileHex(item[1])
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s %s\n", item[0], sha)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateCoreBlockFeedCounts compares the mandatory subnet row in either a
// legacy or a Core stats file, without reading advisory feed files.
func ValidateCoreBlockFeedCounts(previousPath, candidatePath, subnetPath, prevProv, candProv, reviewedSHA string, stdout io.Writer) error {
	digest, err := CoreBlockFeedReviewDigest(candidatePath, subnetPath)
	if err != nil {
		return fmt.Errorf("unable to digest Core block inputs: %w", err)
	}
	return validateBlockFeedCounts(previousPath, candidatePath, []string{"antifilter-subnet.lst"}, prevProv, candProv, reviewedSHA, stdout, func() (string, error) {
		return digest, nil
	})
}

func validateBlockFeedCounts(previousPath, candidatePath string, required []string, prevProv, candProv, reviewedSHA string, stdout io.Writer, reviewDigest func() (string, error)) error {
	prev, err := readBlockFeedStats(previousPath, required)
	if err != nil {
		return fmt.Errorf("blocked-feed comparison: %w", err)
	}
	cand, err := readBlockFeedStats(candidatePath, required)
	if err != nil {
		return fmt.Errorf("blocked-feed comparison: %w", err)
	}
	var results []BlockFeedComparison
	var unusual []string
	for _, name := range required {
		oldC, newC := prev[name], cand[name]
		if len(required) == 1 && newC.Approved == 0 {
			return errors.New("Core subnet feed has no approved prefixes")
		}
		verdict := "ok"
		switch {
		case newC.Status == blockFeedFallback:
			verdict = "resolver-fallback-v38"
		case oldC.Status == blockFeedFallback || oldC.Approved == 0:
			verdict = "no-usable-prior-count"
		default:
			delta := newC.Approved - oldC.Approved
			if delta < 0 {
				delta = -delta
			}
			if 2*delta > oldC.Approved {
				verdict = "abrupt-count-change"
				unusual = append(unusual, name)
			}
		}
		row := BlockFeedComparison{
			Source:    name,
			Previous:  oldC.Approved,
			Candidate: newC.Approved,
			Delta:     newC.Approved - oldC.Approved,
			Verdict:   verdict,
		}
		results = append(results, row)
		if stdout != nil {
			b, _ := json.Marshal(row)
			_, _ = stdout.Write(append(b, '\n'))
		}
	}
	if prevProv != "" && candProv != "" {
		oldH, e1 := readBlockFeedHashes(prevProv, required)
		newH, e2 := readBlockFeedHashes(candProv, required)
		if e1 != nil || e2 != nil {
			if stdout != nil {
				_, _ = io.WriteString(stdout, "::warning::Feed content comparison unavailable (missing or invalid provenance)\n")
			}
		} else {
			for _, row := range results {
				o, n := oldH[row.Source], newH[row.Source]
				content := "changed-since-previous-release"
				if o == "" || n == "" || row.Verdict == "resolver-fallback-v38" || row.Verdict == "no-usable-prior-count" {
					content = "no-live-baseline"
				} else if o == n {
					content = "unchanged-since-previous-release"
				}
				if stdout != nil {
					b, _ := json.Marshal(map[string]string{"content": content, "source": row.Source})
					_, _ = stdout.Write(append(b, '\n'))
				}
			}
			if stdout != nil {
				_, _ = io.WriteString(stdout, "Content equality is advisory only and does not determine upstream freshness.\n")
			}
		}
	}
	if len(unusual) > 0 {
		sha, err := reviewDigest()
		if err != nil {
			return fmt.Errorf("unable to digest review inputs: %w", err)
		}
		if reviewedSHA != sha {
			return fmt.Errorf("approved prefix count changed by more than 50%% since the previous release: %s. Review candidate input SHA-256 %s",
				strings.Join(unusual, ", "), sha)
		}
		if stdout != nil {
			_, _ = fmt.Fprintf(stdout, "Reviewed block-feed input SHA-256 accepted: %s\n", sha)
		}
	}
	return nil
}
