package gate

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

var (
	prioASNTokenRe = regexp.MustCompile(`\bAS([0-9]+)\b`)
	prioASNLineRe  = regexp.MustCompile(`^AS[1-9][0-9]*$`)
	prioSelSHARe   = regexp.MustCompile(`(?m)^# selected_origin_input_sha256=([0-9a-f]{64})$`)
)

// PriorityLossOptions configures RunPriorityLoss.
type PriorityLossOptions struct {
	CandidateDAT       string
	PreviousOrigins    string
	CandidateOrigins   string
	PreviousRIR        string
	CandidateRIR       string
	PriorityASNs       string
	Manifest           string
	CompanyPrefixes    string
	ReviewedSHA256     string
	AutoCoveredASNLoss bool
	ReportOnly         bool
}

func shaFileHex(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

func readPriorityASNs(path string) (map[uint32]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !prioASNLineRe.MatchString(line) {
			return nil, fmt.Errorf("invalid or duplicate priority ASN: %s", line)
		}
		v, err := strconv.ParseUint(line[2:], 10, 32)
		if err != nil || v == 0 || out[uint32(v)] {
			return nil, fmt.Errorf("invalid or duplicate priority ASN: %s", line)
		}
		out[uint32(v)] = true
	}
	if len(out) == 0 {
		return nil, errors.New("empty priority ASN list")
	}
	return out, nil
}

func readPriorityOrigins(path string, asns map[uint32]bool) (map[string]ipset.Space, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lists := make(map[string][]netip.Prefix, len(asns))
	for a := range asns {
		lists[fmt.Sprintf("AS%d", a)] = nil
	}
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pfxStr, labels, ok := strings.Cut(line, "#")
		if !ok {
			return nil, fmt.Errorf("%s:%d: missing origin labels", path, i+1)
		}
		var matched []uint32
		for _, m := range prioASNTokenRe.FindAllStringSubmatch(labels, -1) {
			v, _ := strconv.ParseUint(m[1], 10, 32)
			if asns[uint32(v)] {
				matched = append(matched, uint32(v))
			}
		}
		if len(matched) == 0 {
			continue
		}
		p, perr := netip.ParsePrefix(strings.TrimSpace(pfxStr))
		if perr != nil || p != p.Masked() {
			return nil, fmt.Errorf("%s:%d: invalid prefix %q", path, i+1, strings.TrimSpace(pfxStr))
		}
		for _, a := range matched {
			k := fmt.Sprintf("AS%d", a)
			lists[k] = append(lists[k], p)
		}
	}
	out := make(map[string]ipset.Space, len(lists))
	for k, l := range lists {
		sp, err := ipset.FromPrefixes(l)
		if err != nil {
			return nil, err
		}
		out[k] = sp
	}
	return out, nil
}

func readPriorityRegions(path string) (map[string]ipset.Space, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, h := range header {
		idx[h] = i
	}
	for _, req := range []string{"country", "prefix", "registry", "status"} {
		if _, ok := idx[req]; !ok {
			return nil, fmt.Errorf("invalid RIR inventory schema: %s", path)
		}
	}
	lists := map[string][]netip.Prefix{"RU": nil, "BY": nil, "KZ": nil}
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
		c := row[idx["country"]]
		if _, ok := lists[c]; !ok {
			return nil, fmt.Errorf("invalid RIR inventory row in %s", path)
		}
		p, perr := netip.ParsePrefix(row[idx["prefix"]])
		if perr != nil || p != p.Masked() {
			return nil, fmt.Errorf("invalid RIR prefix in %s: %q", path, row[idx["prefix"]])
		}
		lists[c] = append(lists[c], p)
	}
	out := make(map[string]ipset.Space, 3)
	for k, l := range lists {
		sp, err := ipset.FromPrefixes(l)
		if err != nil {
			return nil, err
		}
		out[k] = sp
	}
	return out, nil
}

// RunPriorityLoss compares priority ASN origins and regional inventories against the prior release.
func RunPriorityLoss(opts PriorityLossOptions, stdout io.Writer) error {
	manRaw, err := os.ReadFile(opts.Manifest)
	if err != nil {
		return err
	}
	var man struct {
		OutputSHA256 string            `json:"output_sha256"`
		InputSHA256  map[string]string `json:"input_sha256"`
	}
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return err
	}
	datSHA, err := shaFileHex(opts.CandidateDAT)
	if err != nil {
		return err
	}
	rirSHA, err := shaFileHex(opts.CandidateRIR)
	if err != nil {
		return err
	}
	compSHA, err := shaFileHex(opts.CompanyPrefixes)
	if err != nil {
		return err
	}
	if man.OutputSHA256 != datSHA || man.InputSHA256["regional_rir_inventory"] != rirSHA || man.InputSHA256["corporate_company_asn_origin_prefixes"] != compSHA {
		return errors.New("priority inputs are not bound to candidate manifest")
	}
	compRaw, err := os.ReadFile(opts.CompanyPrefixes)
	if err != nil {
		return err
	}
	origSHA, err := shaFileHex(opts.CandidateOrigins)
	if err != nil {
		return err
	}
	matches := prioSelSHARe.FindAllStringSubmatch(string(compRaw), -1)
	if len(matches) != 1 || matches[0][1] != origSHA {
		return errors.New("selected ASN input does not match the bound company input")
	}

	asns, err := readPriorityASNs(opts.PriorityASNs)
	if err != nil {
		return err
	}
	oldOrig, err := readPriorityOrigins(opts.PreviousOrigins, asns)
	if err != nil {
		return err
	}
	newOrig, err := readPriorityOrigins(opts.CandidateOrigins, asns)
	if err != nil {
		return err
	}
	oldReg, err := readPriorityRegions(opts.PreviousRIR)
	if err != nil {
		return err
	}
	newReg, err := readPriorityRegions(opts.CandidateRIR)
	if err != nil {
		return err
	}
	oldAll := make(map[string]ipset.Space, len(oldOrig)+len(oldReg))
	newAll := make(map[string]ipset.Space, len(newOrig)+len(newReg))
	for k, v := range oldOrig {
		oldAll[k] = v
	}
	for k, v := range oldReg {
		oldAll[k] = v
	}
	for k, v := range newOrig {
		newAll[k] = v
	}
	for k, v := range newReg {
		newAll[k] = v
	}
	keys := make([]string, 0, len(oldAll))
	for k := range oldAll {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var rows []map[string]any
	for _, k := range keys {
		prev := oldAll[k]
		cand, ok := newAll[k]
		if !ok {
			return fmt.Errorf("candidate missing %s", k)
		}
		// IPv4
		b4, a4 := countV4(prev), countV4(cand)
		r4 := diffSizeV4(prev, cand)
		rev4 := b4 > 0 && r4*10 > b4
		st4 := "ok"
		if b4 == 0 {
			st4 = "no-baseline"
		} else if rev4 {
			st4 = "review"
		}
		rows = append(rows, map[string]any{
			"group": k, "family": 4, "before": strconv.FormatUint(b4, 10), "after": strconv.FormatUint(a4, 10),
			"removed": strconv.FormatUint(r4, 10), "status": st4, "needs_review": rev4,
		})
		// IPv6
		b6, a6 := bigCountV6(prev), bigCountV6(cand)
		r6 := diffSizeV6(prev, cand)
		rev6 := b6.Sign() > 0 && new(big.Int).Mul(r6, big.NewInt(10)).Cmp(b6) > 0
		st6 := "ok"
		if b6.Sign() == 0 {
			st6 = "no-baseline"
		} else if rev6 {
			st6 = "review"
		}
		rows = append(rows, map[string]any{
			"group": k, "family": 6, "before": b6.String(), "after": a6.String(),
			"removed": r6.String(), "status": st6, "needs_review": rev6,
		})
		if prev.IsEmpty() {
			rows = append(rows, map[string]any{
				"group": k, "family": 0, "needs_review": true,
				"reason": "no baseline data; comparison cannot establish coverage",
			})
		}
	}

	if opts.AutoCoveredASNLoss {
		cats, _, err := ReadStrictDAT(opts.CandidateDAT)
		if err != nil {
			return err
		}
		candRU := cats["RU"]
		for _, row := range rows {
			grp := row["group"].(string)
			fam := row["family"].(int)
			if !row["needs_review"].(bool) || !strings.HasPrefix(grp, "AS") || (fam != 4 && fam != 6) {
				continue
			}
			lost := oldAll[grp].Subtract(newAll[grp])
			if fam == 4 {
				if lost.V4.IsEmpty() {
					continue
				}
				rem := diffSizeV4(lost, candRU)
				row["candidate_ru_uncovered"] = strconv.FormatUint(rem, 10)
				if rem == 0 {
					row["status"] = "auto-covered-in-ru"
					row["needs_review"] = false
				}
			} else {
				if lost.V6.IsEmpty() {
					continue
				}
				rem := diffSizeV6(lost, candRU)
				row["candidate_ru_uncovered"] = rem.String()
				if rem.Sign() == 0 {
					row["status"] = "auto-covered-in-ru"
					row["needs_review"] = false
				}
			}
		}
	}

	report := map[string]any{
		"candidate_sha256": datSHA,
		"threshold":        "removed > 10% of prior address space per family",
		"scope":            "input inventories before DIRECT policy; groups may overlap",
		"rows":             rows,
	}
	if stdout != nil {
		b, _ := json.Marshal(report)
		_, _ = stdout.Write(append(b, '\n'))
	}
	needsReview := false
	for _, r := range rows {
		if r["needs_review"].(bool) {
			needsReview = true
			break
		}
	}
	if needsReview && opts.ReviewedSHA256 != datSHA && !opts.ReportOnly {
		return errors.New("priority input coverage loss or missing baseline requires exact candidate SHA review")
	}
	return nil
}
