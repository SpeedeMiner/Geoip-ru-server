package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

var (
	gtEntryIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	gtUTCRe      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$`)
	gtPriorityRe = regexp.MustCompile(`^(?:0|[1-9]\d{0,5})$`)

	gtHeader = []string{
		"entry_id", "target_cidr", "af", "stratum", "expected_route", "scope",
		"entity_name", "provenance_source", "verified_at", "rationale",
	}
	gtStrataOrder = []string{
		"RU_CORE_SERVICES",
		"RU_REGIONAL_AND_LOCAL_CLOUD",
		"FOREIGN_AND_GLOBAL_SERVICES",
		"GLOBAL_CDN_HARD_EXCLUDED",
		"PRIVATE_AND_SPECIAL",
		"DISPUTED_OBSERVE_ONLY",
	}
	gtStrata = map[string]string{
		"RU_CORE_SERVICES":            "DIRECT",
		"RU_REGIONAL_AND_LOCAL_CLOUD": "DIRECT",
		"FOREIGN_AND_GLOBAL_SERVICES": "PROXY",
		"GLOBAL_CDN_HARD_EXCLUDED":    "PROXY",
		"PRIVATE_AND_SPECIAL":         "PRIVATE",
		"DISPUTED_OBSERVE_ONLY":       "OBSERVE",
	}
	gtFamiliesOrder = []string{"ipv4", "ipv6"}
)

// ErrGroundTruthGateFailed is returned when --fail-on-regression triggers NO_GO.
var ErrGroundTruthGateFailed = errors.New("ground truth regression gate failed (NO_GO)")

// GroundTruthPanelEntry represents one validated sentinel entry.
type GroundTruthPanelEntry struct {
	EntryID          string
	TargetCIDR       string
	AF               string
	Stratum          string
	ExpectedRoute    string
	Scope            string
	EntityName       string
	ProvenanceSource string
	VerifiedAt       string
	Rationale        string
	Priority         int
	Prefix           netip.Prefix
	EffectiveSpace   ipset.Space
}

// GroundTruthRate represents a numerator/denominator/value metric.
type GroundTruthRate struct {
	Numerator   int      `json:"numerator"`
	Denominator int      `json:"denominator"`
	Value       *float64 `json:"value"`
}

// GroundTruthMetrics holds confusion and safety metrics for a group.
type GroundTruthMetrics struct {
	TP                     int             `json:"TP"`
	FP                     int             `json:"FP"`
	FN                     int             `json:"FN"`
	TN                     int             `json:"TN"`
	Entries                int             `json:"entries"`
	Labeled                int             `json:"labeled"`
	SampleSize             int             `json:"sample_size"`
	Unknown                int             `json:"unknown"`
	MetricsComplete        bool            `json:"metrics_complete"`
	FalseProxy             int             `json:"false_proxy"`
	FalseDirect            int             `json:"false_direct"`
	Precision              GroundTruthRate `json:"precision"`
	Recall                 GroundTruthRate `json:"recall"`
	PrecisionLowerBound    GroundTruthRate `json:"precision_lower_bound"`
	RecallLowerBound       GroundTruthRate `json:"recall_lower_bound"`
	F1                     GroundTruthRate `json:"f1"`
	FalseDirectRate        GroundTruthRate `json:"false_direct_rate"`
	FalseProxyRate         GroundTruthRate `json:"false_proxy_rate"`
	FalseDirectAmongDirect GroundTruthRate `json:"false_direct_among_direct"`
	PrivateLeak            int             `json:"private_leak"`
	PrivateMissing         int             `json:"private_missing"`
	Observe                map[string]int  `json:"observe"`
}

// QualityMetricsDelta compares baseline vs candidate Ground Truth metrics while
// ensuring unavailable observations (UNKNOWN) or sample shrinkage never look like an improvement.
type QualityMetricsDelta struct {
	SampleSizeBefore    int      `json:"sample_size_before"`
	SampleSizeAfter     int      `json:"sample_size_after"`
	SampleSizeDelta     int      `json:"sample_size_delta"`
	UnknownBefore       int      `json:"unknown_before"`
	UnknownAfter        int      `json:"unknown_after"`
	UnknownDelta        int      `json:"unknown_delta"`
	PrecisionDelta      *float64 `json:"precision_delta"`
	RecallDelta         *float64 `json:"recall_delta"`
	PrecisionLBDelta    *float64 `json:"precision_lower_bound_delta"`
	RecallLBDelta       *float64 `json:"recall_lower_bound_delta"`
	SourceFailureMasked bool     `json:"source_failure_masked"`
	Improved            bool     `json:"improved"`
}

// CompareQualityMetrics compares before and after metrics conservatively.
func CompareQualityMetrics(before, after GroundTruthMetrics) QualityMetricsDelta {
	diffOpt := func(b, a *float64) *float64 {
		if b == nil || a == nil {
			return nil
		}
		d := *a - *b
		return &d
	}
	masked := after.Unknown > before.Unknown || after.SampleSize < before.SampleSize
	precDelta := diffOpt(before.Precision.Value, after.Precision.Value)
	recDelta := diffOpt(before.Recall.Value, after.Recall.Value)
	precLBDelta := diffOpt(before.PrecisionLowerBound.Value, after.PrecisionLowerBound.Value)
	recLBDelta := diffOpt(before.RecallLowerBound.Value, after.RecallLowerBound.Value)
	improved := false
	if !masked {
		pUp := precDelta != nil && *precDelta > 0
		rUp := recDelta != nil && *recDelta > 0
		pNoDrop := precDelta == nil || *precDelta >= 0
		rNoDrop := recDelta == nil || *recDelta >= 0
		improved = (pUp || rUp) && pNoDrop && rNoDrop
	}
	return QualityMetricsDelta{
		SampleSizeBefore:    before.SampleSize,
		SampleSizeAfter:     after.SampleSize,
		SampleSizeDelta:     after.SampleSize - before.SampleSize,
		UnknownBefore:       before.Unknown,
		UnknownAfter:        after.Unknown,
		UnknownDelta:        after.Unknown - before.Unknown,
		PrecisionDelta:      precDelta,
		RecallDelta:         recDelta,
		PrecisionLBDelta:    precLBDelta,
		RecallLBDelta:       recLBDelta,
		SourceFailureMasked: masked,
		Improved:            improved,
	}
}

// GroundTruthEntryResult is the per-sentinel evaluation row.
type GroundTruthEntryResult struct {
	EntryID          string `json:"entry_id"`
	TargetCIDR       string `json:"target_cidr"`
	AF               string `json:"af"`
	Stratum          string `json:"stratum"`
	ExpectedRoute    string `json:"expected_route"`
	TotalAddresses   string `json:"total_addresses"`
	DirectAddresses  string `json:"direct_addresses"`
	PrivateAddresses string `json:"private_addresses"`
	DirectState      string `json:"direct_state"`
	Result           string `json:"result"`
}

// GroundTruthEval is the evaluation block for candidate or baseline.
type GroundTruthEval struct {
	Overall          GroundTruthMetrics                       `json:"overall"`
	ByAF             map[string]GroundTruthMetrics            `json:"by_af"`
	ByStratum        map[string]GroundTruthMetrics            `json:"by_stratum"`
	ByStratumAF      map[string]map[string]GroundTruthMetrics `json:"by_stratum_af"`
	RUPrivateOverlap map[string]string                        `json:"ru_private_overlap"`
	Entries          []GroundTruthEntryResult                 `json:"entries"`
	InputSHA256      map[string]*string                       `json:"input_sha256,omitempty"`
}

// GroundTruthChange records a paired baseline-vs-candidate delta on one sentinel.
type GroundTruthChange struct {
	EntryID          string `json:"entry_id"`
	Stratum          string `json:"stratum"`
	AF               string `json:"af"`
	ChangedAddresses string `json:"changed_addresses"`
}

// GroundTruthReport is the top-level F-048 JSON report.
type GroundTruthReport struct {
	SchemaVersion int                            `json:"schema_version"`
	PanelSHA256   string                         `json:"panel_sha256"`
	PanelEntries  int                            `json:"panel_entries"`
	Method        string                         `json:"method"`
	Candidate     *GroundTruthEval               `json:"candidate,omitempty"`
	Baseline      *GroundTruthEval               `json:"baseline,omitempty"`
	Comparison    map[string][]GroundTruthChange `json:"comparison,omitempty"`
	Gate          string                         `json:"gate,omitempty"`
}

// GroundTruthOptions configures RunGroundTruth.
type GroundTruthOptions struct {
	Panel            string
	ValidatePanel    bool
	Candidate        string
	CandidatePrivate string
	Baseline         string
	BaselinePrivate  string
	FailOnRegression bool
	JSONOut          string
	MDOut            string
}

func parseStrictCIDR(value string) (netip.Prefix, error) {
	if !strings.Contains(value, "/") || strings.Contains(value, "%") {
		return netip.Prefix{}, fmt.Errorf("expected an explicit CIDR: %q", value)
	}
	if value != strings.ToLower(value) {
		return netip.Prefix{}, fmt.Errorf("uppercase CIDR not allowed: %q", value)
	}
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", value, err)
	}
	if p != p.Masked() || p.String() != value {
		return netip.Prefix{}, fmt.Errorf("non-canonical CIDR %q", value)
	}
	return p, nil
}

func prefixOverlaps(a, b netip.Prefix) bool {
	if a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Overlaps(b)
}

func prefixSubnetOf(child, parent netip.Prefix) bool {
	if child.Addr().Is4() != parent.Addr().Is4() {
		return false
	}
	return child.Bits() >= parent.Bits() && parent.Contains(child.Addr())
}

// ReadGroundTruthPanel reads and validates the F-048 ground truth sentinel panel TSV.
func ReadGroundTruthPanel(path string) ([]GroundTruthPanelEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	r.LazyQuotes = false
	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read panel TSV: %w", err)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("invalid panel header")
	}
	hdr := records[0]
	hasPriority := false
	if len(hdr) == len(gtHeader)+1 && hdr[len(gtHeader)] == "priority" {
		hasPriority = true
	} else if len(hdr) != len(gtHeader) {
		return nil, fmt.Errorf("invalid panel header")
	}
	for i, col := range gtHeader {
		if hdr[i] != col {
			return nil, fmt.Errorf("invalid panel header")
		}
	}

	ids := make(map[string]bool)
	entries := make([]GroundTruthPanelEntry, 0, len(records)-1)
	for idx, rec := range records[1:] {
		lineNum := idx + 2
		if len(rec) != len(hdr) {
			return nil, fmt.Errorf("missing or malformed field at line %d", lineNum)
		}
		for _, v := range rec {
			if v == "" || v != strings.TrimSpace(v) {
				return nil, fmt.Errorf("missing or malformed field at line %d", lineNum)
			}
		}
		eid := rec[0]
		if !gtEntryIDRe.MatchString(eid) || eid != strings.ToLower(eid) || ids[eid] {
			return nil, fmt.Errorf("duplicate, uppercase, or invalid entry_id: %s", eid)
		}
		ids[eid] = true
		p, err := parseStrictCIDR(rec[1])
		if err != nil {
			return nil, fmt.Errorf("invalid target_cidr for %s: %w", eid, err)
		}
		af := rec[2]
		if (af == "ipv4" && !p.Addr().Is4()) || (af == "ipv6" && !p.Addr().Is6()) || (af != "ipv4" && af != "ipv6") {
			return nil, fmt.Errorf("AF mismatch: %s", eid)
		}
		stratum := rec[3]
		expectedRoute := rec[4]
		if gtStrata[stratum] != expectedRoute {
			return nil, fmt.Errorf("invalid stratum/route: %s", eid)
		}
		maxBits := 32
		if p.Addr().Is6() {
			maxBits = 128
		}
		wantScope := "PREFIX"
		if p.Bits() == maxBits {
			wantScope = "HOST"
		}
		if rec[5] != wantScope {
			return nil, fmt.Errorf("invalid scope: %s", eid)
		}
		stamp := rec[8]
		if !gtUTCRe.MatchString(stamp) {
			return nil, fmt.Errorf("invalid UTC verified_at: %s", eid)
		}
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			return nil, fmt.Errorf("invalid UTC verified_at: %s", eid)
		}
		prioStr := "0"
		if hasPriority {
			prioStr = rec[10]
		}
		if !gtPriorityRe.MatchString(prioStr) {
			return nil, fmt.Errorf("invalid priority: %s", eid)
		}
		prio, _ := strconv.Atoi(prioStr)
		entries = append(entries, GroundTruthPanelEntry{
			EntryID:          eid,
			TargetCIDR:       rec[1],
			AF:               af,
			Stratum:          stratum,
			ExpectedRoute:    expectedRoute,
			Scope:            rec[5],
			EntityName:       rec[6],
			ProvenanceSource: rec[7],
			VerifiedAt:       stamp,
			Rationale:        rec[9],
			Priority:         prio,
			Prefix:           p,
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("empty panel")
	}
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			a, b := entries[i], entries[j]
			if !prefixOverlaps(a.Prefix, b.Prefix) {
				continue
			}
			parent, child := a, b
			if !prefixSubnetOf(b.Prefix, a.Prefix) {
				parent, child = b, a
			}
			if a.Prefix == b.Prefix || child.Priority <= parent.Priority {
				return nil, fmt.Errorf("overlap without explicit higher child priority: %s, %s", a.EntryID, b.EntryID)
			}
		}
	}
	for i := range entries {
		p := entries[i].Prefix
		base, err := ipset.FromPrefixes([]netip.Prefix{p})
		if err != nil {
			return nil, err
		}
		var cuts []netip.Prefix
		for j := range entries {
			q := entries[j].Prefix
			if q != p && prefixSubnetOf(q, p) {
				cuts = append(cuts, q)
			}
		}
		if len(cuts) > 0 {
			cutSpace, err := ipset.FromPrefixes(cuts)
			if err != nil {
				return nil, err
			}
			base = base.Subtract(cutSpace)
		}
		if base.IsEmpty() {
			return nil, fmt.Errorf("empty effective scope: %s", entries[i].EntryID)
		}
		entries[i].EffectiveSpace = base
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].EntryID < entries[j].EntryID
	})
	return entries, nil
}

// ReadCIDRList reads strict CIDRs from .srs, version-1 .json, or .txt/.cidr/.list.
func ReadCIDRList(path string) ([]netip.Prefix, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".srs" {
		tool, err := exec.LookPath("sing-box")
		if err != nil {
			return nil, fmt.Errorf("sing-box unavailable; supply a decompiled version-1 JSON export")
		}
		tmpDir, err := os.MkdirTemp("", "gt-srs-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmpDir)
		out := filepath.Join(tmpDir, "rules.json")
		absPath, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(tool, "rule-set", "decompile", "--output", out, absPath)
		if msg, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("sing-box decompile failed: %v (%s)", err, strings.TrimSpace(string(msg)))
		}
		return ReadCIDRList(out)
	}
	if ext == ".json" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("expected version-1 pure IP rule-set JSON: %w", err)
		}
		if len(doc) != 2 || doc["version"] == nil || doc["rules"] == nil {
			return nil, fmt.Errorf("expected version-1 pure IP rule-set JSON")
		}
		var ver any
		if err := json.Unmarshal(doc["version"], &ver); err != nil {
			return nil, fmt.Errorf("expected version-1 pure IP rule-set JSON")
		}
		verNum, ok := ver.(float64)
		if !ok || verNum != 1 || strings.Contains(string(doc["version"]), ".") {
			return nil, fmt.Errorf("expected version-1 pure IP rule-set JSON")
		}
		var rules []map[string]json.RawMessage
		if err := json.Unmarshal(doc["rules"], &rules); err != nil || len(rules) != 1 || len(rules[0]) != 1 || rules[0]["ip_cidr"] == nil {
			return nil, fmt.Errorf("expected single ip_cidr rule")
		}
		var cidrs []string
		if err := json.Unmarshal(rules[0]["ip_cidr"], &cidrs); err != nil {
			return nil, fmt.Errorf("expected single ip_cidr rule")
		}
		out := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			p, err := parseStrictCIDR(c)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, nil
	}
	if ext != ".txt" && ext != ".cidr" && ext != ".list" {
		return nil, fmt.Errorf("unsupported input; use DAT, SRS, decompiled JSON or CIDR text")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		p, err := parseStrictCIDR(trimmed)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// LoadGroundTruthCandidate loads RU and PRIVATE spaces from a DAT or pair of lists.
func LoadGroundTruthCandidate(path, privatePath string) (map[string]ipset.Space, error) {
	if strings.EqualFold(filepath.Ext(path), ".dat") {
		if privatePath != "" {
			return nil, fmt.Errorf("DAT contains PRIVATE; do not supply a second source")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		cats, err := emit.DecodeDAT(raw)
		if err != nil {
			return nil, err
		}
		if len(cats) != 2 {
			return nil, fmt.Errorf("expected exactly RU and PRIVATE DAT categories")
		}
		if _, ok := cats["RU"]; !ok {
			return nil, fmt.Errorf("expected exactly RU and PRIVATE DAT categories")
		}
		if _, ok := cats["PRIVATE"]; !ok {
			return nil, fmt.Errorf("expected exactly RU and PRIVATE DAT categories")
		}
		return cats, nil
	}
	if privatePath == "" {
		return nil, fmt.Errorf("explicit companion PRIVATE list or rule-set required")
	}
	ruList, err := ReadCIDRList(path)
	if err != nil {
		return nil, err
	}
	privList, err := ReadCIDRList(privatePath)
	if err != nil {
		return nil, err
	}
	ruSpace, err := ipset.FromPrefixes(ruList)
	if err != nil {
		return nil, err
	}
	privSpace, err := ipset.FromPrefixes(privList)
	if err != nil {
		return nil, err
	}
	return map[string]ipset.Space{"RU": ruSpace, "PRIVATE": privSpace}, nil
}

func spaceCountForAF(s ipset.Space, af string) string {
	if af == "ipv4" {
		return s.V4.Count()
	}
	return s.V6.Count()
}

func spaceIsEmptyForAF(s ipset.Space, af string) bool {
	if af == "ipv4" {
		return s.V4.IsEmpty()
	}
	return s.V6.IsEmpty()
}

func gtRate(num, den int) GroundTruthRate {
	if den == 0 {
		return GroundTruthRate{Numerator: 0, Denominator: 0, Value: nil}
	}
	v := float64(num) / float64(den)
	return GroundTruthRate{Numerator: num, Denominator: den, Value: &v}
}

func computeGTMetrics(rows []GroundTruthEntryResult) GroundTruthMetrics {
	var tp, fp, fn, tn, unknown, privLeak, privMissing int
	obs := map[string]int{"NONE": 0, "PARTIAL": 0, "FULL": 0}
	for _, r := range rows {
		switch r.Result {
		case "TP":
			tp++
		case "FP":
			fp++
		case "FN":
			fn++
		case "TN":
			tn++
		case "UNKNOWN":
			unknown++
		case "PRIVATE_LEAK":
			privLeak++
		case "OBSERVE":
			obs[r.DirectState]++
		}
		if r.ExpectedRoute == "PRIVATE" && r.Result != "UNKNOWN" && r.PrivateAddresses != r.TotalAddresses {
			privMissing++
		}
	}
	labeled := tp + fp + fn + tn
	return GroundTruthMetrics{
		TP:                     tp,
		FP:                     fp,
		FN:                     fn,
		TN:                     tn,
		Entries:                len(rows),
		Labeled:                labeled,
		SampleSize:             labeled,
		Unknown:                unknown,
		MetricsComplete:        unknown == 0,
		FalseProxy:             fn,
		FalseDirect:            fp,
		Precision:              gtRate(tp, tp+fp),
		Recall:                 gtRate(tp, tp+fn),
		PrecisionLowerBound:    gtRate(tp, tp+fp+unknown),
		RecallLowerBound:       gtRate(tp, tp+fn+unknown),
		F1:                     gtRate(2*tp, 2*tp+fp+fn),
		FalseDirectRate:        gtRate(fp, fp+tn),
		FalseProxyRate:         gtRate(fn, fn+tp),
		FalseDirectAmongDirect: gtRate(fp, tp+fp),
		PrivateLeak:            privLeak,
		PrivateMissing:         privMissing,
		Observe:                obs,
	}
}

// EvaluateGroundTruth evaluates a candidate against the validated panel.
func EvaluateGroundTruth(panel []GroundTruthPanelEntry, candidate map[string]ipset.Space) *GroundTruthEval {
	return EvaluateGroundTruthWithAvailability(panel, candidate, nil)
}

// EvaluateGroundTruthWithAvailability evaluates a candidate against the validated panel,
// marking any entry in unavailableEntryIDs as UNKNOWN so outages never count as TP or TN.
func EvaluateGroundTruthWithAvailability(panel []GroundTruthPanelEntry, candidate map[string]ipset.Space, unavailableEntryIDs map[string]bool) *GroundTruthEval {
	ruSpace := candidate["RU"]
	privSpace := candidate["PRIVATE"]
	rows := make([]GroundTruthEntryResult, 0, len(panel))
	for _, entry := range panel {
		af := entry.AF
		total := spaceCountForAF(entry.EffectiveSpace, af)
		if unavailableEntryIDs[entry.EntryID] {
			rows = append(rows, GroundTruthEntryResult{
				EntryID:          entry.EntryID,
				TargetCIDR:       entry.TargetCIDR,
				AF:               af,
				Stratum:          entry.Stratum,
				ExpectedRoute:    entry.ExpectedRoute,
				TotalAddresses:   total,
				DirectAddresses:  "0",
				PrivateAddresses: "0",
				DirectState:      "UNKNOWN",
				Result:           "UNKNOWN",
			})
			continue
		}
		ruHit := entry.EffectiveSpace.Intersect(ruSpace)
		privHit := entry.EffectiveSpace.Intersect(privSpace)
		d := spaceCountForAF(ruHit, af)
		p := spaceCountForAF(privHit, af)
		directState := "PARTIAL"
		if d == "0" {
			directState = "NONE"
		} else if d == total {
			directState = "FULL"
		}
		var res string
		switch entry.ExpectedRoute {
		case "DIRECT":
			if d == total {
				res = "TP"
			} else {
				res = "FN"
			}
		case "PROXY":
			if d != "0" {
				res = "FP"
			} else {
				res = "TN"
			}
		case "PRIVATE":
			if d != "0" {
				res = "PRIVATE_LEAK"
			} else if p == total {
				res = "PRIVATE_OK"
			} else {
				res = "PRIVATE_MISSING"
			}
		case "OBSERVE":
			res = "OBSERVE"
		}
		rows = append(rows, GroundTruthEntryResult{
			EntryID:          entry.EntryID,
			TargetCIDR:       entry.TargetCIDR,
			AF:               af,
			Stratum:          entry.Stratum,
			ExpectedRoute:    entry.ExpectedRoute,
			TotalAddresses:   total,
			DirectAddresses:  d,
			PrivateAddresses: p,
			DirectState:      directState,
			Result:           res,
		})
	}
	byAF := make(map[string]GroundTruthMetrics, 2)
	for _, af := range gtFamiliesOrder {
		var sub []GroundTruthEntryResult
		for _, r := range rows {
			if r.AF == af {
				sub = append(sub, r)
			}
		}
		byAF[af] = computeGTMetrics(sub)
	}
	byStratum := make(map[string]GroundTruthMetrics, len(gtStrataOrder))
	byStratumAF := make(map[string]map[string]GroundTruthMetrics, len(gtStrataOrder))
	for _, s := range gtStrataOrder {
		var subS []GroundTruthEntryResult
		byStratumAF[s] = make(map[string]GroundTruthMetrics, 2)
		for _, r := range rows {
			if r.Stratum == s {
				subS = append(subS, r)
			}
		}
		byStratum[s] = computeGTMetrics(subS)
		for _, af := range gtFamiliesOrder {
			var subSA []GroundTruthEntryResult
			for _, r := range subS {
				if r.AF == af {
					subSA = append(subSA, r)
				}
			}
			byStratumAF[s][af] = computeGTMetrics(subSA)
		}
	}
	ov := ruSpace.Intersect(privSpace)
	return &GroundTruthEval{
		Overall:     computeGTMetrics(rows),
		ByAF:        byAF,
		ByStratum:   byStratum,
		ByStratumAF: byStratumAF,
		RUPrivateOverlap: map[string]string{
			"ipv4": ov.V4.Count(),
			"ipv6": ov.V6.Count(),
		},
		Entries: rows,
	}
}

// CompareGroundTruth computes paired baseline-vs-candidate sentinel changes.
func CompareGroundTruth(panel []GroundTruthPanelEntry, baseline, candidate map[string]ipset.Space) map[string][]GroundTruthChange {
	changes := map[string][]GroundTruthChange{
		"new_false_proxy":       {},
		"new_false_direct":      {},
		"new_private_leak":      {},
		"fixed_false_proxy":     {},
		"fixed_false_direct":    {},
		"new_private_missing":   {},
		"fixed_private_missing": {},
	}
	for _, row := range panel {
		af := row.AF
		oldRU := row.EffectiveSpace.Intersect(baseline["RU"])
		newRU := row.EffectiveSpace.Intersect(candidate["RU"])
		added := newRU.Subtract(oldRU)
		removed := oldRU.Subtract(newRU)

		record := func(kind string, changed ipset.Space) {
			if !spaceIsEmptyForAF(changed, af) {
				changes[kind] = append(changes[kind], GroundTruthChange{
					EntryID:          row.EntryID,
					Stratum:          row.Stratum,
					AF:               af,
					ChangedAddresses: spaceCountForAF(changed, af),
				})
			}
		}
		switch row.ExpectedRoute {
		case "DIRECT":
			record("new_false_proxy", removed)
			record("fixed_false_proxy", added)
		case "PROXY":
			record("new_false_direct", added)
			record("fixed_false_direct", removed)
		case "PRIVATE":
			record("new_private_leak", added)
			beforeP := row.EffectiveSpace.Intersect(baseline["PRIVATE"])
			afterP := row.EffectiveSpace.Intersect(candidate["PRIVATE"])
			record("new_private_missing", beforeP.Subtract(afterP))
			record("fixed_private_missing", afterP.Subtract(beforeP))
		}
	}
	return changes
}

// RenderGroundTruthMarkdown renders the human-readable F-048 markdown report.
func RenderGroundTruthMarkdown(report *GroundTruthReport) string {
	var lines []string
	lines = append(lines,
		"# v42 ground truth — IP-only policy sentinels", "",
		fmt.Sprintf("Panel SHA-256: %s", report.PanelSHA256), "",
		"Unweighted descriptive sample, not national or end-to-end client accuracy.",
		"Precision and Recall are always paired with sample_size and UNKNOWN; unavailable observations never improve metrics.",
		"Rates with zero denominator are N/A; OBSERVE, PRIVATE, and UNKNOWN are excluded from confusion.", "",
	)
	display := func(r GroundTruthRate) string {
		if r.Denominator == 0 || r.Value == nil {
			return "N/A (0/0)"
		}
		return fmt.Sprintf("%d/%d (%.2f%%)", r.Numerator, r.Denominator, *r.Value*100)
	}
	for _, item := range []struct {
		name string
		data *GroundTruthEval
	}{
		{"baseline", report.Baseline},
		{"candidate", report.Candidate},
	} {
		if item.data == nil {
			continue
		}
		data := item.data
		lines = append(lines,
			fmt.Sprintf("## %s", item.name), "",
			"| Group | N | Sample | UNKNOWN | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR | PRIVATE leak/missing | OBSERVE none/partial/full |",
			"|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|---|---|---|---|",
		)
		type groupRow struct {
			name string
			m    GroundTruthMetrics
		}
		groups := []groupRow{{name: "overall", m: data.Overall}}
		for _, af := range gtFamiliesOrder {
			groups = append(groups, groupRow{name: af, m: data.ByAF[af]})
		}
		for _, s := range gtStrataOrder {
			groups = append(groups, groupRow{name: s, m: data.ByStratum[s]})
		}
		for _, s := range gtStrataOrder {
			for _, af := range gtFamiliesOrder {
				groups = append(groups, groupRow{name: s + "/" + af, m: data.ByStratumAF[s][af]})
			}
		}
		for _, g := range groups {
			m := g.m
			lines = append(lines, fmt.Sprintf("| %s | %d | %d | %d | %d | %d | %d | %d | %s | %s | %s | %s | %s | %d/%d | %d/%d/%d |",
				g.name, m.Entries, m.SampleSize, m.Unknown, m.TP, m.FP, m.FN, m.TN,
				display(m.Precision), display(m.Recall), display(m.F1),
				display(m.FalseDirectRate), display(m.FalseProxyRate),
				m.PrivateLeak, m.PrivateMissing,
				m.Observe["NONE"], m.Observe["PARTIAL"], m.Observe["FULL"],
			))
		}
		ovJSON, _ := json.Marshal(data.RUPrivateOverlap)
		lines = append(lines, "", "RU ∩ PRIVATE (addresses): "+string(ovJSON), "",
			"| Entry | AF | Result | DIRECT / total | PRIVATE |", "|---|---|---|---|---|")
		for _, row := range data.Entries {
			lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s/%s | %s |",
				row.EntryID, row.AF, row.Result, row.DirectAddresses, row.TotalAddresses, row.PrivateAddresses))
		}
		lines = append(lines, "")
	}
	if report.Comparison != nil {
		lines = append(lines, "## Paired changes", "")
		order := []string{"new_false_proxy", "new_false_direct", "new_private_leak", "fixed_false_proxy", "fixed_false_direct", "new_private_missing", "fixed_private_missing"}
		for _, kind := range order {
			rows := report.Comparison[kind]
			lines = append(lines, fmt.Sprintf("- %s: %d", kind, len(rows)))
			for _, row := range rows {
				lines = append(lines, fmt.Sprintf("  - %s (%s, %s): %s addresses", row.EntryID, row.Stratum, row.AF, row.ChangedAddresses))
			}
		}
	}
	if report.Gate != "" {
		lines = append(lines, "", "Gate: "+report.Gate)
	}
	return strings.Join(lines, "\n") + "\n"
}

func writeExclusiveFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// RunGroundTruth executes the F-048 ground truth sentinel audit.
func RunGroundTruth(opts GroundTruthOptions, stdout io.Writer) (*GroundTruthReport, error) {
	if opts.Panel == "" {
		opts.Panel = filepath.Join(".github", "eval", "v42-ground-truth-panel.tsv")
	}
	if opts.Candidate == "" && (!opts.ValidatePanel || opts.Baseline != "" || opts.FailOnRegression || opts.CandidatePrivate != "" || opts.BaselinePrivate != "") {
		return nil, fmt.Errorf("supply --candidate or standalone --validate-panel")
	}
	if (opts.FailOnRegression || opts.BaselinePrivate != "") && opts.Baseline == "" {
		return nil, fmt.Errorf("comparison options require --baseline")
	}
	panel, err := ReadGroundTruthPanel(opts.Panel)
	if err != nil {
		return nil, err
	}
	panelSHA, err := replay.SHA256FileHex(opts.Panel)
	if err != nil {
		return nil, err
	}
	report := &GroundTruthReport{
		SchemaVersion: 1,
		PanelSHA256:   panelSHA,
		PanelEntries:  len(panel),
		Method:        "ip_only_policy_sentinels",
	}
	failed := false
	if opts.Candidate != "" {
		cand, err := LoadGroundTruthCandidate(opts.Candidate, opts.CandidatePrivate)
		if err != nil {
			return nil, err
		}
		candEval := EvaluateGroundTruth(panel, cand)
		ruSHA, err := replay.SHA256FileHex(opts.Candidate)
		if err != nil {
			return nil, err
		}
		var privSHA *string
		if opts.CandidatePrivate != "" {
			s, err := replay.SHA256FileHex(opts.CandidatePrivate)
			if err != nil {
				return nil, err
			}
			privSHA = &s
		}
		candEval.InputSHA256 = map[string]*string{"RU_or_DAT": &ruSHA, "PRIVATE": privSHA}
		report.Candidate = candEval

		if opts.Baseline != "" {
			base, err := LoadGroundTruthCandidate(opts.Baseline, opts.BaselinePrivate)
			if err != nil {
				return nil, err
			}
			baseEval := EvaluateGroundTruth(panel, base)
			baseRUSHA, err := replay.SHA256FileHex(opts.Baseline)
			if err != nil {
				return nil, err
			}
			var basePrivSHA *string
			if opts.BaselinePrivate != "" {
				s, err := replay.SHA256FileHex(opts.BaselinePrivate)
				if err != nil {
					return nil, err
				}
				basePrivSHA = &s
			}
			baseEval.InputSHA256 = map[string]*string{"RU_or_DAT": &baseRUSHA, "PRIVATE": basePrivSHA}
			report.Baseline = baseEval

			changes := CompareGroundTruth(panel, base, cand)
			report.Comparison = changes
			failed = len(changes["new_false_proxy"]) > 0 ||
				len(changes["new_false_direct"]) > 0 ||
				len(changes["new_private_leak"]) > 0 ||
				len(changes["new_private_missing"]) > 0 ||
				candEval.Overall.PrivateLeak > 0 ||
				candEval.RUPrivateOverlap["ipv4"] != "0" ||
				candEval.RUPrivateOverlap["ipv6"] != "0"
			if failed {
				report.Gate = "NO_GO"
			} else {
				report.Gate = "GO"
			}
		}
	}
	outBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	outBytes = append(outBytes, '\n')
	if opts.JSONOut != "" {
		if err := writeExclusiveFile(opts.JSONOut, outBytes); err != nil {
			return nil, err
		}
	}
	if opts.MDOut != "" {
		if err := writeExclusiveFile(opts.MDOut, []byte(RenderGroundTruthMarkdown(report))); err != nil {
			return nil, err
		}
	}
	if opts.JSONOut == "" && opts.MDOut == "" && stdout != nil {
		_, _ = stdout.Write(outBytes)
	}
	if opts.FailOnRegression && failed {
		return report, ErrGroundTruthGateFailed
	}
	return report, nil
}
