package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"google.golang.org/protobuf/proto"
)

const (
	GeositeStatusBreaking = "BREAKING_CONTRACT_VIOLATION"
	GeositeStatusRisk     = "ROUTING_CONFLICT_RISK"
	GeositeStatusDrift    = "ADVISORY_DRIFT"
	GeositeStatusOK       = "COMPATIBLE"

	geositeRollingTag = "latest-geoip-client-v41"
	geositeTagDefault = "latest-optimized"
	geositeRISAsset   = "v41-riswhois-inputs.tar.gz"
	geositeRepo       = "SpeedeMiner/Geoip-ru-server"
	geositeSiteRepo   = "SpeedeMiner/Geosite-ru-light"
	geositeMaxBytes   = 128 * 1024 * 1024
)

var (
	ErrGeositeBreaking = errors.New("geosite compatibility breaking violation")
	ErrGeositeUnbound  = errors.New("geosite compatibility unbound equivalent exports")

	geositeLayers    = []string{"artifact_transport", "binary_equivalence", "routing_boundary", "breaking_guard"}
	geositeArtifacts = map[string][]string{
		"geoip_RU.dat":      {"RU", "PRIVATE"},
		"geoip_RU.srs":      {"RU"},
		"geoip_PRIVATE.srs": {"PRIVATE"},
		"geoip_RU.mrs":      {"RU"},
	}
	geositePriority = []string{"PRIVATE", "DOMAIN_PROXY", "DOMAIN_DIRECT", "IP_RU", "FALLBACK_PROXY"}
	geositeSHA40Re  = regexp.MustCompile(`^[a-f0-9]{40}$`)
	geositeSHA64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	geositeRunURLRe = regexp.MustCompile(`^https://github\.com/SpeedeMiner/Geoip-ru-server/actions/runs/[1-9]\d*$`)
	geositeRanking  = map[string]int{
		GeositeStatusOK:       0,
		GeositeStatusDrift:    1,
		GeositeStatusRisk:     2,
		GeositeStatusBreaking: 3,
	}
)

// GeositeCompatOptions configures RunGeositeCompat.
type GeositeCompatOptions struct {
	AsOf           string
	RollingTag     string
	GeositeTag     string
	Contract       string
	Artifacts      string
	Manifest       string
	GeoIPReadme    string
	GeositeReadme  string
	Panel          string
	HardCIDRs      []string
	SingBox        string
	Mihomo         string
	RUSRSJSON      string
	PrivateSRSJSON string
	RUMRSCIDRs     string
	JSONOut        string
	MDOut          string
	FailOnBreaking bool
}

// GeositeFinding is a single F-020 audit finding.
type GeositeFinding struct {
	Layer          string `json:"layer"`
	Code           string `json:"code"`
	Classification string `json:"classification"`
}

// GeositeLayerState reports per-layer evaluation status.
type GeositeLayerState struct {
	Evaluated bool   `json:"evaluated"`
	Status    string `json:"status"`
}

// GeositeCompatReport is the top-level F-020 JSON report.
type GeositeCompatReport struct {
	Schema   int                          `json:"schema"`
	AsOf     string                       `json:"as_of"`
	Status   string                       `json:"status"`
	Layers   map[string]GeositeLayerState `json:"layers"`
	Findings []GeositeFinding             `json:"findings"`
	Evidence map[string]any               `json:"evidence"`
}

// ExpectedGeositeContract returns the frozen F-020 compatibility contract.
func ExpectedGeositeContract() map[string]any {
	artNames := make([]string, 0, len(geositeArtifacts))
	for k := range geositeArtifacts {
		artNames = append(artNames, k)
	}
	sort.Strings(artNames)

	var geoipURLs []string
	for _, name := range artNames {
		geoipURLs = append(geoipURLs,
			fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", geositeRepo, geositeRollingTag, name),
			fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@cdn/%s", geositeRepo, name),
		)
	}
	siteNames := []string{"geosite_RU.srs", "geosite_BLOCK.srs", "geosite_RU.mrs", "geosite_BLOCK.mrs"}
	siteURLs := []string{
		fmt.Sprintf("https://github.com/%s/releases/download/%s/geosite_RU.dat", geositeSiteRepo, geositeTagDefault),
	}
	for _, n := range siteNames {
		siteURLs = append(siteURLs, fmt.Sprintf("https://raw.githubusercontent.com/%s/release/%s", geositeSiteRepo, n))
	}
	for _, n := range []string{"geosite_RU.dat", "geosite_RU.srs", "geosite_RU.mrs", "geosite_BLOCK.mrs"} {
		siteURLs = append(siteURLs, fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@release/%s", geositeSiteRepo, n))
	}
	sort.Strings(siteURLs)

	assets := []string{
		"geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt",
		"geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz", "v41-registry-inputs.tar.gz",
		"v41-upstream-inputs.tar.gz", "v41-block-inputs.tar.gz", geositeRISAsset,
	}
	for _, name := range artNames {
		assets = append(assets, name, name+".sha256sum")
	}
	sort.Strings(assets)

	return map[string]any{
		"schema":               1,
		"rolling_tag":          geositeRollingTag,
		"geosite_tag":          geositeTagDefault,
		"artifacts":            geositeArtifacts,
		"geoip_urls":           geoipURLs,
		"geosite_urls":         siteURLs,
		"geosite_categories":   []string{"RU", "BLOCK"},
		"srs_version":          1,
		"mrs_behavior":         "ipcidr",
		"geosite_mrs_behavior": "domain",
		"manifest_schemas":     []int{2, 3},
		"manifest_assets":      assets,
		"priority":             geositePriority,
	}
}

// readStrictJSON parses JSON while rejecting duplicate object keys.
func readStrictJSON(path string) (any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := decodeUniqueJSON(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON data")
	}
	return val, nil
}

func decodeUniqueJSON(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kTok.(string)
				if !ok {
					return nil, fmt.Errorf("expected string key")
				}
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("duplicate JSON key: %s", k)
				}
				v, err := decodeUniqueJSON(dec)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			var arr []any
			for dec.More() {
				v, err := decodeUniqueJSON(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
	}
	return tok, nil
}

func jsonExactInt(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := n.String()
	if strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	i, err := strconv.Atoi(s)
	return i, err == nil
}

func loadGeositeContract(path string) (map[string]any, error) {
	val, err := readStrictJSON(path)
	if err != nil {
		return nil, err
	}
	got, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	want, err := json.Marshal(ExpectedGeositeContract())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, want) {
		return nil, fmt.Errorf("unsupported or changed frozen contract")
	}
	return ExpectedGeositeContract(), nil
}

func describeAsset(path string) (int, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1024*1024)
	total := 0
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += n
			if total > geositeMaxBytes {
				return 0, "", fmt.Errorf("asset exceeds size bound")
			}
			h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return 0, "", rerr
		}
	}
	if total == 0 {
		return 0, "", fmt.Errorf("empty asset")
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
}

func parseStrictUTC(value string) (time.Time, error) {
	if !gtUTCRe.MatchString(value) {
		return time.Time{}, fmt.Errorf("expected ISO-8601 UTC timestamp")
	}
	return time.Parse(time.RFC3339Nano, value)
}

func parseGeositeManifest(path string, contract map[string]any) (map[string]any, map[string]map[string]any, []string, error) {
	val, err := readStrictJSON(path)
	if err != nil {
		return nil, nil, nil, err
	}
	doc, ok := val.(map[string]any)
	if !ok {
		return nil, nil, nil, fmt.Errorf("invalid manifest")
	}
	schema, ok := jsonExactInt(doc["schema"])
	if !ok || (schema != 2 && schema != 3) {
		return nil, nil, nil, fmt.Errorf("invalid release identity")
	}
	srcCommit, _ := doc["source_commit"].(string)
	wfRun, _ := doc["workflow_run"].(string)
	runAttempt, okAttempt := jsonExactInt(doc["run_attempt"])
	if !geositeSHA40Re.MatchString(srcCommit) || !geositeRunURLRe.MatchString(wfRun) || !okAttempt || runAttempt < 1 {
		return nil, nil, nil, fmt.Errorf("invalid release identity")
	}
	rawAssets, ok := doc["assets"].(map[string]any)
	if !ok {
		return nil, nil, nil, fmt.Errorf("missing required manifest assets")
	}
	reqList := contract["manifest_assets"].([]string)
	required := make(map[string]bool, len(reqList))
	for _, name := range reqList {
		if schema == 2 && name == geositeRISAsset {
			continue
		}
		required[name] = true
	}
	for name := range required {
		if _, exists := rawAssets[name]; !exists {
			return nil, nil, nil, fmt.Errorf("missing required manifest assets")
		}
	}
	if _, bad := rawAssets["geoip_PRIVATE.mrs"]; bad {
		return nil, nil, nil, fmt.Errorf("forbidden PRIVATE MRS")
	}
	if _, bad := rawAssets["geoip_PRIVATE.mrs.sha256sum"]; bad {
		return nil, nil, nil, fmt.Errorf("forbidden PRIVATE MRS")
	}
	parsedAssets := make(map[string]map[string]any, len(rawAssets))
	for name := range required {
		item, ok := rawAssets[name].(map[string]any)
		if !ok || len(item) != 2 {
			return nil, nil, nil, fmt.Errorf("invalid asset metadata")
		}
		b, okB := jsonExactInt(item["bytes"])
		sha, okS := item["sha256"].(string)
		if !okB || b <= 0 || b > geositeMaxBytes || !okS || !geositeSHA64Re.MatchString(sha) {
			return nil, nil, nil, fmt.Errorf("invalid asset metadata")
		}
		parsedAssets[name] = map[string]any{"bytes": b, "sha256": sha}
	}
	var extra []string
	for name := range rawAssets {
		if !required[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	return doc, parsedAssets, extra, nil
}

func verifyGeositeTransport(opts GeositeCompatOptions, contract map[string]any) (bool, error) {
	if opts.RollingTag != contract["rolling_tag"].(string) || opts.GeositeTag != contract["geosite_tag"].(string) {
		return false, nil
	}
	for _, pair := range []struct {
		path string
		urls []string
	}{
		{opts.GeoIPReadme, contract["geoip_urls"].([]string)},
		{opts.GeositeReadme, contract["geosite_urls"].([]string)},
	} {
		raw, err := os.ReadFile(pair.path)
		if err != nil {
			return false, err
		}
		text := string(raw)
		for _, u := range pair.urls {
			re := regexp.MustCompile(regexp.QuoteMeta(u) + `(?:[\s)"<>]|$)`)
			if !re.MatchString(text) {
				return false, nil
			}
		}
	}
	return true, nil
}

func checkGeositeMarkers(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	text := string(raw)
	for _, m := range []string{"ext:geosite_RU.dat:ru", "ext:geosite_RU.dat:block", "behavior: domain", "format: mrs"} {
		if !strings.Contains(text, m) {
			return false, nil
		}
	}
	return true, nil
}

func decodeGeositeDAT(path string) (map[string]ipset.Space, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > geositeMaxBytes {
		return nil, fmt.Errorf("oversize DAT")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list router.GeoIPList
	if err := proto.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	labels := make([]string, 0, len(list.Entry))
	for _, e := range list.Entry {
		labels = append(labels, e.CountryCode)
	}
	sort.Strings(labels)
	if len(labels) != 2 || labels[0] != "PRIVATE" || labels[1] != "RU" {
		return nil, fmt.Errorf("DAT category labels differ")
	}
	cats, err := emit.DecodeDAT(raw)
	if err != nil {
		return nil, err
	}
	if cats["RU"].IsEmpty() || cats["PRIVATE"].IsEmpty() {
		return nil, fmt.Errorf("empty CIDR coverage")
	}
	return cats, nil
}

func decodeGeositeSRS(binary, executable, equivalent, work string) (ipset.Space, error) {
	f, err := os.Open(binary)
	if err != nil {
		return ipset.Space{}, err
	}
	hdr := make([]byte, 4)
	_, err = io.ReadFull(f, hdr)
	f.Close()
	if err != nil || !bytes.Equal(hdr, []byte("SRS\x01")) {
		return ipset.Space{}, fmt.Errorf("invalid SRS version/header")
	}
	out := equivalent
	if executable != "" {
		base := strings.TrimSuffix(filepath.Base(binary), filepath.Ext(binary))
		out = filepath.Join(work, base+".json")
		absBin, err := filepath.Abs(binary)
		if err != nil {
			return ipset.Space{}, err
		}
		cmd := exec.Command(executable, "rule-set", "decompile", "--output", out, absBin)
		if msg, err := cmd.CombinedOutput(); err != nil {
			return ipset.Space{}, fmt.Errorf("sing-box decompile failed: %v (%s)", err, strings.TrimSpace(string(msg)))
		}
	}
	if out == "" || !strings.EqualFold(filepath.Ext(out), ".json") {
		return ipset.Space{}, fmt.Errorf("version-1 SRS JSON evidence required")
	}
	if _, err := readStrictJSON(out); err != nil {
		return ipset.Space{}, err
	}
	nets, err := ReadCIDRList(out)
	if err != nil || len(nets) == 0 {
		return ipset.Space{}, fmt.Errorf("empty or invalid SRS CIDR coverage")
	}
	return ipset.FromPrefixes(nets)
}

func decodeGeositeMRS(binary, executable, equivalent, work string) (ipset.Space, error) {
	f, err := os.Open(binary)
	if err != nil {
		return ipset.Space{}, err
	}
	hdr := make([]byte, 4)
	_, err = io.ReadFull(f, hdr)
	f.Close()
	if err != nil || !bytes.Equal(hdr, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return ipset.Space{}, fmt.Errorf("invalid MRS frame")
	}
	out := equivalent
	if executable != "" {
		out = filepath.Join(work, "ru.mrs.txt")
		absBin, err := filepath.Abs(binary)
		if err != nil {
			return ipset.Space{}, err
		}
		cmd := exec.Command(executable, "convert-ruleset", "ipcidr", "mrs", absBin, out)
		if msg, err := cmd.CombinedOutput(); err != nil {
			return ipset.Space{}, fmt.Errorf("mihomo convert-ruleset failed: %v (%s)", err, strings.TrimSpace(string(msg)))
		}
	}
	ext := strings.ToLower(filepath.Ext(out))
	if out == "" || (ext != ".txt" && ext != ".cidr" && ext != ".list") {
		return ipset.Space{}, fmt.Errorf("MRS CIDR evidence required")
	}
	nets, err := ReadCIDRList(out)
	if err != nil || len(nets) == 0 {
		return ipset.Space{}, fmt.Errorf("empty or invalid MRS CIDR coverage")
	}
	return ipset.FromPrefixes(nets)
}

func geositeOverlap(left, right ipset.Space) map[string]string {
	ov := left.Intersect(right)
	return map[string]string{"ipv4": ov.V4.Count(), "ipv6": ov.V6.Count()}
}

func geositeParity(reference, candidate ipset.Space) map[string]map[string]string {
	added, removed := candidate.Diff(reference)
	return map[string]map[string]string{
		"ipv4": {"added": added.V4.Count(), "removed": removed.V4.Count()},
		"ipv6": {"added": added.V6.Count(), "removed": removed.V6.Count()},
	}
}

// RoutePolicyModel evaluates the F-020 routing priority model (PRIVATE > DOMAIN_PROXY > DOMAIN_DIRECT|IP_RU > PROXY).
func RoutePolicyModel(address string, domainProxy, domainDirect bool, ruCIDRs, privateCIDRs []string) string {
	var ip netip.Addr
	hasIP := false
	if address != "" {
		if parsed, err := netip.ParseAddr(address); err == nil {
			ip = parsed
			hasIP = true
		}
	}
	contains := func(cidrs []string) bool {
		if !hasIP {
			return false
		}
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip) {
				return true
			}
		}
		return false
	}
	if contains(privateCIDRs) {
		return "PRIVATE"
	}
	if domainProxy {
		return "PROXY"
	}
	if domainDirect || contains(ruCIDRs) {
		return "DIRECT"
	}
	return "PROXY"
}

// AuditGeositeCompat runs the F-020 compatibility audit and returns the structured report.
func AuditGeositeCompat(opts GeositeCompatOptions) *GeositeCompatReport {
	var findings []GeositeFinding
	evaluated := make(map[string]bool)
	evidence := make(map[string]any)

	add := func(layer, code, status string) {
		findings = append(findings, GeositeFinding{Layer: layer, Code: code, Classification: status})
	}
	finalize := func() *GeositeCompatReport {
		layers := make(map[string]GeositeLayerState, len(geositeLayers))
		overall := GeositeStatusOK
		for _, l := range geositeLayers {
			st := GeositeStatusDrift
			if evaluated[l] {
				st = GeositeStatusOK
			}
			for _, f := range findings {
				if f.Layer == l && geositeRanking[f.Classification] > geositeRanking[st] {
					st = f.Classification
				}
			}
			layers[l] = GeositeLayerState{Evaluated: evaluated[l], Status: st}
			if geositeRanking[st] > geositeRanking[overall] {
				overall = st
			}
		}
		if findings == nil {
			findings = []GeositeFinding{}
		}
		return &GeositeCompatReport{
			Schema:   1,
			AsOf:     opts.AsOf,
			Status:   overall,
			Layers:   layers,
			Findings: findings,
			Evidence: evidence,
		}
	}

	transport, formats, routing, guard := geositeLayers[0], geositeLayers[1], geositeLayers[2], geositeLayers[3]
	evaluated[guard] = true
	cutoff, err := parseStrictUTC(opts.AsOf)
	if err != nil {
		add(guard, "CONTRACT_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	contract, err := loadGeositeContract(opts.Contract)
	if err != nil {
		add(guard, "CONTRACT_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	_, cSHA, err := describeAsset(opts.Contract)
	if err != nil {
		add(guard, "CONTRACT_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	evidence["contract_sha256"] = cSHA

	evaluated[transport] = true
	if ok, err := verifyGeositeTransport(opts, contract); err != nil {
		add(transport, "TRANSPORT_INPUT_INVALID", GeositeStatusBreaking)
	} else {
		if !ok {
			add(transport, "TRANSPORT_DRIFT", GeositeStatusBreaking)
		}
		if mOK, err := checkGeositeMarkers(opts.GeositeReadme); err != nil {
			add(transport, "TRANSPORT_INPUT_INVALID", GeositeStatusBreaking)
		} else if !mOK {
			add(transport, "GEOSITE_CATEGORY_OR_FORMAT_DRIFT", GeositeStatusBreaking)
		}
		if rawGeoIP, err := os.ReadFile(opts.GeoIPReadme); err != nil {
			add(transport, "TRANSPORT_INPUT_INVALID", GeositeStatusBreaking)
		} else if strings.Contains(string(rawGeoIP), "домены, которым нужен PROXY → проверенные домены DIRECT →") {
			add(routing, "DOCUMENTED_DOMAIN_FIRST_PRIVATE_ORDER", GeositeStatusRisk)
		}
	}

	manifestDoc, mAssets, extra, err := parseGeositeManifest(opts.Manifest, contract)
	if err != nil {
		add(transport, "MANIFEST_STRUCTURE", GeositeStatusBreaking)
		return finalize()
	}
	_, mSHA, err := describeAsset(opts.Manifest)
	if err != nil {
		add(transport, "MANIFEST_STRUCTURE", GeositeStatusBreaking)
		return finalize()
	}
	evidence["manifest_sha256"] = mSHA
	evidence["source_commit"] = manifestDoc["source_commit"]
	if len(extra) > 0 {
		add(transport, "ADDITIONAL_MANIFEST_ASSETS", GeositeStatusDrift)
	}

	artErr := false
	for _, forbidden := range []string{"geoip_PRIVATE.mrs", "geoip_PRIVATE.mrs.sha256sum"} {
		if _, err := os.Lstat(filepath.Join(opts.Artifacts, forbidden)); err == nil {
			artErr = true
			break
		}
	}
	if !artErr {
		artNames := make([]string, 0, len(geositeArtifacts))
		for k := range geositeArtifacts {
			artNames = append(artNames, k)
		}
		sort.Strings(artNames)
		for _, name := range artNames {
			p := filepath.Join(opts.Artifacts, name)
			b, sha, err := describeAsset(p)
			if err != nil {
				artErr = true
				break
			}
			scName := name + ".sha256sum"
			scPath := filepath.Join(opts.Artifacts, scName)
			scB, scSHA, err := describeAsset(scPath)
			if err != nil {
				artErr = true
				break
			}
			scRaw, err := os.ReadFile(scPath)
			if err != nil {
				artErr = true
				break
			}
			wantAsset := mAssets[name]
			wantSC := mAssets[scName]
			if b != wantAsset["bytes"].(int) || sha != wantAsset["sha256"].(string) ||
				scB != wantSC["bytes"].(int) || scSHA != wantSC["sha256"].(string) ||
				string(scRaw) != fmt.Sprintf("%s  %s\n", sha, name) {
				artErr = true
				break
			}
		}
	}
	if artErr {
		add(transport, "ARTIFACT_INTEGRITY", GeositeStatusBreaking)
		return finalize()
	}

	evaluated[formats] = true
	dat, err := decodeGeositeDAT(filepath.Join(opts.Artifacts, "geoip_RU.dat"))
	if err != nil {
		add(formats, "DAT_STRUCTURE", GeositeStatusBreaking)
		return finalize()
	}
	binDecode := map[string]bool{"dat": true, "srs": false, "mrs": false}
	evidence["binary_decode"] = binDecode
	if opts.SingBox == "" || opts.Mihomo == "" {
		add(formats, "UNBOUND_EQUIVALENT_EXPORTS", GeositeStatusDrift)
	}
	if tmpDir, err := os.MkdirTemp("", "f020-*"); err != nil {
		add(formats, "FORMAT_INVALID", GeositeStatusBreaking)
	} else {
		defer os.RemoveAll(tmpDir)
		ruSRS, err1 := decodeGeositeSRS(filepath.Join(opts.Artifacts, "geoip_RU.srs"), opts.SingBox, opts.RUSRSJSON, tmpDir)
		privSRS, err2 := decodeGeositeSRS(filepath.Join(opts.Artifacts, "geoip_PRIVATE.srs"), opts.SingBox, opts.PrivateSRSJSON, tmpDir)
		ruMRS, err3 := decodeGeositeMRS(filepath.Join(opts.Artifacts, "geoip_RU.mrs"), opts.Mihomo, opts.RUMRSCIDRs, tmpDir)
		if err1 != nil || err2 != nil || err3 != nil {
			add(formats, "FORMAT_INVALID", GeositeStatusBreaking)
		} else {
			binDecode["srs"] = opts.SingBox != ""
			binDecode["mrs"] = opts.Mihomo != ""
			comparisons := map[string]map[string]map[string]string{
				"ru_srs":      geositeParity(dat["RU"], ruSRS),
				"ru_mrs":      geositeParity(dat["RU"], ruMRS),
				"private_srs": geositeParity(dat["PRIVATE"], privSRS),
			}
			evidence["parity"] = comparisons
			for _, label := range []string{"ru_srs", "ru_mrs", "private_srs"} {
				comp := comparisons[label]
				mismatch := comp["ipv4"]["added"] != "0" || comp["ipv4"]["removed"] != "0" ||
					comp["ipv6"]["added"] != "0" || comp["ipv6"]["removed"] != "0"
				if mismatch {
					if label == "private_srs" {
						add(formats, "PRIVATE_PARITY", GeositeStatusBreaking)
					} else {
						add(formats, "RU_PARITY", GeositeStatusBreaking)
					}
				}
			}
		}
	}

	evaluated[routing] = true
	evidence["priority"] = geositePriority
	privOv := geositeOverlap(dat["RU"], dat["PRIVATE"])
	evidence["ru_private_overlap"] = privOv
	if privOv["ipv4"] != "0" || privOv["ipv6"] != "0" {
		add(routing, "PRIVATE_OVERLAP", GeositeStatusBreaking)
	}

	var hardNets []netip.Prefix
	hardOK := len(opts.HardCIDRs) > 0
	var hardSHAs []string
	for _, p := range opts.HardCIDRs {
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".txt" && ext != ".cidr" && ext != ".list" && ext != ".json" {
			hardOK = false
			break
		}
		nets, err := ReadCIDRList(p)
		if err != nil {
			hardOK = false
			break
		}
		_, sha, err := describeAsset(p)
		if err != nil {
			hardOK = false
			break
		}
		hardNets = append(hardNets, nets...)
		hardSHAs = append(hardSHAs, sha)
	}
	if !hardOK || len(hardNets) == 0 {
		add(routing, "HARD_INPUT_INVALID", GeositeStatusBreaking)
	} else {
		hardSpace, err := ipset.FromPrefixes(hardNets)
		if err != nil {
			add(routing, "HARD_INPUT_INVALID", GeositeStatusBreaking)
		} else {
			sort.Strings(hardSHAs)
			hardOv := geositeOverlap(dat["RU"], hardSpace)
			evidence["ru_hard_overlap"] = hardOv
			evidence["hard_input_sha256"] = hardSHAs
			if hardOv["ipv4"] != "0" || hardOv["ipv6"] != "0" {
				add(routing, "HARD_OVERLAP", GeositeStatusBreaking)
			}
		}
	}

	panel, err := ReadGroundTruthPanel(opts.Panel)
	if err != nil {
		add(routing, "PANEL_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	_, pSHA, err := describeAsset(opts.Panel)
	if err != nil {
		add(routing, "PANEL_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	evidence["panel_sha256"] = pSHA
	evidence["panel_entries"] = len(panel)

	panelValid := true
	proxyAFs := map[string]bool{}
	privAFs := map[string]bool{}
	hasCDN := false
	for _, row := range panel {
		ts, err := parseStrictUTC(row.VerifiedAt)
		if err != nil || ts.After(cutoff) {
			panelValid = false
			break
		}
		if row.ExpectedRoute == "PROXY" {
			proxyAFs[row.AF] = true
		}
		if row.ExpectedRoute == "PRIVATE" {
			privAFs[row.AF] = true
		}
		if row.Stratum == "GLOBAL_CDN_HARD_EXCLUDED" {
			hasCDN = true
		}
	}
	if !panelValid || len(proxyAFs) != 2 || len(privAFs) != 2 || !hasCDN {
		add(routing, "PANEL_INVALID", GeositeStatusBreaking)
		return finalize()
	}
	counts := map[string]int{"proxy_conflicts": 0, "private_conflicts": 0, "direct_missing": 0}
	for _, row := range panel {
		total := spaceCountForAF(row.EffectiveSpace, row.AF)
		d := spaceCountForAF(row.EffectiveSpace.Intersect(dat["RU"]), row.AF)
		p := spaceCountForAF(row.EffectiveSpace.Intersect(dat["PRIVATE"]), row.AF)
		switch row.ExpectedRoute {
		case "PROXY":
			if d != "0" || p != "0" {
				counts["proxy_conflicts"]++
			}
		case "PRIVATE":
			if d != "0" || p != total {
				counts["private_conflicts"]++
			}
		case "DIRECT":
			if d != total {
				counts["direct_missing"]++
			}
		}
	}
	evidence["panel_counts"] = counts
	if counts["proxy_conflicts"] > 0 {
		add(routing, "PANEL_PROXY_CONFLICT", GeositeStatusBreaking)
	}
	if counts["private_conflicts"] > 0 {
		add(routing, "PANEL_PRIVATE_CONFLICT", GeositeStatusBreaking)
	}
	if counts["direct_missing"] > 0 {
		add(routing, "PANEL_DIRECT_MISSING", GeositeStatusRisk)
	}
	return finalize()
}

// RenderGeositeCompatMarkdown renders the F-020 markdown report.
func RenderGeositeCompatMarkdown(report *GeositeCompatReport) string {
	lines := []string{
		"# F-020 GeoIP / Geosite compatibility", "",
		"As of: " + report.AsOf,
		"Status: " + report.Status, "",
		"| Layer | Evaluated | Status |",
		"| --- | --- | --- |",
	}
	for _, layer := range geositeLayers {
		item := report.Layers[layer]
		lines = append(lines, fmt.Sprintf("| %s | %v | %s |", layer, item.Evaluated, item.Status))
	}
	lines = append(lines, "", "## Findings", "")
	for _, item := range report.Findings {
		lines = append(lines, fmt.Sprintf("- %s: %s (%s)", item.Layer, item.Code, item.Classification))
	}
	evJSON, _ := json.MarshalIndent(report.Evidence, "", "  ")
	lines = append(lines, "", "## Aggregate evidence", "", "```json", string(evJSON), "```", "")
	return strings.Join(lines, "\n")
}

// RunGeositeCompat validates paths, runs the F-020 audit, writes JSON and Markdown outputs, and enforces exit codes.
func RunGeositeCompat(opts GeositeCompatOptions) (*GeositeCompatReport, error) {
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		a, err := filepath.Abs(p)
		if err != nil {
			return filepath.Clean(p)
		}
		return a
	}
	inSet := make(map[string]bool)
	for _, p := range append([]string{
		opts.Contract, opts.Manifest, opts.GeoIPReadme, opts.GeositeReadme, opts.Panel,
		opts.RUSRSJSON, opts.PrivateSRSJSON, opts.RUMRSCIDRs, opts.SingBox, opts.Mihomo,
	}, opts.HardCIDRs...) {
		if p != "" {
			inSet[abs(p)] = true
		}
	}
	jOut := abs(opts.JSONOut)
	mOut := abs(opts.MDOut)
	artAbs := abs(opts.Artifacts)
	isUnder := func(child, parent string) bool {
		if parent == "" {
			return false
		}
		rel, err := filepath.Rel(parent, child)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if jOut == "" || mOut == "" || jOut == mOut || inSet[jOut] || inSet[mOut] || isUnder(jOut, artAbs) || isUnder(mOut, artAbs) {
		return nil, fmt.Errorf("report outputs must be distinct and outside the audited inputs")
	}

	report := AuditGeositeCompat(opts)
	jBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	jBytes = append(jBytes, '\n')
	if err := os.WriteFile(opts.JSONOut, jBytes, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(opts.MDOut, []byte(RenderGeositeCompatMarkdown(report)), 0644); err != nil {
		return nil, err
	}
	for _, f := range report.Findings {
		if f.Code == "CONTRACT_INVALID" {
			return report, ErrGeositeBreaking
		}
	}
	if opts.FailOnBreaking {
		if report.Status == GeositeStatusBreaking {
			return report, ErrGeositeBreaking
		}
		for _, f := range report.Findings {
			if f.Code == "UNBOUND_EQUIVALENT_EXPORTS" {
				return report, ErrGeositeUnbound
			}
		}
	}
	return report, nil
}
