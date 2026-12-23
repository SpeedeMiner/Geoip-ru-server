package maint

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	ruBlockedSource = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geosite/release/ru-blocked.txt"
	ruBlockedLimit  = 4 << 20
	ruBlockedSchema = "v42-ru-blocked-fp-audit-v1"
	ruBlockedECS    = "77.88.8.0/24"
)

// RUBlockedFPAuditOptions configures an isolated, read-only domain audit.
type RUBlockedFPAuditOptions struct {
	SourceFile, ReleaseDir, DataDir, OutPath, SummaryPath string
	MaxDomains                                            int
	HTTPClient                                            *http.Client
	Now                                                   func() time.Time
}

type ruBlockedLeak struct {
	Domain      string `json:"domain"`
	IP          string `json:"ip"`
	OriginASN   uint32 `json:"origin_asn"`
	PrefixInDAT string `json:"prefix_in_dat"`
}

type ruBlockedObservation struct {
	ruBlockedLeak
	Classification string `json:"classification"`
}

type ruBlockedReport struct {
	Schema                    string                 `json:"schema"`
	Status                    string                 `json:"status"`
	CheckedDomains            int                    `json:"checked_domains"`
	ExpectedDomainPolicyCount int                    `json:"expected_domain_policy_count"`
	ForeignLeaks              []ruBlockedLeak        `json:"foreign_leaks"`
	Observations              []ruBlockedObservation `json:"observations"`
	Unresolved                int                    `json:"unresolved"`
	Reason                    string                 `json:"reason,omitempty"`
	AdvisoryOnly              bool                   `json:"advisory_only"`
}

func ruBlockedHost(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	tld := s[strings.LastIndexByte(s, '.')+1:]
	if !strings.ContainsAny(tld, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseRUBlockedDomains(r io.Reader) ([]string, error) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), ruBlockedLimit)
	seen := map[string]bool{}
	for s.Scan() {
		line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
		if strings.HasPrefix(line, "domain:") {
			line = strings.TrimPrefix(line, "domain:")
		} else if strings.HasPrefix(line, "full:") {
			line = strings.TrimPrefix(line, "full:")
		}
		line = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if ruBlockedHost(line) {
			seen[line] = true
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("empty RU-BLOCKED domain list")
	}
	return sortedKeys(seen), nil
}

// Resolve existing ancestors as well, so an output through a symlink cannot
// overwrite the input inventories or published release.
func ruBlockedCanonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(abs)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", err
		}
		tail = append(tail, filepath.Base(abs))
		abs = parent
	}
}

func validateRUBlockedOutputs(opts RUBlockedFPAuditOptions) error {
	var protected []string
	for _, path := range []string{opts.ReleaseDir, opts.DataDir, opts.SourceFile} {
		if path == "" {
			continue
		}
		canonical, err := ruBlockedCanonicalPath(path)
		if err != nil {
			return err
		}
		protected = append(protected, canonical)
	}
	for _, path := range []string{opts.OutPath, opts.SummaryPath} {
		if path == "" {
			continue
		}
		canonical, err := ruBlockedCanonicalPath(path)
		if err != nil {
			return err
		}
		for _, input := range protected {
			rel, err := filepath.Rel(input, canonical)
			if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))) {
				return fmt.Errorf("audit output must be outside input paths")
			}
		}
	}
	return nil
}

// A fixed hash order and consecutive UTC-day windows rotate through the list.
func sampleRUBlocked(domains []string, limit int, now time.Time) []string {
	type item struct {
		name string
		hash [32]byte
	}
	items := make([]item, len(domains))
	for i, name := range domains {
		items[i] = item{name, sha256.Sum256([]byte(name))}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].hash == items[j].hash {
			return items[i].name < items[j].name
		}
		return strings.Compare(string(items[i].hash[:]), string(items[j].hash[:])) < 0
	})
	if len(items) == 0 || limit <= 0 {
		return nil
	}
	limit = min(limit, len(items))
	day := now.UTC().Unix() / 86400
	start := int((day*int64(limit)%int64(len(items)) + int64(len(items))) % int64(len(items)))
	out := make([]string, limit)
	for i := range out {
		out[i] = items[(start+i)%len(items)].name
	}
	return out
}

// Read at most limit bytes through LimitReader and check for an extra byte.
func readRUBlockedLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) == limit {
		var extra [1]byte
		n, err := io.ReadFull(r, extra[:])
		if n != 0 || err != io.EOF {
			return nil, fmt.Errorf("source exceeds %d bytes or cannot be read", limit)
		}
	}
	return b, nil
}

func ruBlockedHTTPSClient(client *http.Client, timeout time.Duration) *http.Client {
	c := http.Client{}
	if client != nil {
		c = *client
	}
	if c.Timeout == 0 || c.Timeout > timeout {
		c.Timeout = timeout
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 || len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return fmt.Errorf("unsafe HTTPS redirect")
		}
		return nil
	}
	return &c
}

func readRUBlockedSource(ctx context.Context, client *http.Client, path string) ([]string, error) {
	var r io.ReadCloser
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		r = f
	} else {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ruBlockedSource, nil)
		if err != nil {
			return nil, err
		}
		resp, err := ruBlockedHTTPSClient(client, 15*time.Second).Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("source HTTP %d", resp.StatusCode)
		}
		if resp.ContentLength > ruBlockedLimit {
			resp.Body.Close()
			return nil, fmt.Errorf("source exceeds 4 MiB")
		}
		r = resp.Body
	}
	defer r.Close()
	b, err := readRUBlockedLimited(r, ruBlockedLimit)
	if err != nil {
		return nil, err
	}
	return parseRUBlockedDomains(strings.NewReader(string(b)))
}

type ruBlockedPolicy struct{ regional, global map[uint32]bool }

func readRUBlockedRegistry(path string) (map[uint32]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() || !strings.EqualFold(strings.TrimSpace(strings.SplitN(s.Text(), "\t", 2)[0]), "asn") {
		return nil, fmt.Errorf("invalid ASN registry header: %s", path)
	}
	out := map[uint32]bool{}
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		asn, err := bgpindex.ParseASNToken(strings.SplitN(line, "\t", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("invalid ASN in %s", path)
		}
		out[asn] = true
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty ASN registry: %s", path)
	}
	return out, nil
}

// RIR inventories are bound to the published regional-origin index. A missing
// or mismatched inventory cannot establish that an ASN is foreign.
func loadRUBlockedPolicy(releaseDir, dataDir string) (ruBlockedPolicy, error) {
	p := ruBlockedPolicy{regional: map[uint32]bool{}}
	index, err := os.Open(filepath.Join(releaseDir, corporateOriginIndex))
	if err != nil {
		return p, err
	}
	s := bufio.NewScanner(index)
	bindings := map[string]string{}
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if !strings.HasPrefix(line, "#") {
			break
		}
		if key, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), "="); ok {
			bindings[key] = value
		}
	}
	scanErr := s.Err()
	index.Close()
	if scanErr != nil {
		return p, scanErr
	}
	for _, entry := range []struct{ name, binding string }{
		{"geoip_RU_registered_asns.txt", "rir_ru_asn_registry_sha256"},
		{"geoip_BY_KZ_registered_asns.txt", "rir_by_kz_asn_registry_sha256"},
	} {
		path := filepath.Join(releaseDir, entry.name)
		sha, _, err := replay.SHA256File(path)
		if err != nil || bindings[entry.binding] == "" || sha != bindings[entry.binding] {
			return p, fmt.Errorf("RIR registry binding mismatch: %s", entry.name)
		}
		asns, err := replay.ReadRIRASNFile(path, entry.name, 1)
		if err != nil {
			return p, err
		}
		for asn := range asns {
			p.regional[asn] = true
		}
	}
	company, err := replay.ReadCompanyASNRegistry(filepath.Join(dataDir, "geoip_RU_company_asns.tsv"), nil, 1)
	if err != nil {
		return p, err
	}
	for asn := range company {
		p.regional[asn] = true
	}
	overlay, err := readRUBlockedRegistry(filepath.Join(dataDir, "v42-verified-service-overlay.tsv"))
	if err != nil {
		return p, err
	}
	for asn := range overlay {
		p.regional[asn] = true
	}
	p.global, err = readRUBlockedRegistry(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"))
	return p, err
}

func (p ruBlockedPolicy) classify(asn uint32) string {
	if asn == 0 {
		return "UNKNOWN_ORIGIN"
	}
	if p.global[asn] {
		return "FOREIGN_LEAK"
	}
	if p.regional[asn] {
		return "EXPECTED_DOMAIN_POLICY"
	}
	return "FOREIGN_LEAK"
}

func ruBlockedDATPrefixIndex(space ipset.Space) map[netip.Prefix]bool {
	index := map[netip.Prefix]bool{}
	for _, p := range space.ToCIDRs() {
		index[p] = true
	}
	return index
}

func ruBlockedContainingPrefix(index map[netip.Prefix]bool, ip netip.Addr) string {
	for bits := ip.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(ip, bits).Masked()
		if index[p] {
			return p.String()
		}
	}
	return ""
}

// DNS uses the existing resolver. Separate bounded rate limits keep DNS and
// RIPEstat requests within the audit deadline without unbounded fan-out.
func ruBlockedFetcher(ctx context.Context, client *http.Client) auditJSONFetcher {
	c := ruBlockedHTTPSClient(client, 5*time.Second)
	limits := map[string]*auditRequestLimiter{
		"dns.google":    newAuditRequestLimiter(auditSourcePolicy{maxConcurrent: 8, minInterval: 40 * time.Millisecond}),
		"stat.ripe.net": newAuditRequestLimiter(auditSourcePolicy{maxConcurrent: 4, minInterval: 250 * time.Millisecond}),
	}
	return func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || limits[u.Host] == nil {
			return nil, fmt.Errorf("invalid audit endpoint")
		}
		l := limits[u.Host]
		release, err := l.acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		if err := l.wait(ctx, endpoint); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("audit HTTP %d", resp.StatusCode)
		}
		b, err := readRUBlockedLimited(resp.Body, 1<<20)
		if err != nil {
			return nil, err
		}
		return decodeStateJSON(b)
	}
}

func ruBlockedParallel[T any](ctx context.Context, n, workers int, work func(int) T) []T {
	out := make([]T, n)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(n, workers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out[i] = work(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return out
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func buildRUBlockedReport(ctx context.Context, domains []string, space ipset.Space, policy ruBlockedPolicy, fetch auditJSONFetcher) ruBlockedReport {
	r := ruBlockedReport{Schema: ruBlockedSchema, Status: "PASS", AdvisoryOnly: true, ForeignLeaks: []ruBlockedLeak{}, Observations: []ruBlockedObservation{}}
	index := ruBlockedDATPrefixIndex(space)
	dns := ruBlockedParallel(ctx, len(domains), 8, func(i int) auditDNS { return resolveAuditDNS(fetch, domains[i], ruBlockedECS) })
	ips := map[string]bool{}
	for _, d := range dns {
		for _, ip := range append(append([]string{}, d.a...), d.aaaa...) {
			addr, err := netip.ParseAddr(ip)
			if err == nil && ruBlockedContainingPrefix(index, addr) != "" {
				ips[ip] = true
			}
		}
	}
	keys := sortedKeys(ips)
	origins := ruBlockedParallel(ctx, len(keys), 4, func(i int) auditOrigin { return resolveAuditOrigin(fetch, keys[i]) })
	byIP := map[string]auditOrigin{}
	for i, ip := range keys {
		byIP[ip] = origins[i]
	}
	expected := map[string]bool{}
	resolved := 0
	for i, d := range dns {
		if d.status4 == "" {
			r.Unresolved++
			continue
		}
		r.CheckedDomains++
		if d.sourceError {
			r.Unresolved++
		}
		for _, ip := range append(append([]string{}, d.a...), d.aaaa...) {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				r.Unresolved++
				continue
			}
			resolved++
			prefix := ruBlockedContainingPrefix(index, addr)
			base := ruBlockedLeak{Domain: domains[i], IP: ip, PrefixInDAT: prefix}
			if prefix == "" {
				r.Observations = append(r.Observations, ruBlockedObservation{base, "OK"})
				continue
			}
			origin := byIP[ip]
			if origin.failed || len(origin.asns) == 0 {
				r.Unresolved++
				r.Observations = append(r.Observations, ruBlockedObservation{base, "UNKNOWN_ORIGIN"})
				continue
			}
			for _, token := range origin.asns {
				asn, err := bgpindex.ParseASNToken(token)
				if err != nil {
					r.Unresolved++
					continue
				}
				base.OriginASN = asn
				class := policy.classify(asn)
				r.Observations = append(r.Observations, ruBlockedObservation{base, class})
				if class == "FOREIGN_LEAK" {
					r.ForeignLeaks = append(r.ForeignLeaks, base)
				}
				if class == "EXPECTED_DOMAIN_POLICY" {
					expected[domains[i]] = true
				}
			}
		}
	}
	r.ExpectedDomainPolicyCount = len(expected)
	if len(r.ForeignLeaks) > 0 {
		r.Status = "REVIEW_REQUIRED"
	} else if r.Unresolved > 0 || resolved == 0 || ctx.Err() != nil {
		r.Status = "SOURCE_UNAVAILABLE"
		r.Reason = "DNS or origin evidence incomplete"
	}
	return r
}

// RunRUBlockedFPAudit writes only the requested advisory report and summary.
func RunRUBlockedFPAudit(opts RUBlockedFPAuditOptions) error {
	if opts.MaxDomains == 0 {
		opts.MaxDomains = 150
	}
	if opts.MaxDomains < 1 || opts.MaxDomains > 1000 {
		return fmt.Errorf("max-domains must be in [1,1000]")
	}
	if opts.OutPath == "" || !strings.EqualFold(filepath.Ext(opts.OutPath), ".json") {
		return fmt.Errorf("a .json output path is required")
	}
	if opts.DataDir == "" {
		opts.DataDir = ".github/data"
	}
	if err := validateRUBlockedOutputs(opts); err != nil {
		return err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	r := ruBlockedReport{Schema: ruBlockedSchema, Status: "SOURCE_UNAVAILABLE", AdvisoryOnly: true, ForeignLeaks: []ruBlockedLeak{}, Observations: []ruBlockedObservation{}}
	domains, err := readRUBlockedSource(ctx, opts.HTTPClient, opts.SourceFile)
	if err == nil {
		space, e := loadAuditRUSpace(opts.ReleaseDir)
		if e != nil {
			err = e
		} else {
			policy, e := loadRUBlockedPolicy(opts.ReleaseDir, opts.DataDir)
			if e != nil {
				err = e
			} else {
				r = buildRUBlockedReport(ctx, sampleRUBlocked(domains, opts.MaxDomains, now), space, policy, ruBlockedFetcher(ctx, opts.HTTPClient))
			}
		}
	}
	if err != nil {
		r.Reason = err.Error()
	}
	if err := writeJSON(opts.OutPath, r); err != nil {
		return err
	}
	return appendSummaryText(opts.SummaryPath, fmt.Sprintf("### RU-BLOCKED FP audit\n\n- Status: %s\n- Checked domains: %s\n- Expected domain policy: %d\n- Foreign leaks: %d\n\n", r.Status, strconv.Itoa(r.CheckedDomains), r.ExpectedDomainPolicyCount, len(r.ForeignLeaks)))
}
