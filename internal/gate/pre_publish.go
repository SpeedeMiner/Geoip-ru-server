package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

// PrePublishOptions contains the inputs for all four pre-publication checks.
// CandidatePath defaults to Overlay.GeoIPPath. ReferencePath is required.
type PrePublishOptions struct {
	Overlay        OverlayOptions
	ReleaseGate    ReleaseGateOptions
	CandidatePath  string
	ReferencePath  string
	ReviewedSHA256 string
}

type snapshotFile struct {
	raw  []byte
	sha  string
	info os.FileInfo
	err  error
}

type parsed[T any] struct {
	value T
	err   error
}

type datSnapshot struct {
	categories map[string]ipset.Space
	sha        string
	bytes      int64
}

type prefixRows struct {
	prefixes []netip.Prefix
	rows     []map[string]string
}

type cidrKey struct {
	path       string
	allowHosts bool
}

// PrePublishContext holds immutable snapshots shared by the validators.
// Its fields are private so callers cannot modify the inputs during validation.
type PrePublishContext struct {
	files    map[string]snapshotFile
	dats     map[string]parsed[datSnapshot]
	cidrs    map[cidrKey]parsed[[]netip.Prefix]
	tsvs     map[string]parsed[prefixRows]
	ipv6     map[string]parsed[prefixRows]
	telegram map[string]parsed[[]netip.Prefix]
	manifest map[string]json.RawMessage
}

func snapshotKey(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

// joinPrefixes never writes into a shared snapshot's backing array.
func joinPrefixes(a, b []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(a)+len(b))
	out = append(out, a...)
	return append(out, b...)
}

func (c *PrePublishContext) loadFile(path string) snapshotFile {
	key := snapshotKey(path)
	if f, ok := c.files[key]; ok {
		return f
	}
	f := snapshotFile{}
	if key == "" {
		f.err = errors.New("missing input path")
	} else {
		f.raw, f.err = os.ReadFile(key)
		if f.err == nil {
			f.info, f.err = os.Stat(key)
		}
		if f.err == nil {
			sum := sha256.Sum256(f.raw)
			f.sha = hex.EncodeToString(sum[:])
		}
	}
	c.files[key] = f
	return f
}

func (c *PrePublishContext) file(path string) snapshotFile {
	if f, ok := c.files[snapshotKey(path)]; ok {
		return f
	}
	return snapshotFile{err: fmt.Errorf("input not loaded: %s", path)}
}

func (c *PrePublishContext) readFile(path string) ([]byte, error) {
	f := c.file(path)
	return f.raw, f.err
}

func (c *PrePublishContext) verifyHash(inputs map[string]string, key, path string) error {
	if path == "" {
		return fmt.Errorf("missing input path for %s", key)
	}
	f := c.file(path)
	if f.err != nil {
		return f.err
	}
	if inputs[key] != f.sha {
		return fmt.Errorf("build input SHA-256 mismatch: %s", key)
	}
	return nil
}

func (c *PrePublishContext) loadDAT(path string) {
	key := snapshotKey(path)
	if _, ok := c.dats[key]; ok {
		return
	}
	// Check the envelope before reading an untrusted DAT into memory.
	info, err := os.Stat(path)
	if err != nil {
		c.dats[key] = parsed[datSnapshot]{err: err}
		return
	}
	if info.Size() <= 0 || info.Size() > MaxDATBytes {
		c.dats[key] = parsed[datSnapshot]{err: fmt.Errorf("%s: DAT byte limit exceeded or empty", path)}
		return
	}
	f := c.loadFile(path)
	if f.err != nil {
		c.dats[key] = parsed[datSnapshot]{err: f.err}
		return
	}
	// Recheck the bytes in case the file changed after Stat.
	if len(f.raw) == 0 || len(f.raw) > MaxDATBytes {
		c.dats[key] = parsed[datSnapshot]{err: fmt.Errorf("%s: DAT byte limit exceeded or empty", path)}
		return
	}
	cats, sha, err := parseStrictDAT(f.raw)
	c.dats[key] = parsed[datSnapshot]{datSnapshot{cats, sha, int64(len(f.raw))}, err}
}

func (c *PrePublishContext) dat(path string) (datSnapshot, error) {
	r, ok := c.dats[snapshotKey(path)]
	if !ok {
		return datSnapshot{}, fmt.Errorf("DAT not loaded: %s", path)
	}
	return r.value, r.err
}

func (c *PrePublishContext) loadCIDRs(path string, hosts bool) {
	key := cidrKey{snapshotKey(path), hosts}
	if _, ok := c.cidrs[key]; ok {
		return
	}
	f := c.loadFile(path)
	r := parsed[[]netip.Prefix]{err: f.err}
	if r.err == nil {
		r.value, r.err = parseCIDRList(path, f.raw, hosts)
	}
	c.cidrs[key] = r
}

func (c *PrePublishContext) readCIDRs(path string, hosts bool) ([]netip.Prefix, error) {
	r, ok := c.cidrs[cidrKey{snapshotKey(path), hosts}]
	if !ok {
		return nil, fmt.Errorf("CIDRs not loaded: %s", path)
	}
	return r.value, r.err
}

func (c *PrePublishContext) loadTSV(path string, ipv6 bool) {
	key := snapshotKey(path)
	target := c.tsvs
	if ipv6 {
		target = c.ipv6
	}
	if _, ok := target[key]; ok {
		return
	}
	f := c.loadFile(path)
	r := parsed[prefixRows]{err: f.err}
	if r.err == nil {
		if ipv6 {
			r.value.prefixes, r.value.rows, r.err = parseReviewedIPv6Admission(path, f.raw)
		} else {
			r.value.prefixes, r.value.rows, r.err = parseFirstColumnTSVPrefixes(path, f.raw)
		}
	}
	target[key] = r
}

func (c *PrePublishContext) readTSV(path string, ipv6 bool) ([]netip.Prefix, []map[string]string, error) {
	target := c.tsvs
	if ipv6 {
		target = c.ipv6
	}
	r, ok := target[snapshotKey(path)]
	if !ok {
		return nil, nil, fmt.Errorf("TSV not loaded: %s", path)
	}
	return r.value.prefixes, r.value.rows, r.err
}

func (c *PrePublishContext) loadTelegram(path string) {
	key := snapshotKey(path)
	if _, ok := c.telegram[key]; ok {
		return
	}
	f := c.loadFile(path)
	r := parsed[[]netip.Prefix]{err: f.err}
	if r.err == nil {
		r.value, r.err = policy.ParseOfficialTelegram(f.raw)
	}
	c.telegram[key] = r
}

func (c *PrePublishContext) readTelegram(path string) ([]netip.Prefix, error) {
	r, ok := c.telegram[snapshotKey(path)]
	if !ok {
		return nil, fmt.Errorf("Telegram feed not loaded: %s", path)
	}
	return r.value, r.err
}

func telegramPath(path, dataDir string) string {
	if path != "" {
		return path
	}
	return filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
}

// LoadPrePublishContext reads and parses the shared inputs once.
func LoadPrePublishContext(opts PrePublishOptions) (*PrePublishContext, error) {
	c, err := loadPrePublishContext(opts, true, true, true)
	if err != nil {
		return nil, err
	}
	o := opts.Overlay
	reference := opts.ReferencePath
	for _, path := range []string{o.GeoIPPath, reference} {
		if _, err := c.dat(path); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	feed := telegramPath(o.TelegramFeedPath, resolveDataDir(o.DataDir, o.RegionalAdmissionPath))
	if _, err := c.readTelegram(feed); err != nil {
		return nil, fmt.Errorf("%s: %w", feed, err)
	}
	if _, _, err := c.readTSV(o.ReviewedIPv6AdmissionPath, true); err != nil {
		return nil, err
	}
	if _, _, err := c.readTSV(o.RegionalAdmissionPath, false); err != nil {
		return nil, err
	}
	for _, path := range []string{o.CompanyAllPath, o.CompanyCorePath, o.CompanySharedPath} {
		if _, err := c.readCIDRs(path, false); err != nil {
			return nil, err
		}
	}
	for _, path := range []string{o.BlockedUnionPath, o.BlockedExactPath, o.BlockedResolvedPath, o.EffectiveBlockedPath} {
		if _, err := c.readCIDRs(path, true); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func newPrePublishContext() *PrePublishContext {
	return &PrePublishContext{
		files: map[string]snapshotFile{}, dats: map[string]parsed[datSnapshot]{},
		cidrs: map[cidrKey]parsed[[]netip.Prefix]{}, tsvs: map[string]parsed[prefixRows]{},
		ipv6: map[string]parsed[prefixRows]{}, telegram: map[string]parsed[[]netip.Prefix]{},
	}
}

func loadPrePublishContext(opts PrePublishOptions, overlay, release, bounds bool) (*PrePublishContext, error) {
	o, g := opts.Overlay, opts.ReleaseGate
	if overlay && release {
		if snapshotKey(o.GeoIPPath) != snapshotKey(g.GeoIPPath) ||
			snapshotKey(o.ManifestPath) != snapshotKey(g.ManifestPath) ||
			snapshotKey(o.QualityPath) != snapshotKey(g.QualityPath) ||
			snapshotKey(telegramPath(o.TelegramFeedPath, resolveDataDir(o.DataDir, o.RegionalAdmissionPath))) != snapshotKey(telegramPath(g.TelegramFeedPath, resolveDataDir(g.DataDir, g.RegionalAdmissionPath))) {
			return nil, errors.New("pre-publish checks must use the same DAT, manifest, quality and Telegram feed")
		}
	}
	if bounds {
		if opts.CandidatePath == "" {
			opts.CandidatePath = o.GeoIPPath
		}
		if opts.CandidatePath == "" || opts.ReferencePath == "" || snapshotKey(opts.CandidatePath) != snapshotKey(o.GeoIPPath) {
			return nil, errors.New("pre-publish requires the build DAT as candidate and a reference DAT")
		}
	}
	c := newPrePublishContext()
	var manifestPath string
	if overlay {
		manifestPath = o.ManifestPath
		c.loadDAT(o.GeoIPPath)
		c.loadTelegram(telegramPath(o.TelegramFeedPath, resolveDataDir(o.DataDir, o.RegionalAdmissionPath)))
		for _, p := range []string{o.BlockedUnionPath, o.BlockedExactPath, o.BlockedResolvedPath, o.EffectiveBlockedPath} {
			c.loadCIDRs(p, true)
		}
		for _, p := range []string{o.CompanyAllPath, o.CompanyCorePath, o.CompanySharedPath} {
			c.loadCIDRs(p, false)
		}
		c.loadTSV(o.ReviewedIPv6AdmissionPath, true)
		c.loadTSV(o.RegionalAdmissionPath, false)
		c.loadTSV(filepath.Join(resolveDataDir(o.DataDir, o.RegionalAdmissionPath), "v41-reviewed-corporate-byoip.tsv"), false)
		c.loadCommonFiles(resolveDataDir(o.DataDir, o.RegionalAdmissionPath), o.NormalizedDir, o.QualityPath, o.RIRPath, o.RegionalOriginPrefixesPath, o.ReviewedOperatorPrefixesPath, o.VerifiedServiceOverlayPath)
	}
	if release {
		manifestPath = g.ManifestPath
		c.loadDAT(g.GeoIPPath)
		c.loadTelegram(telegramPath(g.TelegramFeedPath, resolveDataDir(g.DataDir, g.RegionalAdmissionPath)))
		for _, p := range []string{g.CorePath, g.SharedPath} {
			c.loadCIDRs(p, false)
		}
		c.loadCIDRs(g.EffectiveBlockedPath, true)
		c.loadTSV(g.ReviewedIPv6AdmissionPath, true)
		c.loadTSV(g.RegionalAdmissionPath, false)
		c.loadTSV(filepath.Join(resolveDataDir(g.DataDir, g.RegionalAdmissionPath), "v41-reviewed-corporate-byoip.tsv"), false)
		c.loadCommonFiles(resolveDataDir(g.DataDir, g.RegionalAdmissionPath), g.NormalizedDir, g.QualityPath, g.RIRPath, g.RegionalOriginPrefixesPath, g.ReviewedOperatorPrefixesPath, g.VerifiedServiceOverlayPath)
		for _, p := range []string{g.HardPath, g.CurrentSubnetFeedPath, g.ConfirmedIPRecordsPath} {
			c.loadFile(p)
		}
	}
	if bounds {
		c.loadDAT(opts.CandidatePath)
		c.loadDAT(opts.ReferencePath)
	}
	f := c.loadFile(manifestPath)
	if f.err != nil {
		return nil, f.err
	}
	if err := json.Unmarshal(f.raw, &c.manifest); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *PrePublishContext) loadCommonFiles(dataDir, normalized, quality, rir, origins, operators, service string) {
	for _, p := range []string{quality, rir, origins, operators,
		filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"),
		filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"),
		filepath.Join(dataDir, "geoip_RU_company_asns.tsv"),
		filepath.Join(dataDir, "v41-routing-fixtures.tsv"),
		filepath.Join(dataDir, "v41-reviewed-reachable-cdn.tsv"),
	} {
		c.loadFile(p)
	}
	if normalized != "" {
		c.loadFile(filepath.Join(normalized, "manifest.json"))
		if service == "" {
			service = filepath.Join(dataDir, "v42-verified-service-overlay.tsv")
		}
		c.loadFile(service)
	}
}

// RunPrePublish runs all checks concurrently and commits the quality section
// only after every check passes.
func RunPrePublish(opts PrePublishOptions, stdout io.Writer) error {
	return runPrePublish(opts, stdout, verifyCoreGlobalGuard)
}

func runPrePublish(opts PrePublishOptions, stdout io.Writer, verifyGuard coreGuardVerifier) error {
	ctx, err := LoadPrePublishContext(opts)
	if err != nil {
		return fmt.Errorf("load pre-publish inputs: %w", err)
	}
	if opts.CandidatePath == "" {
		opts.CandidatePath = opts.Overlay.GeoIPPath
	}
	feed := telegramPath(opts.Overlay.TelegramFeedPath, resolveDataDir(opts.Overlay.DataDir, opts.Overlay.RegionalAdmissionPath))
	type result struct {
		output strings.Builder
		err    error
	}
	results := make([]result, 4)
	var section string
	checks := []func() error{
		func() error { return validateOverlay(ctx, opts.Overlay, &results[0].output) },
		func() error {
			return validateReleaseGate(ctx, opts.ReleaseGate, &results[1].output, verifyGuard, func(s string) error {
				section = s
				return nil
			})
		},
		func() error {
			n, err := validateTelegram(ctx, opts.Overlay.GeoIPPath, feed)
			if err == nil {
				fmt.Fprintf(&results[2].output, "Telegram check: PASS (%d CIDRs)\n", n)
			}
			return err
		},
		func() error {
			_, err := validatePublicationBounds(ctx, opts.CandidatePath, opts.ReferencePath, opts.ReviewedSHA256, true, &results[3].output)
			return err
		},
	}
	var wg sync.WaitGroup
	for i, check := range checks {
		wg.Add(1)
		go func(i int, check func() error) {
			defer wg.Done()
			results[i].err = check()
		}(i, check)
	}
	wg.Wait()
	names := []string{"overlay", "release-gate", "telegram", "publication-bounds"}
	var failures []error
	for i, r := range results {
		if r.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", names[i], r.err))
		}
	}
	if len(failures) != 0 {
		return errors.Join(failures...)
	}
	if err := updateQualityReport(opts.ReleaseGate.QualityPath, ctx.file(opts.ReleaseGate.QualityPath), section, opts.ReleaseGate.GlobalGuardRoot != "", true); err != nil {
		return err
	}
	if stdout != nil {
		for i := range results {
			_, _ = io.WriteString(stdout, results[i].output.String())
		}
		fmt.Fprintf(stdout, "Updated release quality report: %s\n", opts.ReleaseGate.QualityPath)
	}
	return nil
}
