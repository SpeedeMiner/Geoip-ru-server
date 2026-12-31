package maint

import (
	"context"
	"encoding/csv"
	"encoding/json"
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

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const reviewAfterWorkers = 3
const reviewAfterRequestInterval = 250 * time.Millisecond

type ReviewAfterFetcher func(context.Context, string) ([]byte, error)
type ReviewAfterSnapshotFetcher func(context.Context, string) (io.ReadCloser, error)

const defaultReviewAfterSnapshotURL = "https://registry.ctreserve.de/api/v3/snapshot/"

type ReviewAfterOptions struct {
	DataDir               string
	WithinDays            int
	ExtendDays            int
	Apply                 bool
	AsOf                  time.Time
	Fetcher               ReviewAfterFetcher
	VerifyRKNSnapshot     bool
	RenewRKNChecked       bool
	RenewAcknowledgements bool
	RKNSnapshotURL        string
	RKNSnapshotFetcher    ReviewAfterSnapshotFetcher
	DATPath               string
}

type ReviewAfterEntry struct {
	File                string `json:"file"`
	Row                 int    `json:"row"`
	Prefix              string `json:"prefix"`
	OriginASN           string `json:"origin_asn,omitempty"`
	ReviewAfter         string `json:"review_after"`
	Status              string `json:"status"`
	Reason              string `json:"reason,omitempty"`
	ProposedReviewAfter string `json:"proposed_review_after,omitempty"`
}

type ReviewAfterReport struct {
	AsOf                     string                  `json:"as_of"`
	WithinDays               int                     `json:"within_days"`
	ExtendDays               int                     `json:"extend_days"`
	Apply                    bool                    `json:"apply"`
	Renewable                int                     `json:"renewable"`
	NeedsManualReview        int                     `json:"needs_manual_review"`
	Entries                  []ReviewAfterEntry      `json:"entries"`
	RKN                      RKNFreshness            `json:"rkn_freshness"`
	ExpiringAcknowledgements []AcknowledgementExpiry `json:"expiring_acknowledgements,omitempty"`
}

// ApplyReviewAfterReport applies only renewable date changes from a previously
// computed report. It performs no network requests and rejects stale row data.
func ApplyReviewAfterReport(dataDir, reportPath string) (ReviewAfterReport, error) {
	if dataDir == "" {
		dataDir = ".github/data"
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return ReviewAfterReport{}, err
	}
	var report ReviewAfterReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return report, fmt.Errorf("decode review-after report: %w", err)
	}
	type fieldSpec struct{ path, column string }
	allowed := map[string]fieldSpec{}
	for _, f := range reviewAfterFiles {
		allowed[f.name] = fieldSpec{filepath.Join(dataDir, f.name), f.date}
	}
	allowed["v41-reviewed-rkn-ip-records.tsv"] = fieldSpec{filepath.Join(dataDir, "v41-reviewed-rkn-ip-records.tsv"), "CHECKED_ON"}
	allowed["rpki-invalid-acknowledgements.tsv"] = fieldSpec{filepath.Join(filepath.Dir(dataDir), "audits", "rpki-invalid-acknowledgements.tsv"), "EXPIRES_ON"}
	allowed["ru-blocked-fp-acknowledgements.tsv"] = fieldSpec{filepath.Join(filepath.Dir(dataDir), "audits", "ru-blocked-fp-acknowledgements.tsv"), "EXPIRES_ON"}
	byFile := map[string][]ReviewAfterEntry{}
	for _, entry := range report.Entries {
		if entry.Status == "RENEWABLE" {
			if _, ok := allowed[entry.File]; !ok {
				return report, fmt.Errorf("unsupported renewable review-after file %q", entry.File)
			}
			byFile[entry.File] = append(byFile[entry.File], entry)
		}
	}
	for name, entries := range byFile {
		spec := allowed[name]
		rows, header, err := readReviewAfterTSV(spec.path)
		if err != nil {
			return report, err
		}
		idx := reviewAfterHeaderIndex(header)
		col, ok := idx[spec.column]
		if !ok {
			return report, fmt.Errorf("%s missing date column %s", name, spec.column)
		}
		seen := map[int]bool{}
		for _, entry := range entries {
			row := entry.Row - 2
			oldDate, oldErr := time.Parse(time.DateOnly, entry.ReviewAfter)
			newDate, newErr := time.Parse(time.DateOnly, entry.ProposedReviewAfter)
			if row < 0 || row >= len(rows) || seen[row] || oldErr != nil || newErr != nil || newDate.Before(oldDate) || rows[row][col] != entry.ReviewAfter {
				return report, fmt.Errorf("stale or invalid renewable row %s:%d", name, entry.Row)
			}
			seen[row] = true
			rows[row][col] = entry.ProposedReviewAfter
		}
		if err := writeReviewAfterTSV(spec.path, header, rows); err != nil {
			return report, err
		}
	}
	return report, nil
}

// AcknowledgementExpiry identifies a read-only advisory acknowledgement deadline.
type AcknowledgementExpiry struct {
	File      string `json:"file"`
	Row       int    `json:"row"`
	ExpiresOn string `json:"expires_on"`
}

type RKNFreshness struct {
	Rows                int      `json:"rows"`
	MinCheckedOn        string   `json:"min_checked_on,omitempty"`
	MaxCheckedOn        string   `json:"max_checked_on,omitempty"`
	OlderThan45Days     int      `json:"older_than_45_days"`
	SnapshotChecked     bool     `json:"snapshot_checked"`
	StillBlocked        int      `json:"still_blocked"`
	UnblockedCandidates []string `json:"unblocked_candidates"`
	SnapshotError       string   `json:"snapshot_error"`
}

type reviewAfterFile struct {
	name            string
	key             string
	date            string
	checked         string
	asn             string
	registrationURL string
	country         string
	noOriginManual  bool
}

type reviewAfterPending struct {
	entry  ReviewAfterEntry
	spec   reviewAfterFile
	row    []string
	header []string
	path   string
}

var reviewAfterFiles = []reviewAfterFile{
	{name: "v41-reviewed-operator-prefixes.tsv", key: "prefix", date: "review_after", checked: "checked_on", asn: "origin_asn", registrationURL: "evidence_url", country: "country"},
	{name: "v41-static-overrides.tsv", key: "cidr", date: "review_after", asn: "asn"},
	{name: "v41-coverage-candidates.tsv", key: "prefix", date: "review_after", checked: "observed_on", asn: "origin_asn", registrationURL: "registration_evidence"},
	{name: "v41-routing-fixtures.tsv", key: "address", date: "review_after", checked: "verified_date", noOriginManual: true},
}

func RunReviewAfterVerification(ctx context.Context, opts ReviewAfterOptions) (ReviewAfterReport, error) {
	if opts.DataDir == "" {
		opts.DataDir = ".github/data"
	}
	if opts.WithinDays < 0 || opts.ExtendDays <= 0 {
		return ReviewAfterReport{}, fmt.Errorf("within-days must be non-negative and extend-days must be positive")
	}
	if opts.AsOf.IsZero() {
		opts.AsOf = time.Now().UTC()
	}
	if opts.Fetcher == nil {
		opts.Fetcher = reviewAfterHTTPFetcher(&http.Client{Timeout: 15 * time.Second})
	}
	globalPath := filepath.Join(opts.DataDir, "v41-global-infrastructure-asns.tsv")
	globalASNs, err := readReviewAfterGlobalASNs(globalPath)
	if err != nil {
		return ReviewAfterReport{}, err
	}
	var datSpaces map[string]ipset.Space
	if opts.DATPath != "" {
		datBytes, err := os.ReadFile(opts.DATPath)
		if err != nil {
			return ReviewAfterReport{}, fmt.Errorf("load routing DAT: %w", err)
		}
		cats, err := emit.DecodeDAT(datBytes)
		if err != nil {
			return ReviewAfterReport{}, fmt.Errorf("load routing DAT: %w", err)
		}
		datSpaces = cats
		if _, ok := datSpaces["RU"]; !ok {
			return ReviewAfterReport{}, fmt.Errorf("routing DAT lacks RU category")
		}
		if _, ok := datSpaces["PRIVATE"]; !ok {
			return ReviewAfterReport{}, fmt.Errorf("routing DAT lacks PRIVATE category")
		}
	}
	if opts.RenewRKNChecked && !opts.VerifyRKNSnapshot {
		return ReviewAfterReport{}, fmt.Errorf("--renew-rkn-checked requires --verify-rkn-snapshot")
	}
	report := ReviewAfterReport{AsOf: opts.AsOf.UTC().Format(time.RFC3339), WithinDays: opts.WithinDays, ExtendDays: opts.ExtendDays, Apply: opts.Apply}
	report.ExpiringAcknowledgements, err = FindExpiringAcknowledgements(opts.DataDir, opts.AsOf, 14)
	if err != nil {
		return report, err
	}
	var due []reviewAfterPending
	for _, spec := range reviewAfterFiles {
		path := filepath.Join(opts.DataDir, spec.name)
		rows, header, err := readReviewAfterTSV(path)
		if err != nil {
			return report, err
		}
		idx := reviewAfterHeaderIndex(header)
		for n, row := range rows {
			date, err := time.Parse(time.DateOnly, row[idx[spec.date]])
			if err != nil {
				return report, fmt.Errorf("%s row %d: invalid %s", spec.name, n+2, spec.date)
			}
			if date.After(opts.AsOf.UTC().AddDate(0, 0, opts.WithinDays)) {
				continue
			}
			entry := ReviewAfterEntry{File: spec.name, Row: n + 2, Prefix: row[idx[spec.key]], ReviewAfter: date.Format(time.DateOnly)}
			if spec.asn != "" {
				entry.OriginASN = row[idx[spec.asn]]
			}
			due = append(due, reviewAfterPending{entry: entry, spec: spec, row: row, header: header, path: path})
		}
	}
	results := make([]ReviewAfterEntry, len(due))
	sem := make(chan struct{}, reviewAfterWorkers)
	var wg sync.WaitGroup
	for i, item := range due {
		wg.Add(1)
		go func(i int, item reviewAfterPending) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = verifyReviewAfterEntry(ctx, opts.Fetcher, item, globalASNs, datSpaces)
		}(i, item)
	}
	wg.Wait()
	updates := map[string][][]string{}
	for i, item := range due {
		entry := results[i]
		if entry.Status == "RENEWABLE" {
			report.Renewable++
			baseDate := mustReviewAfterDate(entry.ReviewAfter)
			if opts.AsOf.UTC().After(baseDate) {
				baseDate = opts.AsOf.UTC()
			}
			newDate := baseDate.AddDate(0, 0, opts.ExtendDays).Format(time.DateOnly)
			entry.ProposedReviewAfter = newDate
			if opts.Apply {
				row := append([]string(nil), item.row...)
				idx := reviewAfterHeaderIndex(item.header)
				row[idx[item.spec.date]] = newDate
				if item.spec.checked != "" {
					row[idx[item.spec.checked]] = opts.AsOf.UTC().Format(time.DateOnly)
				}
				updates[item.path] = append(updates[item.path], append([]string{strconv.Itoa(item.entry.Row - 2)}, row...))
			}
		} else {
			report.NeedsManualReview++
		}
		report.Entries = append(report.Entries, entry)
	}
	if opts.Apply {
		for path, changed := range updates {
			rows, header, err := readReviewAfterTSV(path)
			if err != nil {
				return report, err
			}
			for _, change := range changed {
				n, _ := strconv.Atoi(change[0])
				rows[n] = change[1:]
			}
			if err := writeReviewAfterTSV(path, header, rows); err != nil {
				return report, err
			}
		}
	}
	rkn, err := reviewAfterRKNFreshness(filepath.Join(opts.DataDir, "v41-reviewed-rkn-ip-records.tsv"), opts.AsOf)
	if err != nil {
		return report, err
	}
	report.RKN = rkn
	if opts.VerifyRKNSnapshot {
		if opts.RKNSnapshotURL == "" {
			opts.RKNSnapshotURL = defaultReviewAfterSnapshotURL
		}
		fetchSnapshot := opts.RKNSnapshotFetcher
		if fetchSnapshot == nil {
			fetchSnapshot = reviewAfterSnapshotHTTPFetcher(&http.Client{Timeout: 2 * time.Minute})
		}
		stream, fetchErr := fetchSnapshot(ctx, opts.RKNSnapshotURL)
		if fetchErr != nil {
			report.RKN.SnapshotError = fetchErr.Error()
		} else {
			blocked, candidates, parseErr := reviewAfterCompareRKNSnapshot(filepath.Join(opts.DataDir, "v41-reviewed-rkn-ip-records.tsv"), stream)
			closeErr := stream.Close()
			if parseErr != nil {
				report.RKN.SnapshotError = parseErr.Error()
			} else if closeErr != nil {
				report.RKN.SnapshotError = closeErr.Error()
			} else {
				report.RKN.SnapshotChecked = true
				report.RKN.StillBlocked = blocked
				report.RKN.UnblockedCandidates = candidates
			}
		}
	}
	if opts.RenewRKNChecked && report.RKN.SnapshotChecked && report.RKN.SnapshotError == "" {
		if err := renewRKNCheckedDates(filepath.Join(opts.DataDir, "v41-reviewed-rkn-ip-records.tsv"), opts.AsOf, &report); err != nil {
			return report, err
		}
	}
	if opts.RenewAcknowledgements {
		ackEntries, ackErr := verifyAcknowledgements(ctx, opts, datSpaces)
		if ackErr != nil {
			return report, ackErr
		}
		for _, entry := range ackEntries {
			report.Entries = append(report.Entries, entry)
			if entry.Status == "RENEWABLE" {
				report.Renewable++
			} else {
				report.NeedsManualReview++
			}
		}
	}
	sort.Slice(report.Entries, func(i, j int) bool {
		if report.Entries[i].File != report.Entries[j].File {
			return report.Entries[i].File < report.Entries[j].File
		}
		return report.Entries[i].Row < report.Entries[j].Row
	})
	return report, nil
}

// FindExpiringAcknowledgements returns acknowledgement rows expiring within the
// requested inclusive window. It only reads the files and never changes them.
func FindExpiringAcknowledgements(dataDir string, asOf time.Time, withinDays int) ([]AcknowledgementExpiry, error) {
	if withinDays < 0 {
		return nil, fmt.Errorf("within-days must be non-negative")
	}
	if dataDir == "" {
		dataDir = ".github/audits"
	} else {
		dataDir = filepath.Join(filepath.Dir(dataDir), "audits")
	}
	files := []struct{ name, header string }{
		{"rpki-invalid-acknowledgements.tsv", "PREFIX\tORIGIN_ASN\tROA_ASN\tREASON\tEXPIRES_ON"},
		{"ru-blocked-fp-acknowledgements.tsv", "DOMAIN\tPREFIX\tORIGIN_ASN\tREASON\tEXPIRES_ON"},
	}
	var out []AcknowledgementExpiry
	start := asOf.UTC().Truncate(24 * time.Hour)
	end := start.AddDate(0, 0, withinDays)
	for _, file := range files {
		path := filepath.Join(dataDir, file.name)
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		r := csv.NewReader(f)
		r.Comma = '\t'
		r.FieldsPerRecord = 5
		header, err := r.Read()
		if err != nil || strings.Join(header, "\t") != file.header {
			f.Close()
			return nil, fmt.Errorf("invalid acknowledgement header in %s", file.name)
		}
		for rowNum := 2; ; rowNum++ {
			row, readErr := r.Read()
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				f.Close()
				return nil, fmt.Errorf("%s row %d: %w", file.name, rowNum, readErr)
			}
			date, parseErr := time.Parse(time.DateOnly, row[4])
			if parseErr != nil || date.Format(time.DateOnly) != row[4] {
				f.Close()
				return nil, fmt.Errorf("%s row %d: invalid EXPIRES_ON", file.name, rowNum)
			}
			if !date.Before(start) && !date.After(end) {
				out = append(out, AcknowledgementExpiry{File: file.name, Row: rowNum, ExpiresOn: row[4]})
			}
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Row < out[j].Row
	})
	return out, nil
}

func renewRKNCheckedDates(path string, asOf time.Time, report *ReviewAfterReport) error {
	rows, header, err := readReviewAfterTSV(path)
	if err != nil {
		return err
	}
	idx := reviewAfterHeaderIndex(header)
	cidrCol, cidrOK := idx["CIDR"]
	dateCol, dateOK := idx["CHECKED_ON"]
	if !cidrOK || !dateOK {
		return fmt.Errorf("RKN table missing CIDR or CHECKED_ON column")
	}
	unblocked := map[string]bool{}
	for _, p := range report.RKN.UnblockedCandidates {
		unblocked[p] = true
	}
	changed := false
	for i, row := range rows {
		p, parseErr := netip.ParsePrefix(strings.TrimSpace(row[cidrCol]))
		if parseErr != nil {
			return fmt.Errorf("RKN row %d invalid CIDR", i+2)
		}
		if unblocked[p.Masked().String()] {
			continue
		}
		checked, parseErr := time.Parse(time.DateOnly, row[dateCol])
		if parseErr != nil {
			return fmt.Errorf("RKN row %d invalid CHECKED_ON", i+2)
		}
		if !checked.Before(asOf.UTC().AddDate(0, 0, -30)) {
			continue
		}
		old := row[dateCol]
		row[dateCol] = asOf.UTC().Format(time.DateOnly)
		rows[i] = row
		changed = true
		report.Renewable++
		report.Entries = append(report.Entries, ReviewAfterEntry{File: "v41-reviewed-rkn-ip-records.tsv", Row: i + 2, Prefix: p.Masked().String(), ReviewAfter: old, Status: "RENEWABLE", ProposedReviewAfter: row[dateCol], Reason: "present in fresh RKN snapshot (still_blocked)"})
	}
	if changed && report.Apply {
		return writeReviewAfterTSV(path, header, rows)
	}
	return nil
}

func verifyAcknowledgements(ctx context.Context, opts ReviewAfterOptions, datSpaces map[string]ipset.Space) ([]ReviewAfterEntry, error) {
	auditDir := filepath.Join(filepath.Dir(opts.DataDir), "audits")
	operatorRows, operatorHeader, err := readReviewAfterTSV(filepath.Join(opts.DataDir, "v41-reviewed-operator-prefixes.tsv"))
	if err != nil {
		return nil, err
	}
	operatorIdx := reviewAfterHeaderIndex(operatorHeader)
	operatorSet := map[string]bool{}
	for _, row := range operatorRows {
		operatorSet[row[operatorIdx["prefix"]]+"|"+normalizeReviewASN(row[operatorIdx["origin_asn"]])] = true
	}
	paths := []string{"rpki-invalid-acknowledgements.tsv", "ru-blocked-fp-acknowledgements.tsv"}
	var entries []ReviewAfterEntry
	for _, name := range paths {
		path := filepath.Join(auditDir, name)
		rows, header, err := readReviewAfterTSV(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		idx := reviewAfterHeaderIndex(header)
		changed := false
		for i, row := range rows {
			dateCol := idx["EXPIRES_ON"]
			expires, err := time.Parse(time.DateOnly, row[dateCol])
			if err != nil {
				return nil, fmt.Errorf("%s row %d invalid EXPIRES_ON", name, i+2)
			}
			if expires.After(opts.AsOf.UTC().AddDate(0, 0, opts.WithinDays)) {
				continue
			}
			entry := ReviewAfterEntry{File: name, Row: i + 2, ReviewAfter: row[dateCol], Status: "NEEDS_MANUAL_REVIEW"}
			var reason string
			if name == "ru-blocked-fp-acknowledgements.tsv" {
				prefix := row[idx["PREFIX"]]
				entry.Prefix = prefix
				if datSpaces == nil {
					reason = "published DAT is unavailable"
				} else if !operatorSet[prefix+"|"+normalizeReviewASN(row[idx["ORIGIN_ASN"]])] {
					reason = "PREFIX and ORIGIN_ASN no longer match reviewed operator registry"
				} else if !reviewAfterDATCovers(datSpaces, prefix) {
					reason = "published DAT does not cover PREFIX"
				} else {
					entry.Status = "RENEWABLE"
				}
			} else {
				prefix := row[idx["PREFIX"]]
				entry.Prefix = prefix
				ok, why := verifyRPKIAcknowledgement(ctx, opts.Fetcher, prefix, row[idx["ORIGIN_ASN"]], row[idx["ROA_ASN"]])
				if ok {
					entry.Status = "RENEWABLE"
				} else {
					reason = why
				}
			}
			if entry.Status == "RENEWABLE" {
				newDate := opts.AsOf.UTC().AddDate(0, 0, 180).Format(time.DateOnly)
				entry.ProposedReviewAfter = newDate
				if opts.Apply {
					row[dateCol] = newDate
					rows[i] = row
					changed = true
				}
			} else {
				entry.Reason = reason
			}
			entries = append(entries, entry)
		}
		if opts.Apply && changed {
			for _, e := range entries {
				if e.File == name && e.Status == "RENEWABLE" {
					rows[e.Row-2][idx["EXPIRES_ON"]] = e.ProposedReviewAfter
				}
			}
			if err := writeReviewAfterTSV(path, header, rows); err != nil {
				return nil, err
			}
		}
	}
	return entries, nil
}

func normalizeReviewASN(raw string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS")
}

func reviewAfterDATCovers(spaces map[string]ipset.Space, raw string) bool {
	p, err := netip.ParsePrefix(raw)
	if err != nil || p != p.Masked() {
		return false
	}
	targetSpace, err := ipset.FromPrefixes([]netip.Prefix{p})
	return err == nil && targetSpace.Subtract(spaces["RU"].Union(spaces["PRIVATE"])).IsEmpty()
}

func verifyRPKIAcknowledgement(ctx context.Context, fetch ReviewAfterFetcher, rawPrefix, rawOrigin, rawROA string) (bool, string) {
	p, err := netip.ParsePrefix(rawPrefix)
	if err != nil || p != p.Masked() {
		return false, "invalid PREFIX"
	}
	origin, err := strconv.ParseUint(normalizeReviewASN(rawOrigin), 10, 32)
	if err != nil || origin == 0 {
		return false, "invalid ORIGIN_ASN"
	}
	roa, err := strconv.ParseUint(normalizeReviewASN(rawROA), 10, 32)
	if err != nil || roa == 0 {
		return false, "invalid ROA_ASN"
	}
	resource := p.String()
	endpoint := "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + url.QueryEscape(resource)
	b, err := reviewAfterFetchRetry(ctx, fetch, endpoint)
	if err != nil {
		return false, "RIPEstat unavailable: " + err.Error()
	}
	var overview struct {
		Status string `json:"status"`
		Data   struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN uint32 `json:"asn"`
			} `json:"asns"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &overview) != nil || overview.Status != "ok" || overview.Data.Resource != resource || len(overview.Data.ASNs) != 1 || overview.Data.ASNs[0].ASN != uint32(origin) {
		return false, "RIPEstat origin changed or response invalid"
	}
	endpoint = "https://stat.ripe.net/data/rpki-validation/data.json?resource=" + strconv.FormatUint(origin, 10) + "&prefix=" + url.QueryEscape(resource)
	b, err = reviewAfterFetchRetry(ctx, fetch, endpoint)
	if err != nil {
		return false, "RIPEstat RPKI validation unavailable: " + err.Error()
	}
	var validation struct {
		Status string `json:"status"`
		Data   struct {
			Status string `json:"status"`
			Prefix string `json:"prefix"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &validation) != nil || validation.Status != "ok" || validation.Data.Status != "invalid_asn" || validation.Data.Prefix != resource {
		return false, "RIPEstat no longer confirms conflicting invalid ROA"
	}
	endpoint = "https://stat.ripe.net/data/rpki-validation/data.json?resource=" + strconv.FormatUint(roa, 10) + "&prefix=" + url.QueryEscape(resource)
	b, err = reviewAfterFetchRetry(ctx, fetch, endpoint)
	if err != nil {
		return false, "RIPEstat ROA ASN validation unavailable: " + err.Error()
	}
	var roaValidation struct {
		Status string `json:"status"`
		Data   struct {
			Status string `json:"status"`
			Prefix string `json:"prefix"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &roaValidation) != nil || roaValidation.Status != "ok" || roaValidation.Data.Status != "valid" || roaValidation.Data.Prefix != resource {
		return false, "specified ROA ASN no longer authorizes PREFIX"
	}
	return true, ""
}

func reviewAfterSnapshotHTTPFetcher(client *http.Client) ReviewAfterSnapshotFetcher {
	return func(ctx context.Context, endpoint string) (io.ReadCloser, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json, text/plain")
		req.Header.Set("User-Agent", "Geoip-ru-server-geoip-ctl/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			return nil, fmt.Errorf("snapshot HTTP status %s", resp.Status)
		}
		return resp.Body, nil
	}
}

func reviewAfterCompareRKNSnapshot(path string, stream io.Reader) (int, []string, error) {
	rows, header, err := readReviewAfterTSV(path)
	if err != nil {
		return 0, nil, err
	}
	idx := reviewAfterHeaderIndex(header)
	cidrCol, ok := idx["CIDR"]
	if !ok {
		return 0, nil, fmt.Errorf("RKN table missing CIDR column")
	}
	candidates := make([]netip.Prefix, len(rows))
	blocked := make([]bool, len(rows))
	exact := make(map[netip.Addr][]int, len(rows))
	for i, row := range rows {
		p, err := netip.ParsePrefix(strings.TrimSpace(row[cidrCol]))
		if err != nil {
			return 0, nil, fmt.Errorf("RKN row %d invalid CIDR", i+2)
		}
		candidates[i] = p.Masked()
		if p.Bits() == p.Addr().BitLen() {
			exact[p.Addr()] = append(exact[p.Addr()], i)
		}
	}
	dec := json.NewDecoder(stream)
	tok, err := dec.Token()
	if err != nil {
		return 0, nil, fmt.Errorf("decode snapshot: %w", err)
	}
	if tok != json.Delim('{') {
		return 0, nil, fmt.Errorf("snapshot root must be an object")
	}
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return 0, nil, fmt.Errorf("decode snapshot key: %w", err)
		}
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('[') {
			return 0, nil, fmt.Errorf("snapshot date value must be an array")
		}
		for dec.More() {
			var entry struct {
				IPs []string `json:"ips"`
			}
			if err := dec.Decode(&entry); err != nil {
				return 0, nil, fmt.Errorf("decode snapshot entry: %w", err)
			}
			for _, raw := range entry.IPs {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
					p = p.Masked()
					for i, candidate := range candidates {
						if prefixesOverlap(p, candidate) {
							blocked[i] = true
						}
					}
					continue
				}
				addr, err := netip.ParseAddr(strings.TrimSpace(raw))
				if err != nil {
					continue
				}
				for _, i := range exact[addr] {
					blocked[i] = true
				}
				for i, candidate := range candidates {
					if candidate.Bits() < candidate.Addr().BitLen() && candidate.Contains(addr) {
						blocked[i] = true
					}
				}
			}
		}
		if _, err := dec.Token(); err != nil {
			return 0, nil, fmt.Errorf("close snapshot date array: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return 0, nil, fmt.Errorf("close snapshot root: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return 0, nil, fmt.Errorf("unexpected trailing snapshot data")
		}
		return 0, nil, fmt.Errorf("trailing snapshot data: %w", err)
	}
	count := 0
	unblocked := make([]string, 0)
	for i, isBlocked := range blocked {
		if isBlocked {
			count++
		} else {
			unblocked = append(unblocked, candidates[i].String())
		}
	}
	sort.Strings(unblocked)
	return count, unblocked, nil
}

func prefixesOverlap(a, b netip.Prefix) bool {
	if a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

func verifyReviewAfterEntry(ctx context.Context, fetch ReviewAfterFetcher, item reviewAfterPending, globalASNs map[string]bool, datSpaces map[string]ipset.Space) ReviewAfterEntry {
	entry := item.entry
	if item.spec.noOriginManual {
		if datSpaces == nil {
			entry.Status = "NEEDS_MANUAL_REVIEW"
			entry.Reason = "routing fixture verification requires --dat"
			return entry
		}
		addr, err := netip.ParseAddr(entry.Prefix)
		if err != nil {
			entry.Status = "NEEDS_MANUAL_REVIEW"
			entry.Reason = "invalid routing fixture address"
			return entry
		}
		ru, private := reviewAfterSpaceContains(datSpaces["RU"], addr), reviewAfterSpaceContains(datSpaces["PRIVATE"], addr)
		want := strings.ToUpper(strings.TrimSpace(item.row[reviewAfterHeaderIndex(item.header)["expected"]]))
		got := "PROXY"
		if private {
			got = "PRIVATE"
		} else if ru {
			got = "DIRECT"
		}
		if got != want {
			entry.Status = "NEEDS_MANUAL_REVIEW"
			entry.Reason = fmt.Sprintf("DAT route %s does not match expected %s", got, want)
			return entry
		}
		entry.Status = "RENEWABLE"
		return entry
	}
	asnRaw := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(entry.OriginASN)), "AS")
	want, err := strconv.ParseUint(asnRaw, 10, 32)
	if err != nil || want == 0 {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		entry.Reason = "invalid or missing pinned origin ASN"
		return entry
	}
	prefix, err := netip.ParsePrefix(entry.Prefix)
	if err != nil {
		if addr, e := netip.ParseAddr(entry.Prefix); e == nil {
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			entry.Status = "NEEDS_MANUAL_REVIEW"
			entry.Reason = "invalid prefix"
			return entry
		}
	}
	if prefix != prefix.Masked() {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		entry.Reason = "prefix is not canonical"
		return entry
	}
	resource := prefix.String()
	endpoint := "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + url.QueryEscape(resource)
	raw, err := reviewAfterFetchRetry(ctx, fetch, endpoint)
	if err != nil {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		entry.Reason = "RIPEstat unavailable: " + err.Error()
		return entry
	}
	var doc struct {
		Status string `json:"status"`
		Data   struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN uint32 `json:"asn"`
			} `json:"asns"`
		} `json:"data"`
	}
	unmarshalErr := json.Unmarshal(raw, &doc)
	respPrefix, parseErr := netip.ParsePrefix(doc.Data.Resource)
	if unmarshalErr != nil || parseErr != nil || doc.Status != "ok" || respPrefix != respPrefix.Masked() || respPrefix.Addr().Is4() != prefix.Addr().Is4() || respPrefix.Bits() > prefix.Bits() || !respPrefix.Contains(prefix.Addr()) {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		entry.Reason = "invalid RIPEstat response"
		return entry
	}
	same := len(doc.Data.ASNs) == 1 && doc.Data.ASNs[0].ASN == uint32(want)
	if len(doc.Data.ASNs) == 0 && respPrefix == prefix {
		if reason := reviewAfterMoreSpecifics(ctx, fetch, prefix, uint32(want)); reason != "" {
			entry.Status = "NEEDS_MANUAL_REVIEW"
			entry.Reason = reason
			return entry
		}
		same = true
	}
	if !same {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		switch len(doc.Data.ASNs) {
		case 0:
			entry.Reason = "RIPEstat reports no announced origin ASN"
		case 1:
			entry.Reason = fmt.Sprintf("RIPEstat origin changed from AS%d to AS%d", want, doc.Data.ASNs[0].ASN)
		default:
			entry.Reason = fmt.Sprintf("RIPEstat reports multiple origin ASNs (MOAS): %d", len(doc.Data.ASNs))
		}
		return entry
	}
	if globalASNs[strconv.FormatUint(want, 10)] {
		entry.Status = "NEEDS_MANUAL_REVIEW"
		entry.Reason = "origin ASN is listed in v41-global-infrastructure-asns.tsv"
		return entry
	}
	entry.Status = "RENEWABLE"
	return entry
}

func reviewAfterMoreSpecifics(ctx context.Context, fetch ReviewAfterFetcher, prefix netip.Prefix, want uint32) string {
	endpoint := "https://stat.ripe.net/data/routing-status/data.json?resource=" + url.QueryEscape(prefix.String())
	raw, err := reviewAfterFetchRetry(ctx, fetch, endpoint)
	if err != nil {
		return "RIPEstat routing-status unavailable: " + err.Error()
	}
	var doc struct {
		Status string `json:"status"`
		Data   struct {
			Resource      string `json:"resource"`
			MoreSpecifics []struct {
				Prefix string `json:"prefix"`
				Origin uint32 `json:"origin"`
			} `json:"more_specifics"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Status != "ok" || doc.Data.Resource != prefix.String() {
		return "invalid RIPEstat routing-status response"
	}
	var covered []netip.Prefix
	for _, route := range doc.Data.MoreSpecifics {
		p, err := netip.ParsePrefix(route.Prefix)
		if err != nil || p != p.Masked() || p.Addr().Is4() != prefix.Addr().Is4() || p.Bits() <= prefix.Bits() || !prefix.Contains(p.Addr()) {
			continue
		}
		if route.Origin != want {
			return fmt.Sprintf("RIPEstat more-specific %s has conflicting origin AS%d (expected AS%d; possible MOAS)", p, route.Origin, want)
		}
		covered = append(covered, p)
	}
	space, err := ipset.FromPrefixes(covered)
	if err != nil {
		return "invalid RIPEstat more-specific prefixes"
	}
	target, err := ipset.FromPrefixes([]netip.Prefix{prefix})
	if err != nil || !target.Subtract(space).IsEmpty() {
		return "RIPEstat more-specifics do not fully cover prefix"
	}
	return ""
}

func reviewAfterSpaceContains(space ipset.Space, addr netip.Addr) bool {
	if addr.Is4() {
		return space.V4.ContainsAddr(addr)
	}
	return space.V6.ContainsAddr(addr)
}

func readReviewAfterGlobalASNs(path string) (map[string]bool, error) {
	rows, header, err := readReviewAfterTSV(path)
	if err != nil {
		return nil, err
	}
	idx := reviewAfterHeaderIndex(header)
	col, ok := idx["ASN"]
	if !ok {
		return nil, fmt.Errorf("%s missing ASN column", path)
	}
	out := map[string]bool{}
	for _, row := range rows {
		v := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(row[col])), "AS")
		if n, e := strconv.ParseUint(v, 10, 32); e == nil && n > 0 {
			out[strconv.FormatUint(n, 10)] = true
		}
	}
	return out, nil
}

func reviewAfterHTTPFetcher(client *http.Client) ReviewAfterFetcher {
	var limiterMu sync.Mutex
	limiters := map[string]*reviewAfterRateLimiter{}
	limiterFor := func(host string) *reviewAfterRateLimiter {
		limiterMu.Lock()
		defer limiterMu.Unlock()
		if limiters[host] == nil {
			limiters[host] = &reviewAfterRateLimiter{interval: reviewAfterRequestInterval}
		}
		return limiters[host]
	}
	return func(parent context.Context, endpoint string) ([]byte, error) {
		u, err := url.Parse(endpoint)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid endpoint URL")
		}
		limiter := limiterFor(u.Host)
		var last error
		for attempt := 0; attempt < 4; attempt++ {
			if err := limiter.wait(parent); err != nil {
				return nil, err
			}
			ctx, cancel := context.WithTimeout(parent, 15*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				cancel()
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "Geoip-ru-server-geoip-ctl/1.0")
			resp, err := client.Do(req)
			if err != nil {
				last = err
				cancel()
			} else {
				b, e := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024+1))
				resp.Body.Close()
				status := resp.StatusCode
				cancel()
				if e == nil && len(b) <= 4*1024*1024 && status == http.StatusOK {
					return b, nil
				}
				if e != nil {
					last = e
				} else if status != 429 && status < 500 {
					return nil, fmt.Errorf("HTTP %d", status)
				} else {
					last = fmt.Errorf("HTTP %d", status)
				}
			}
			if attempt < 3 {
				backoff := 250 * time.Millisecond * time.Duration(1<<attempt)
				if backoff > 2*time.Second {
					backoff = 2 * time.Second
				}
				select {
				case <-parent.Done():
					return nil, parent.Err()
				case <-time.After(backoff):
				}
			}
		}
		return nil, last
	}
}

type reviewAfterRateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func (l *reviewAfterRateLimiter) wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	start := now
	if l.next.After(start) {
		start = l.next
	}
	l.next = start.Add(l.interval)
	l.mu.Unlock()
	if d := time.Until(start); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func reviewAfterFetchRetry(ctx context.Context, fetch ReviewAfterFetcher, url string) ([]byte, error) {
	return fetch(ctx, url)
}

func addrAtOrBefore(a, b netip.Addr) bool { return a.Compare(b) <= 0 }

func prefixLastAddress(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	width := a.BitLen()
	var raw []byte
	if width == 32 {
		v := a.As4()
		raw = v[:]
	} else {
		v := a.As16()
		raw = v[:]
	}
	for bit := p.Bits(); bit < width; bit++ {
		raw[bit/8] |= 1 << (7 - uint(bit%8))
	}
	if width == 32 {
		var v [4]byte
		copy(v[:], raw)
		return netip.AddrFrom4(v)
	}
	var v [16]byte
	copy(v[:], raw)
	return netip.AddrFrom16(v)
}
func reviewAfterHeaderIndex(h []string) map[string]int {
	m := map[string]int{}
	for i, v := range h {
		m[v] = i
	}
	return m
}
func readReviewAfterTSV(path string) ([][]string, []string, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	h, e := r.Read()
	if e != nil {
		return nil, nil, e
	}
	rows, e := r.ReadAll()
	if e != nil {
		return nil, nil, e
	}
	for i, row := range rows {
		if len(row) != len(h) {
			return nil, nil, fmt.Errorf("%s row %d has %d columns, want %d", path, i+2, len(row), len(h))
		}
	}
	for _, s := range reviewAfterFiles {
		if filepath.Base(path) == s.name {
			idx := reviewAfterHeaderIndex(h)
			for _, col := range []string{s.key, s.date, s.asn, s.checked, s.registrationURL, s.country} {
				if col != "" {
					if _, ok := idx[col]; !ok {
						return nil, nil, fmt.Errorf("%s missing column %s", path, col)
					}
				}
			}
		}
	}
	return rows, h, nil
}
func writeReviewAfterTSV(path string, h []string, rows [][]string) error {
	tmp := path + ".review-after.tmp"
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if e != nil {
		return e
	}
	w := csv.NewWriter(f)
	w.Comma = '\t'
	err := w.Write(h)
	if err == nil {
		err = w.WriteAll(rows)
		w.Flush()
		if w.Error() != nil {
			err = w.Error()
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
func reviewAfterRKNFreshness(path string, asOf time.Time) (RKNFreshness, error) {
	rows, h, e := readReviewAfterTSV(path)
	if e != nil {
		return RKNFreshness{}, e
	}
	idx := reviewAfterHeaderIndex(h)
	col, ok := idx["CHECKED_ON"]
	if !ok {
		return RKNFreshness{}, fmt.Errorf("RKN table missing CHECKED_ON")
	}
	out := RKNFreshness{Rows: len(rows), UnblockedCandidates: []string{}}
	var min, max time.Time
	for n, row := range rows {
		d, e := time.Parse(time.DateOnly, row[col])
		if e != nil {
			return out, fmt.Errorf("RKN row %d invalid CHECKED_ON", n+2)
		}
		if min.IsZero() || d.Before(min) {
			min = d
		}
		if max.IsZero() || d.After(max) {
			max = d
		}
		if d.Before(asOf.UTC().AddDate(0, 0, -45)) {
			out.OlderThan45Days++
		}
	}
	if !min.IsZero() {
		out.MinCheckedOn = min.Format(time.DateOnly)
		out.MaxCheckedOn = max.Format(time.DateOnly)
	}
	return out, nil
}
func mustReviewAfterDate(s string) time.Time { t, _ := time.Parse(time.DateOnly, s); return t }
