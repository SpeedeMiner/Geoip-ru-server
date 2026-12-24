package gate

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const minHostFeedApproved = 10_000

// CorporateReviewOptions configures RunCorporateReview.
type CorporateReviewOptions struct {
	OverridesPath      string
	RetentionPath      string
	OriginsPath        string
	RIRPath            string
	HardPath           string
	CorePath           string
	GeoIPPath          string
	PreviousGeoIPPath  string
	ArchivePath        string
	IPListPath         string
	IPResolvePath      string
	PolicyManifestPath string
	PolicySHA256       string
	GeographicIPv4Path string
	GeographicIPv6Path string
	CorporateBYOIPPath string
	OutputPath         string
	SummaryPath        string
	Today              time.Time
}

type reviewRow struct {
	Prefix                 string            `json:"prefix"`
	ASN                    *string           `json:"asn"`
	Sources                map[string]string `json:"sources"`
	BYOIPCompany           string            `json:"byoip_company,omitempty"`
	DaysToReview           int               `json:"days_to_review"`
	DueStatus              string            `json:"due_status"`
	SelectedOriginOrStatic bool              `json:"selected_origin_or_static_cover"`
	RIRCover               bool              `json:"rir_cover"`
	HardOverlapAddresses   uint64            `json:"hard_overlap_addresses"`
	FinalRUCover           bool              `json:"final_ru_cover"`
	IPverseExactOrigin     string            `json:"ipverse_exact_origin,omitempty"`
	HardConflictStatus     string            `json:"hard_conflict_status,omitempty"`
	PolicyResult           string            `json:"policy_result,omitempty"`
	DNSConflictStatus      string            `json:"dns_conflict_status"`
	DNSConflictSources     map[string]string `json:"dns_conflict_sources"`
}

func prefixSpaceCover(p netip.Prefix, sp ipset.Space) bool {
	target, _ := ipset.FromPrefixes([]netip.Prefix{p})
	return target.Subtract(sp).IsEmpty()
}

func prefixSpaceOverlapStr(p netip.Prefix, sp ipset.Space) string {
	target, _ := ipset.FromPrefixes([]netip.Prefix{p})
	ov := target.Intersect(sp)
	if p.Addr().Is4() {
		return ov.V4.Count()
	}
	return ov.V6.Count()
}

func fragmentationStats(sp ipset.Space) map[string]any {
	v4 := sp.V4.ToCIDRs()
	v6 := sp.V6.ToCIDRs()
	small := 0
	for _, p := range v4 {
		if p.Bits() >= 24 && p.Bits() <= 32 {
			small++
		}
	}
	share := 0.0
	if len(v4) > 0 {
		share = float64(small) / float64(len(v4))
	}
	return map[string]any{
		"ipv4": map[string]any{
			"cidrs":             len(v4),
			"prefixes_24_to_32": small,
			"share_24_to_32":    share,
		},
		"ipv6": map[string]any{
			"cidrs": len(v6),
		},
	}
}

func freshDNSFeed(path string) (ipset.Space, bool) {
	if path == "" {
		return ipset.Space{}, false
	}
	nets, lines, invalid, err := replay.ReadBlockedFeed(path)
	if err != nil {
		return ipset.Space{}, false
	}
	var hosts []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, p := range nets {
		if p.Bits() == p.Addr().BitLen() && !seen[p] {
			seen[p] = true
			hosts = append(hosts, p)
		}
	}
	lim := int(float64(lines) * 0.001)
	if lim < 10 {
		lim = 10
	}
	if len(hosts) < minHostFeedApproved || invalid > lim {
		return ipset.Space{}, false
	}
	sp, err := ipset.FromPrefixes(hosts)
	if err != nil {
		return ipset.Space{}, false
	}
	return sp, true
}

func allowNegativeFromPolicy(policyPath, expectedDigest, feedPath string) bool {
	if policyPath == "" || expectedDigest == "" || feedPath == "" {
		return false
	}
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return false
	}
	gotPolSHA, err := replay.SHA256FileHex(policyPath)
	if err != nil || gotPolSHA != expectedDigest {
		return false
	}
	feedSHA, err := replay.SHA256FileHex(feedPath)
	if err != nil {
		return false
	}
	var policyDoc struct {
		PredecessorReleaseSHA string `json:"predecessor_release_sha"`
		SourceHealth          struct {
			Contract              string `json:"contract"`
			PublicationAllowed    bool   `json:"publication_allowed"`
			PredecessorReleaseSHA string `json:"predecessor_release_sha"`
			IntegrityStatus       string `json:"integrity_status"`
			RoutingCriticalStatus string `json:"routing_critical_status"`
			AdvisoryStatus        string `json:"advisory_status"`
			DegradedSources       []any  `json:"degraded_sources"`
			AdvisoryBaselines     map[string]struct {
				LastObservedSHA256 string `json:"last_observed_sha256"`
				LastHealthySHA256  string `json:"last_healthy_sha256"`
			} `json:"advisory_baselines"`
		} `json:"source_health"`
	}
	if err := json.Unmarshal(raw, &policyDoc); err != nil {
		return false
	}
	sh := policyDoc.SourceHealth
	item, ok := sh.AdvisoryBaselines["antifilter-ip.lst"]
	return ok &&
		sh.Contract == "F-043-v2" &&
		sh.PublicationAllowed &&
		sh.PredecessorReleaseSHA == policyDoc.PredecessorReleaseSHA &&
		sh.IntegrityStatus == "PASS" &&
		sh.RoutingCriticalStatus == "PASS" &&
		sh.AdvisoryStatus == "PASS" &&
		len(sh.DegradedSources) == 0 &&
		item.LastObservedSHA256 == item.LastHealthySHA256 &&
		item.LastHealthySHA256 == feedSHA
}

// RunCorporateReview computes dated review rows, fragmentation delta, CORE loss, and writes JSON + summary.
func RunCorporateReview(opts CorporateReviewOptions, stdout io.Writer) error {
	today := opts.Today
	if today.IsZero() {
		today = time.Now().UTC()
	}
	today = today.UTC().Truncate(24 * time.Hour)

	datRaw, err := os.ReadFile(opts.GeoIPPath)
	if err != nil {
		return err
	}
	cats, err := emit.DecodeDAT(datRaw)
	if err != nil {
		return err
	}
	currentRU, privateSp := cats["RU"], cats["PRIVATE"]

	origList, err := readCIDRList(opts.OriginsPath, true)
	if err != nil {
		return err
	}
	originsSp, _ := ipset.FromPrefixes(origList)

	rirList, _, err := readFirstColumnTSVPrefixes(opts.RIRPath)
	if err != nil {
		return err
	}
	rirSp, _ := ipset.FromPrefixes(rirList)

	hardList, err := readCIDRList(opts.HardPath, true)
	if err != nil {
		return err
	}
	hardSp, _ := ipset.FromPrefixes(hardList)

	overrides, err := replay.ReadStaticOverrides(opts.OverridesPath)
	if err != nil {
		return err
	}
	byMap := map[string]*reviewRow{}
	for pfx, ov := range overrides {
		asn := fmt.Sprintf("AS%d", ov.ASN)
		byMap[pfx] = &reviewRow{
			Prefix:  pfx,
			ASN:     &asn,
			Sources: map[string]string{"static": ov.ReviewAfter},
		}
	}

	retRaw, err := os.ReadFile(opts.RetentionPath)
	if err != nil {
		return err
	}
	rr := csv.NewReader(strings.NewReader(string(retRaw)))
	rr.Comma = '\t'
	rHdr, err := rr.Read()
	if err != nil || len(rHdr) != 3 || rHdr[0] != "prefix" || rHdr[1] != "previous_release" || rHdr[2] != "review_on" {
		return errors.New("unexpected retention schema")
	}
	for {
		rec, rerr := rr.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil || len(rec) != 3 {
			return errors.New("unexpected retention row")
		}
		p, perr := netip.ParsePrefix(rec[0])
		if perr != nil || p != p.Masked() {
			return fmt.Errorf("invalid retention prefix %q", rec[0])
		}
		if _, derr := time.Parse(time.DateOnly, rec[2]); derr != nil {
			return fmt.Errorf("invalid retention date %q", rec[2])
		}
		key := p.String()
		row, ok := byMap[key]
		if !ok {
			row = &reviewRow{Prefix: key, Sources: map[string]string{}}
			byMap[key] = row
		}
		row.Sources["retention"] = rec[2]
	}

	if opts.CorporateBYOIPPath != "" {
		_, bRows, berr := readFirstColumnTSVPrefixes(opts.CorporateBYOIPPath)
		if berr == nil {
			for _, br := range bRows {
				key := br["prefix"]
				row, ok := byMap[key]
				if !ok {
					row = &reviewRow{Prefix: key, Sources: map[string]string{}}
					byMap[key] = row
				}
				row.Sources["corporate_byoip"] = br["review_after"]
				row.BYOIPCompany = br["company"]
			}
		}
	}

	keys := make([]string, 0, len(byMap))
	for k := range byMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*reviewRow, 0, len(keys))
	wantedASNs := map[uint32]bool{}
	for _, k := range keys {
		row := byMap[k]
		p := netip.MustParsePrefix(row.Prefix)
		minDays := 0
		first := true
		for _, dStr := range row.Sources {
			d, _ := time.Parse(time.DateOnly, dStr)
			days := int(d.UTC().Truncate(24*time.Hour).Sub(today) / (24 * time.Hour))
			if first || days < minDays {
				minDays = days
				first = false
			}
		}
		row.DaysToReview = minDays
		if minDays <= 0 {
			row.DueStatus = "due"
		} else if minDays <= 7 {
			row.DueStatus = "soon"
		} else {
			row.DueStatus = "later"
		}
		row.SelectedOriginOrStatic = prefixSpaceCover(p, originsSp)
		row.RIRCover = prefixSpaceCover(p, rirSp)
		ovStr := prefixSpaceOverlapStr(p, hardSp)
		ovVal, _ := strconv.ParseUint(ovStr, 10, 64)
		row.HardOverlapAddresses = ovVal
		row.FinalRUCover = prefixSpaceCover(p, currentRU)
		if row.ASN != nil && *row.ASN != "" {
			tok := strings.TrimPrefix(*row.ASN, "AS")
			if v, perr := strconv.ParseUint(tok, 10, 32); perr == nil && v > 0 {
				wantedASNs[uint32(v)] = true
			}
		}
		rows = append(rows, row)
	}

	if opts.ArchivePath != "" {
		observed, oerr := replay.ReadIPverseOrigins(opts.ArchivePath, wantedASNs)
		if oerr != nil {
			return oerr
		}
		for _, row := range rows {
			if row.ASN != nil && *row.ASN != "" {
				v, _ := strconv.ParseUint(strings.TrimPrefix(*row.ASN, "AS"), 10, 32)
				p := netip.MustParsePrefix(row.Prefix)
				fam := 6
				if p.Addr().Is4() {
					fam = 4
				}
				if fams, ok := observed[uint32(v)]; ok && prefixSpaceCover(p, prefixSpaceFromPrefixes(fams[fam])) {
					row.IPverseExactOrigin = "observed"
				} else {
					row.IPverseExactOrigin = "not_observed"
				}
			} else {
				row.IPverseExactOrigin = "unknown_no_asn"
			}
			if row.HardOverlapAddresses > 0 {
				row.HardConflictStatus = "active"
			} else {
				row.HardConflictStatus = "inactive"
			}
			if row.FinalRUCover {
				row.PolicyResult = "fully_direct"
			} else {
				row.PolicyResult = "not_fully_direct"
			}
		}
	}

	negative := allowNegativeFromPolicy(opts.PolicyManifestPath, opts.PolicySHA256, opts.IPListPath)
	ipListSp, ipListOK := freshDNSFeed(opts.IPListPath)
	ipResSp, ipResOK := freshDNSFeed(opts.IPResolvePath)
	for _, row := range rows {
		p := netip.MustParsePrefix(row.Prefix)
		srcs := map[string]string{}
		if !ipListOK {
			srcs["ip.lst"] = "unknown"
		} else if prefixSpaceOverlapStr(p, ipListSp) != "0" {
			srcs["ip.lst"] = "active"
		} else if negative {
			srcs["ip.lst"] = "inactive"
		} else {
			srcs["ip.lst"] = "unknown"
		}
		if !ipResOK {
			srcs["ipresolve.lst"] = "unknown"
		} else if prefixSpaceOverlapStr(p, ipResSp) != "0" {
			srcs["ipresolve.lst"] = "active"
		} else {
			srcs["ipresolve.lst"] = "inactive"
		}
		status := "inactive"
		if srcs["ip.lst"] == "active" || srcs["ipresolve.lst"] == "active" {
			status = "active"
		} else if srcs["ip.lst"] == "unknown" || srcs["ipresolve.lst"] == "unknown" {
			status = "unknown"
		}
		row.DNSConflictStatus = status
		row.DNSConflictSources = srcs
	}

	coreList, err := readCIDRList(opts.CorePath, false)
	if err != nil {
		return err
	}
	coreSp, _ := ipset.FromPrefixes(coreList)
	geoV4, _, err := readFirstColumnTSVPrefixes(opts.GeographicIPv4Path)
	if err != nil {
		return err
	}
	geoV6, _, err := ReadReviewedIPv6Admission(opts.GeographicIPv6Path)
	if err != nil {
		return err
	}
	geoSp, _ := ipset.FromPrefixes(append(geoV4, geoV6...))
	expectedCore := coreSp.Subtract(privateSp)
	lostCore := expectedCore.Subtract(currentRU)
	missingV4CIDRs := make([]string, 0)
	for _, p := range lostCore.V4.ToCIDRs() {
		missingV4CIDRs = append(missingV4CIDRs, p.String())
	}
	missingV6CIDRs := make([]string, 0)
	for _, p := range lostCore.V6.ToCIDRs() {
		missingV6CIDRs = append(missingV6CIDRs, p.String())
	}
	sort.Strings(missingV4CIDRs)
	sort.Strings(missingV6CIDRs)
	coreHard := coreSp.Intersect(hardSp)
	coreGeo := coreSp.Intersect(geoSp)
	coreLoss := map[string]map[string]any{
		"ipv4": {
			"hard_overlap_addresses":       coreHard.V4.Count(),
			"geographic_overlap_addresses": coreGeo.V4.Count(),
			"missing_addresses":            lostCore.V4.Count(),
			"missing_cidrs":                missingV4CIDRs,
		},
		"ipv6": {
			"hard_overlap_addresses":       coreHard.V6.Count(),
			"geographic_overlap_addresses": coreGeo.V6.Count(),
			"missing_addresses":            lostCore.V6.Count(),
			"missing_cidrs":                missingV6CIDRs,
		},
	}

	frag := fragmentationStats(currentRU)
	doc := map[string]any{
		"date_utc":             today.Format(time.DateOnly),
		"review":               rows,
		"core_missing_from_ru": coreLoss,
		"fragmentation":        frag,
		"notes":                "Origin coverage includes static pins and selected ASN union, not proof of current BGP or this exact ASN. RIR coverage is RU/BY/KZ inventory only.",
	}
	if opts.PolicyManifestPath != "" {
		if raw, rerr := os.ReadFile(opts.PolicyManifestPath); rerr == nil {
			var pm map[string]json.RawMessage
			if json.Unmarshal(raw, &pm) == nil {
				if c, ok := pm["corporate_priority_conflicts"]; ok {
					var val any
					if json.Unmarshal(c, &val) == nil {
						doc["corporate_priority_conflicts"] = val
					} else {
						doc["corporate_priority_conflicts"] = "unknown"
					}
				} else {
					doc["corporate_priority_conflicts"] = "unknown"
				}
			}
		} else {
			doc["corporate_priority_conflicts"] = "unknown"
		}
	}
	var prevFrag map[string]any
	var deltaV4, deltaV6 int
	hasDelta := false
	if opts.PreviousGeoIPPath != "" {
		if prevRaw, rerr := os.ReadFile(opts.PreviousGeoIPPath); rerr == nil {
			if pc, derr := emit.DecodeDAT(prevRaw); derr == nil {
				prevFrag = fragmentationStats(pc["RU"])
				doc["previous_fragmentation"] = prevFrag
				deltaV4 = frag["ipv4"].(map[string]any)["cidrs"].(int) - prevFrag["ipv4"].(map[string]any)["cidrs"].(int)
				deltaV6 = frag["ipv6"].(map[string]any)["cidrs"].(int) - prevFrag["ipv6"].(map[string]any)["cidrs"].(int)
				doc["cidr_delta"] = map[string]int{"ipv4": deltaV4, "ipv6": deltaV6}
				hasDelta = true
			}
		}
	}
	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	outBytes = append(outBytes, '\n')
	if err := os.WriteFile(opts.OutputPath, outBytes, 0o644); err != nil {
		return err
	}

	f4 := frag["ipv4"].(map[string]any)
	f6 := frag["ipv6"].(map[string]any)
	var lines []string
	lines = append(lines, "## Dated route reviews and fragmentation", "")
	lines = append(lines, fmt.Sprintf("IPv4 CIDRs: %d; /24–/32: %d (%.2f%%). IPv6 CIDRs: %d.",
		f4["cidrs"].(int), f4["prefixes_24_to_32"].(int), f4["share_24_to_32"].(float64)*100, f6["cidrs"].(int)))
	if hasDelta {
		bf4 := prevFrag["ipv4"].(map[string]any)
		lines = append(lines, fmt.Sprintf("CIDR delta vs previous release: IPv4=%+d, IPv6=%+d; /24–/32 share=%.2f%% → %.2f%%.",
			deltaV4, deltaV6, bf4["share_24_to_32"].(float64)*100, f4["share_24_to_32"].(float64)*100))
	} else {
		lines = append(lines, "Previous verified release unavailable; fragmentation delta unknown.")
	}
	lines = append(lines, fmt.Sprintf("CORE address-space missing from RU after PRIVATE: IPv4=%s, IPv6=%s. See artifact for exact prefixes.",
		coreLoss["ipv4"]["missing_addresses"], coreLoss["ipv6"]["missing_addresses"]))
	for _, fam := range []string{"ipv4", "ipv6"} {
		vals := coreLoss[fam]
		lines = append(lines, fmt.Sprintf("%s CORE overlaps: hard=%s, geographic=%s addresses.",
			fam, vals["hard_overlap_addresses"], vals["geographic_overlap_addresses"]))
	}
	for _, row := range rows {
		if row.DueStatus != "later" {
			lines = append(lines, fmt.Sprintf("- %s: %s; hard overlap addresses=%d; DNS conflict=%s; policy result=%s",
				row.Prefix, row.DueStatus, row.HardOverlapAddresses, row.DNSConflictStatus, row.PolicyResult))
		}
	}
	lines = append(lines, "Selected-origin/static union and regional RIR coverage do not prove ownership or exact-origin attribution. No routes changed.")
	summaryText := strings.Join(lines, "\n") + "\n"
	if stdout != nil {
		_, _ = io.WriteString(stdout, summaryText)
	}
	if opts.SummaryPath != "" {
		sf, err := os.OpenFile(opts.SummaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, werr := io.WriteString(sf, summaryText)
		cerr := sf.Close()
		if werr != nil || cerr != nil {
			return errors.Join(werr, cerr)
		}
	}
	return nil
}

func prefixSpaceFromPrefixes(list []netip.Prefix) ipset.Space {
	sp, _ := ipset.FromPrefixes(list)
	return sp
}
