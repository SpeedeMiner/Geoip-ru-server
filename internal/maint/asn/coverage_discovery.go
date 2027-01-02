package asn

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

// Priority selection directions for Step 3 coverage discovery.
const (
	PriorityForeignRegisteredRU     = "FOREIGN_REGISTERED_RU_COMPANY"
	PriorityBankMarketplaceGov      = "BANK_MARKETPLACE_GOV"
	PriorityRUCloud                 = "RU_CLOUD"
	PriorityBYOIPLeased             = "BYOIP_LEASED_PREFIX"
	PriorityRegionalOperator        = "REGIONAL_OPERATOR"
	PriorityRUCDNDDOS               = "RU_CDN_DDOS"
	PriorityKnownASNNewAnnouncement = "KNOWN_ASN_NEW_ANNOUNCEMENT"
)

var priorityRanks = map[string]int{
	PriorityForeignRegisteredRU:     1,
	PriorityBankMarketplaceGov:      2,
	PriorityRUCloud:                 3,
	PriorityBYOIPLeased:             4,
	PriorityRegionalOperator:        5,
	PriorityRUCDNDDOS:               6,
	PriorityKnownASNNewAnnouncement: 7,
}

var (
	sharedHostingRe    = regexp.MustCompile(`(?i)\b(shared hosting|web hosting|virtual hosting|reseller hosting|hosting provider|vps|vds|colocation|dedicated server)\b`)
	bankMarketGovRe    = regexp.MustCompile(`(?i)\b(bank|sber|vtb|tinkoff|t-bank|alfabank|gazprombank|raiffeisen|marketplace|ozon|wildberries|avito|yandex market|megamarket|gosuslugi|gov|state corporation|government|ministry|tax|cbr|pension|rostelecom-gov|e-gov)\b`)
	ruCloudRe          = regexp.MustCompile(`(?i)\b(yandex[\s.]?cloud|selectel|vk cloud|cloud\.ru|sbercloud|mcs\.mail\.ru|mts cloud|timeweb cloud|beget cloud|reg\.ru cloud|o2 cloud|cognitive cloud|cloudstack)\b`)
	ruCDNDDOSRe        = regexp.MustCompile(`(?i)\b(cdn|content delivery|qrator|stormwall|ddos-guard|ngenix|cdnvideo|edgecenter|servicepipe|variti|ddos)\b`)
	regionalOperatorRe = regexp.MustCompile(`(?i)\b(telecom|telecommunication|broadband|isp|operator|cable|dsl|regional|rostelecom|mts|megafon|beeline|er-telecom|dom\.ru|ttk|transtelecom|tattelecom|bashinformsvyaz|ufanet|sibset|skynet|netbynet|akado)\b`)
)

// DiscoveryCandidateInput is an advisory discovery candidate produced by one
// or more Step 3 discovery sources. It never mutates production registries.
type DiscoveryCandidateInput struct {
	ASN                uint32   `json:"asn"`
	Organization       string   `json:"organization,omitempty"`
	PresumedGroup      string   `json:"presumed_group,omitempty"`
	Country            string   `json:"country,omitempty"`
	Description        string   `json:"description,omitempty"`
	PeeringDBType      string   `json:"peeringdb_type,omitempty"`
	IPv4Prefixes       []string `json:"ipv4_prefixes,omitempty"`
	IPv6Prefixes       []string `json:"ipv6_prefixes,omitempty"`
	DiscoverySources   []string `json:"discovery_sources,omitempty"`
	DiscoveryReasons   []string `json:"discovery_reasons,omitempty"`
	PreviousOrigins    []uint32 `json:"previous_origins,omitempty"`
	IsKnownASN         bool     `json:"is_known_asn,omitempty"`
	IsBYOIPOrLeased    bool     `json:"is_byoip_or_leased,omitempty"`
	IsRussianIXPMember bool     `json:"is_russian_ixp_member,omitempty"`
	IsCorporateRelated bool     `json:"is_corporate_related,omitempty"`
	AutomaticAdmission bool     `json:"automatic_admission"`
}

// DiscoveryEvaluation captures the deterministic post-exclusion value
// assessment for a discovery candidate.
type DiscoveryEvaluation struct {
	ASN                uint32         `json:"asn"`
	Organization       string         `json:"organization,omitempty"`
	PresumedGroup      string         `json:"presumed_group,omitempty"`
	RecommendedClass   string         `json:"recommended_class"`
	AdmissionMode      string         `json:"admission_mode"`
	ClassificationOnly bool           `json:"classification_only"`
	DirectAuthority    bool           `json:"direct_authority"`
	Disposition        string         `json:"disposition"`
	LifecycleStatus    string         `json:"lifecycle_status"`
	MonitoringMode     string         `json:"monitoring_mode,omitempty"`
	PREligible         bool           `json:"pr_eligible"`
	NoisyPRSuppressed  bool           `json:"noisy_pr_suppressed"`
	AutomaticAdmission bool           `json:"automatic_admission"`
	PriorityCategories []string       `json:"priority_categories"`
	PriorityRank       int            `json:"priority_rank"`
	NetUncoveredV4     string         `json:"net_uncovered_v4_ips,omitempty"`
	NetUncoveredV6     string         `json:"net_uncovered_v6_ips,omitempty"`
	Coverage           map[string]any `json:"coverage"`
	Reason             string         `json:"reason"`
}

// ClassifyDiscoveryPriority maps a candidate to one or more of the 7 Step 3
// priority directions and returns its best priority rank (1..7, or 99).
func ClassifyDiscoveryPriority(in DiscoveryCandidateInput) ([]string, int) {
	catSet := map[string]bool{}
	country := researchCountry(in.Country)
	blob := strings.Join([]string{in.Organization, in.PresumedGroup, in.Description, strings.Join(in.DiscoveryReasons, " ")}, " ")

	hasForeignIXP := false
	hasRUIXP := in.IsRussianIXPMember
	hasKnownRoute := in.IsKnownASN
	for _, src := range in.DiscoverySources {
		if strings.HasPrefix(src, "peeringdb:ixp:") {
			hasForeignIXP = true
		}
		if strings.HasPrefix(src, "peeringdb:ru-ixp-member:") {
			hasRUIXP = true
		}
		if strings.HasSuffix(src, ":new-route") && in.IsKnownASN {
			hasKnownRoute = true
		}
	}

	isBankMarketGov := bankMarketGovRe.MatchString(blob)
	isRUCloud := ruCloudRe.MatchString(blob)
	isSharedHost := isSharedHostingCandidate(in)

	if (country != "" && !ixpRegionalCountry(country)) && (hasForeignIXP || in.IsCorporateRelated || in.PresumedGroup != "") {
		catSet[PriorityForeignRegisteredRU] = true
	}
	if isBankMarketGov {
		catSet[PriorityBankMarketplaceGov] = true
	}
	if isRUCloud {
		catSet[PriorityRUCloud] = true
	}
	if in.IsBYOIPOrLeased {
		catSet[PriorityBYOIPLeased] = true
	}
	if regionalOperatorRe.MatchString(blob) || in.PeeringDBType == "Cable/DSL/ISP" || in.PeeringDBType == "NSP" || (hasRUIXP && ixpRegionalCountry(country) && !isBankMarketGov && !isRUCloud && !isSharedHost) {
		catSet[PriorityRegionalOperator] = true
	}
	if ruCDNDDOSRe.MatchString(blob) {
		catSet[PriorityRUCDNDDOS] = true
	}
	if hasKnownRoute && len(in.IPv4Prefixes)+len(in.IPv6Prefixes) > 0 {
		catSet[PriorityKnownASNNewAnnouncement] = true
	}

	categories := sortedKeys(catSet)
	rank := 99
	for _, c := range categories {
		if r, ok := priorityRanks[c]; ok && r < rank {
			rank = r
		}
	}
	return categories, rank
}

func isSharedHostingCandidate(in DiscoveryCandidateInput) bool {
	blob := strings.Join([]string{in.Organization, in.Description, strings.Join(in.DiscoveryReasons, " ")}, " ")
	return sharedHostingRe.MatchString(blob)
}

func isGenericRIRMaintainer(handle string) bool {
	upper := strings.ToUpper(strings.TrimSpace(handle))
	for _, prefix := range []string{"RIPE-NCC-", "ARIN-", "APNIC-", "LACNIC-", "AFRINIC-"} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// DiscoverRIPERelatedStructures discovers subsidiary ORG objects controlled by
// a maintainer handle in the RIPE Database, then traverses aut-num objects
// linked to each subsidiary ORG. Strictly advisory (automatic_admission=false).
func DiscoverRIPERelatedStructures(ctx context.Context, mntHandle, group string, known, guards map[uint32]bool, fetch auditJSONFetcher) ([]DiscoveryCandidateInput, []string, error) {
	handle := strings.ToUpper(strings.TrimSpace(mntHandle))
	if handle == "" || !discoveryHandle.MatchString(handle) || isGenericRIRMaintainer(handle) {
		return []DiscoveryCandidateInput{}, []string{}, nil
	}
	if ctx.Err() != nil {
		return nil, []string{"budget expired"}, ctx.Err()
	}
	warnings := []string{}
	qOrg := url.Values{"inverse-attribute": {"mnt-by"}, "type-filter": {"organisation"}, "query-string": {handle}}
	doc, err := fetch("https://rest.db.ripe.net/search.json?" + qOrg.Encode())
	if err != nil || doc == nil {
		return nil, []string{handle + " inverse organisation lookup unavailable"}, fmt.Errorf("RIPE DB org lookup for %s: %w", handle, err)
	}
	objects, _ := doc["objects"].(map[string]any)
	rows, ok := objects["object"].([]any)
	if !ok {
		return []DiscoveryCandidateInput{}, warnings, nil
	}
	if len(rows) > 100 {
		warnings = append(warnings, fmt.Sprintf("%s manages >100 organisation objects; skipped as generic maintainer", handle))
		return []DiscoveryCandidateInput{}, warnings, nil
	}

	orgNames := map[string]string{}
	orgCountries := map[string]string{}
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row["type"] != "organisation" {
			continue
		}
		primary, _ := row["primary-key"].(map[string]any)
		pkAttrs, _ := primary["attribute"].([]any)
		if len(pkAttrs) != 1 {
			continue
		}
		pk, _ := pkAttrs[0].(map[string]any)
		orgHandle := strings.ToUpper(strings.TrimSpace(researchText(pk["value"])))
		if pk["name"] != "organisation" || discoveryORG.FindString(orgHandle) != orgHandle {
			continue
		}
		attrs, _ := row["attributes"].(map[string]any)
		items, _ := attrs["attribute"].([]any)
		mntMatched := false
		for _, rawAttr := range items {
			a, _ := rawAttr.(map[string]any)
			name := strings.ToLower(researchText(a["name"]))
			val := strings.TrimSpace(researchText(a["value"]))
			switch name {
			case "mnt-by":
				if strings.EqualFold(val, handle) {
					mntMatched = true
				}
			case "org-name":
				if orgNames[orgHandle] == "" {
					orgNames[orgHandle] = val
				}
			case "country":
				if orgCountries[orgHandle] == "" {
					orgCountries[orgHandle] = researchCountry(val)
				}
			}
		}
		if !mntMatched {
			delete(orgNames, orgHandle)
			delete(orgCountries, orgHandle)
		} else if _, exists := orgNames[orgHandle]; !exists {
			orgNames[orgHandle] = ""
		}
	}

	orgHandles := sortedKeys(func() map[string]bool {
		m := map[string]bool{}
		for h := range orgNames {
			m[h] = true
		}
		return m
	}())

	byASN := map[uint32]*DiscoveryCandidateInput{}
	for _, orgHandle := range orgHandles {
		if ctx.Err() != nil {
			warnings = append(warnings, "budget expired during subsidiary ORG traversal")
			break
		}
		qASN := url.Values{"inverse-attribute": {"org"}, "type-filter": {"aut-num"}, "query-string": {orgHandle}}
		asnDoc, err := fetch("https://rest.db.ripe.net/search.json?" + qASN.Encode())
		if err != nil || asnDoc == nil {
			warnings = append(warnings, orgHandle+" inverse aut-num lookup unavailable")
			continue
		}
		asnObjs, _ := asnDoc["objects"].(map[string]any)
		asnRows, ok := asnObjs["object"].([]any)
		if !ok {
			continue
		}
		for _, raw := range asnRows {
			row, _ := raw.(map[string]any)
			if row["type"] != "aut-num" {
				continue
			}
			primary, _ := row["primary-key"].(map[string]any)
			pkAttrs, _ := primary["attribute"].([]any)
			if len(pkAttrs) != 1 {
				continue
			}
			pk, _ := pkAttrs[0].(map[string]any)
			val := strings.ToUpper(strings.TrimSpace(researchText(pk["value"])))
			if pk["name"] != "aut-num" || !strings.HasPrefix(val, "AS") {
				continue
			}
			asn, err := bgpindex.ParseASNToken(val)
			if err != nil || asn == 0 || known[asn] || guards[asn] {
				continue
			}
			attrs, _ := row["attributes"].(map[string]any)
			items, _ := attrs["attribute"].([]any)
			orgMatched := false
			asName, descr, country := "", "", orgCountries[orgHandle]
			for _, rawAttr := range items {
				a, _ := rawAttr.(map[string]any)
				name := strings.ToLower(researchText(a["name"]))
				v := strings.TrimSpace(researchText(a["value"]))
				switch name {
				case "org":
					if strings.EqualFold(v, orgHandle) {
						orgMatched = true
					}
				case "as-name":
					asName = v
				case "descr":
					if descr == "" {
						descr = v
					}
				case "country":
					if c := researchCountry(v); c != "" {
						country = c
					}
				}
			}
			if !orgMatched {
				continue
			}
			c := byASN[asn]
			if c == nil {
				org := orgNames[orgHandle]
				if org == "" {
					org = asName
				}
				c = &DiscoveryCandidateInput{
					ASN:                asn,
					Organization:       org,
					PresumedGroup:      group,
					Country:            country,
					Description:        descr,
					IsCorporateRelated: group != "",
					AutomaticAdmission: false,
				}
				byASN[asn] = c
			}
			srcs := []string{"ripe-db:subsidiary-org:" + orgHandle}
			rsns := []string{"RIPE DB subsidiary ORG " + orgHandle + " maintained by " + handle}
			if group != "" {
				srcs = append(srcs, "corporate-group-related:"+group)
				rsns = append(rsns, "Related to confirmed corporate group "+group)
			}
			c.DiscoverySources = researchStrings(c.DiscoverySources, srcs)
			c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, rsns)
		}
	}

	return sortedDiscoveryInputs(byASN), researchStrings(warnings), nil
}

// DiscoverPeeringDBRussianIXPs scans Russian/CIS IXPs via PeeringDB and returns
// both foreign-registered IXP members and regional RU/BY/KZ IXP members.
// Strictly advisory; does not alter discoverPeeringDBIXP.
func DiscoverPeeringDBRussianIXPs(ctx context.Context, known, guards map[uint32]bool, client *http.Client, fetch auditJSONFetcher, wait func(context.Context, time.Duration) error) ([]DiscoveryCandidateInput, []string, error) {
	if wait == nil {
		wait = waitPeeringDBIXP
	}
	members, warnings, err := fetchPeeringDBIXP(ctx, client, wait)
	if err != nil {
		return nil, warnings, err
	}
	asns := make([]uint32, 0, len(members))
	for asn := range members {
		if _, denied := peeringDBIXPTransitDenylist[asn]; denied || known[asn] || guards[asn] {
			continue
		}
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })

	out := []DiscoveryCandidateInput{}
	checks := 0
	for _, asn := range asns {
		if checks >= peeringDBIXPMaxRIRChecks {
			break
		}
		if ctx.Err() != nil {
			warnings = append(warnings, "PeeringDB Russian IXP discovery: budget expired")
			break
		}
		checks++
		country, err := peeringDBIXPRIRCountry(asn, fetch)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("AS%d RIR lookup unavailable: %v", asn, err))
			continue
		}
		if country == "" {
			continue
		}
		sources, reasons := []string{}, []string{}
		regional := ixpRegionalCountry(country)
		for _, ixName := range sortedKeys(members[asn]) {
			if regional {
				sources = append(sources, "peeringdb:ru-ixp-member:"+ixName)
				reasons = append(reasons, "PeeringDB regional member at "+ixName)
			} else {
				sources = append(sources, "peeringdb:ixp:"+ixName)
				reasons = append(reasons, "PeeringDB member at "+ixName+" (non-RIR-RU/BY/KZ ASN)")
			}
		}
		out = append(out, DiscoveryCandidateInput{
			ASN:                asn,
			Country:            country,
			DiscoverySources:   researchStrings(sources),
			DiscoveryReasons:   researchStrings(reasons),
			IsRussianIXPMember: true,
			AutomaticAdmission: false,
		})
	}
	return out, researchStrings(warnings), nil
}

// BGPPrefixOrigin represents a single prefix-to-origin-ASN route observation
// from RIPE RIS or RouteViews.
type BGPPrefixOrigin struct {
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
	Source    string `json:"source"`
}

// DiscoverBGPNewRoutesAndOriginChanges compares baseline and current BGP route
// tables from RIPE RIS and/or RouteViews, reporting:
//   - new routes originated by already-known ASNs (KNOWN_ASN_NEW_ANNOUNCEMENT);
//   - origin ASN changes for prefixes previously originated by known ASNs.
func DiscoverBGPNewRoutesAndOriginChanges(baseline, current []BGPPrefixOrigin, known, guards map[uint32]bool, knownGroups map[uint32]string) ([]DiscoveryCandidateInput, error) {
	baseOrigins := map[string]map[uint32]bool{}
	for _, obs := range baseline {
		if obs.OriginASN == 0 {
			return nil, fmt.Errorf("invalid baseline origin ASN 0 for %q", obs.Prefix)
		}
		p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(obs.Prefix))
		if err != nil || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid baseline BGP prefix %q", obs.Prefix)
		}
		key := p.String()
		if baseOrigins[key] == nil {
			baseOrigins[key] = map[uint32]bool{}
		}
		baseOrigins[key][obs.OriginASN] = true
	}

	byASN := map[uint32]*DiscoveryCandidateInput{}
	ensure := func(asn uint32) *DiscoveryCandidateInput {
		c := byASN[asn]
		if c == nil {
			c = &DiscoveryCandidateInput{
				ASN:                asn,
				PresumedGroup:      knownGroups[asn],
				IsKnownASN:         known[asn],
				AutomaticAdmission: false,
			}
			byASN[asn] = c
		}
		return c
	}
	appendPrefix := func(c *DiscoveryCandidateInput, p netip.Prefix) {
		s := p.String()
		if p.Addr().Is4() {
			c.IPv4Prefixes = researchStrings(c.IPv4Prefixes, []string{s})
		} else {
			c.IPv6Prefixes = researchStrings(c.IPv6Prefixes, []string{s})
		}
	}

	for _, obs := range current {
		if obs.OriginASN == 0 {
			return nil, fmt.Errorf("invalid current origin ASN 0 for %q", obs.Prefix)
		}
		p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(obs.Prefix))
		if err != nil || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid current BGP prefix %q", obs.Prefix)
		}
		if guards[obs.OriginASN] {
			continue
		}
		src := strings.ToLower(strings.TrimSpace(obs.Source))
		if src == "" {
			src = "ripe-ris"
		}
		key := p.String()
		prev := baseOrigins[key]
		if len(prev) == 0 {
			if known[obs.OriginASN] {
				c := ensure(obs.OriginASN)
				appendPrefix(c, p)
				c.DiscoverySources = researchStrings(c.DiscoverySources, []string{src + ":new-route"})
				c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{fmt.Sprintf("New %s route %s for known AS%d", src, key, obs.OriginASN)})
			}
			continue
		}
		if prev[obs.OriginASN] {
			continue
		}
		// Origin ASN changed relative to baseline.
		prevASNs := make([]uint32, 0, len(prev))
		inheritedGroup := ""
		relevant := known[obs.OriginASN]
		for prevASN := range prev {
			prevASNs = append(prevASNs, prevASN)
			if known[prevASN] {
				relevant = true
				if inheritedGroup == "" && knownGroups[prevASN] != "" {
					inheritedGroup = knownGroups[prevASN]
				}
			}
		}
		if !relevant {
			continue
		}
		sort.Slice(prevASNs, func(i, j int) bool { return prevASNs[i] < prevASNs[j] })
		c := ensure(obs.OriginASN)
		appendPrefix(c, p)
		prevSet := map[uint32]bool{}
		for _, a := range c.PreviousOrigins {
			prevSet[a] = true
		}
		for _, a := range prevASNs {
			prevSet[a] = true
		}
		mergedPrev := make([]uint32, 0, len(prevSet))
		for a := range prevSet {
			mergedPrev = append(mergedPrev, a)
		}
		sort.Slice(mergedPrev, func(i, j int) bool { return mergedPrev[i] < mergedPrev[j] })
		c.PreviousOrigins = mergedPrev
		if c.PresumedGroup == "" && inheritedGroup != "" {
			c.PresumedGroup = inheritedGroup
			c.IsCorporateRelated = true
		}
		c.DiscoverySources = researchStrings(c.DiscoverySources, []string{src + ":origin-change"})
		c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{fmt.Sprintf("Origin change on %s from %v to AS%d (%s)", key, prevASNs, obs.OriginASN, src)})
	}
	return sortedDiscoveryInputs(byASN), nil
}

// RIRTransferRecord represents an RIR resource transfer record.
type RIRTransferRecord struct {
	Registry     string `json:"registry"`
	Country      string `json:"country"`
	ResourceType string `json:"resource_type"`
	Resource     string `json:"resource"`
	RecipientOrg string `json:"recipient_org"`
	RecipientASN uint32 `json:"recipient_asn"`
	TransferDate string `json:"transfer_date"`
}

// DiscoverRIRAllocationsAndTransfers extracts recent RU/BY/KZ allocations from
// delegated RIR statistics and RIR transfer logs (including transfers to
// confirmed corporate groups registered outside RU/BY/KZ).
func DiscoverRIRAllocationsAndTransfers(delegated io.Reader, transfers []RIRTransferRecord, since time.Time, known, guards map[uint32]bool, groupNames map[string]string) ([]DiscoveryCandidateInput, error) {
	byASN := map[uint32]*DiscoveryCandidateInput{}
	ensure := func(asn uint32) *DiscoveryCandidateInput {
		c := byASN[asn]
		if c == nil {
			c = &DiscoveryCandidateInput{ASN: asn, AutomaticAdmission: false}
			byASN[asn] = c
		}
		return c
	}
	if delegated != nil {
		s := bufio.NewScanner(delegated)
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Split(line, "|")
			if len(f) < 7 {
				continue
			}
			registry := strings.ToLower(strings.TrimSpace(f[0]))
			country := researchCountry(f[1])
			resType := strings.ToLower(strings.TrimSpace(f[2]))
			status := strings.ToLower(strings.TrimSpace(f[6]))
			if !ixpRegionalCountry(country) || (status != "allocated" && status != "assigned") {
				continue
			}
			if !since.IsZero() {
				dateStr := strings.TrimSpace(f[5])
				if len(dateStr) != 8 {
					continue
				}
				d, err := time.Parse("20060102", dateStr)
				if err != nil || d.Before(since) {
					continue
				}
			}
			if resType != "asn" {
				continue
			}
			first, e1 := strconv.ParseUint(strings.TrimSpace(f[3]), 10, 32)
			count, e2 := strconv.ParseUint(strings.TrimSpace(f[4]), 10, 32)
			if e1 != nil || e2 != nil || first == 0 || count == 0 || count > 10000 {
				return nil, fmt.Errorf("invalid delegated ASN allocation %q", line)
			}
			for n := first; n < first+count; n++ {
				asn := uint32(n)
				if known[asn] || guards[asn] {
					continue
				}
				c := ensure(asn)
				if c.Country == "" {
					c.Country = country
				}
				c.DiscoverySources = researchStrings(c.DiscoverySources, []string{"rir:allocation:" + registry + ":" + country})
				c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{fmt.Sprintf("New %s %s ASN allocation (%s)", registry, country, f[5])})
			}
		}
		if err := s.Err(); err != nil {
			return nil, err
		}
	}

	normalizedGroups := map[string]string{}
	for k, v := range groupNames {
		normalizedGroups[strings.ToLower(strings.TrimSpace(k))] = v
	}

	for _, tr := range transfers {
		resType := strings.ToLower(strings.TrimSpace(tr.ResourceType))
		isIPTransfer := resType == "ipv4" || resType == "ipv6"
		if tr.RecipientASN == 0 || guards[tr.RecipientASN] || (known[tr.RecipientASN] && !isIPTransfer) {
			continue
		}
		if !since.IsZero() && strings.TrimSpace(tr.TransferDate) != "" {
			d, err := time.Parse("2006-01-02", strings.TrimSpace(tr.TransferDate))
			if err != nil {
				d, err = time.Parse("20060102", strings.TrimSpace(tr.TransferDate))
			}
			if err != nil || d.Before(since) {
				continue
			}
		}
		country := researchCountry(tr.Country)
		matchedGroup := ""
		orgKey := strings.ToLower(strings.TrimSpace(tr.RecipientOrg))
		if g, ok := normalizedGroups[orgKey]; ok {
			matchedGroup = g
		} else {
			norm := strings.ToLower(normalizeResearchGroup(tr.RecipientOrg, tr.RecipientASN))
			if g, ok := normalizedGroups[norm]; ok {
				matchedGroup = g
			}
		}
		if !ixpRegionalCountry(country) && matchedGroup == "" && !known[tr.RecipientASN] {
			continue
		}
		reg := strings.ToLower(strings.TrimSpace(tr.Registry))
		if reg == "" {
			reg = "rir"
		}
		c := ensure(tr.RecipientASN)
		if known[tr.RecipientASN] {
			c.IsKnownASN = true
		}
		if c.Organization == "" {
			c.Organization = strings.TrimSpace(tr.RecipientOrg)
		}
		if c.Country == "" {
			c.Country = country
		}
		if matchedGroup != "" {
			c.PresumedGroup = matchedGroup
			c.IsCorporateRelated = true
		}
		if isIPTransfer {
			p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(tr.Resource))
			if err != nil || p.Bits() == 0 {
				return nil, fmt.Errorf("invalid transfer prefix %q", tr.Resource)
			}
			if p.Addr().Is4() {
				c.IPv4Prefixes = researchStrings(c.IPv4Prefixes, []string{p.String()})
			} else {
				c.IPv6Prefixes = researchStrings(c.IPv6Prefixes, []string{p.String()})
			}
		}
		c.DiscoverySources = researchStrings(c.DiscoverySources, []string{"rir:transfer:" + reg + ":" + country})
		c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{fmt.Sprintf("RIR transfer (%s) of %s to AS%d (%s)", reg, tr.Resource, tr.RecipientASN, tr.TransferDate)})
	}
	return sortedDiscoveryInputs(byASN), nil
}

// OfficialPublication represents an operator, cloud, CDN, or service provider's
// official published IP range list (plain CIDR, RFC 8805 geofeed, or JSON).
type OfficialPublication struct {
	Provider string    `json:"provider"`
	Category string    `json:"category,omitempty"`
	Country  string    `json:"country,omitempty"`
	Format   string    `json:"format"`
	ASN      uint32    `json:"asn"`
	Body     io.Reader `json:"-"`
}

// DiscoverOfficialPublications parses official provider publications into
// strictly validated advisory discovery candidates.
func DiscoverOfficialPublications(pubs []OfficialPublication, known, guards map[uint32]bool) ([]DiscoveryCandidateInput, error) {
	byASN := map[uint32]*DiscoveryCandidateInput{}
	for _, pub := range pubs {
		if pub.Body == nil || strings.TrimSpace(pub.Provider) == "" {
			return nil, fmt.Errorf("official publication requires provider and body")
		}
		if pub.ASN == 0 || guards[pub.ASN] {
			continue
		}
		v4, v6 := map[string]bool{}, map[string]bool{}
		addPrefix := func(p netip.Prefix) {
			if p.Addr().Is4() {
				v4[p.String()] = true
			} else {
				v6[p.String()] = true
			}
		}
		addStrictPrefix := func(raw string) error {
			p, err := bgpindex.ParseStrictPrefix(strings.TrimSpace(raw))
			if err != nil || p.Bits() == 0 {
				return fmt.Errorf("official publication %s: invalid prefix %q", pub.Provider, raw)
			}
			addPrefix(p)
			return nil
		}
		switch strings.ToLower(strings.TrimSpace(pub.Format)) {
		case "cidr":
			s := bufio.NewScanner(pub.Body)
			for s.Scan() {
				line, _, _ := strings.Cut(s.Text(), "#")
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if err := addStrictPrefix(line); err != nil {
					return nil, err
				}
			}
			if err := s.Err(); err != nil {
				return nil, err
			}
		case "geofeed":
			r := csv.NewReader(pub.Body)
			r.FieldsPerRecord = -1
			r.Comment = '#'
			wantCountry := researchCountry(pub.Country)
			for {
				rec, err := r.Read()
				if err == io.EOF {
					break
				}
				if err != nil {
					return nil, fmt.Errorf("official publication %s geofeed: %w", pub.Provider, err)
				}
				if len(rec) < 2 || strings.TrimSpace(rec[0]) == "" {
					continue
				}
				rowCountry := researchCountry(rec[1])
				if wantCountry != "" && rowCountry != wantCountry {
					continue
				}
				p, _, hostBits, err := bgpindex.ParsePythonCIDR(strings.TrimSpace(rec[0]))
				if err != nil || p.Bits() == 0 {
					return nil, fmt.Errorf("official publication %s: invalid prefix %q", pub.Provider, rec[0])
				}
				if hostBits {
					continue
				}
				addPrefix(p)
			}
		case "json":
			var doc struct {
				Prefixes     []string `json:"prefixes"`
				IPv4Prefixes []string `json:"ipv4_prefixes"`
				IPv6Prefixes []string `json:"ipv6_prefixes"`
			}
			if err := json.NewDecoder(pub.Body).Decode(&doc); err != nil {
				return nil, fmt.Errorf("official publication %s json: %w", pub.Provider, err)
			}
			for _, raw := range append(append(doc.Prefixes, doc.IPv4Prefixes...), doc.IPv6Prefixes...) {
				if err := addStrictPrefix(raw); err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("unsupported official publication format %q", pub.Format)
		}
		if len(v4)+len(v6) == 0 {
			continue
		}
		c := byASN[pub.ASN]
		if c == nil {
			c = &DiscoveryCandidateInput{
				ASN:                pub.ASN,
				Organization:       strings.TrimSpace(pub.Provider),
				Country:            researchCountry(pub.Country),
				IsKnownASN:         known[pub.ASN],
				IsBYOIPOrLeased:    pub.Category == PriorityBYOIPLeased,
				AutomaticAdmission: false,
			}
			byASN[pub.ASN] = c
		} else if pub.Category == PriorityBYOIPLeased {
			c.IsBYOIPOrLeased = true
		}
		c.IPv4Prefixes = researchStrings(c.IPv4Prefixes, sortedKeys(v4))
		c.IPv6Prefixes = researchStrings(c.IPv6Prefixes, sortedKeys(v6))
		srcKey := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pub.Provider), " ", "-"))
		c.DiscoverySources = researchStrings(c.DiscoverySources, []string{"official-publication:" + srcKey})
		c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{"Official publication from " + strings.TrimSpace(pub.Provider)})
	}
	return sortedDiscoveryInputs(byASN), nil
}

// DiscoverConfirmedCorporateGroupRelated correlates advisory candidates with
// confirmed corporate groups from ReadASNMonitorTargets.
func DiscoverConfirmedCorporateGroupRelated(candidates []DiscoveryCandidateInput, targets []MonitorTarget, guards map[uint32]bool) []DiscoveryCandidateInput {
	groupLookup := map[string]string{}
	for _, t := range targets {
		if t.Layer != "CORPORATE" || strings.TrimSpace(t.Group) == "" {
			continue
		}
		groupLookup[strings.ToLower(strings.TrimSpace(t.Group))] = t.Group
		if norm := strings.ToLower(normalizeResearchGroup(t.Entity, t.ASN)); norm != "" {
			groupLookup[norm] = t.Group
		}
	}
	out := make([]DiscoveryCandidateInput, 0, len(candidates))
	for _, c := range candidates {
		if guards[c.ASN] {
			continue
		}
		matchedGroup := ""
		if g := strings.ToLower(strings.TrimSpace(c.PresumedGroup)); g != "" {
			if canonical, ok := groupLookup[g]; ok {
				matchedGroup = canonical
			}
		}
		if matchedGroup == "" && strings.TrimSpace(c.Organization) != "" {
			norm := strings.ToLower(normalizeResearchGroup(c.Organization, c.ASN))
			if canonical, ok := groupLookup[norm]; ok {
				matchedGroup = canonical
			}
		}
		if matchedGroup == "" {
			continue
		}
		c.PresumedGroup = matchedGroup
		c.IsCorporateRelated = true
		c.AutomaticAdmission = false
		c.DiscoverySources = researchStrings(c.DiscoverySources, []string{"corporate-group-related:" + matchedGroup})
		c.DiscoveryReasons = researchStrings(c.DiscoveryReasons, []string{"Linked to confirmed corporate group " + matchedGroup})
		out = append(out, c)
	}
	return out
}

// EvaluateDiscoveryCandidateValue calculates the exact post-exclusion net
// uncovered IPv4/IPv6 space for a discovery candidate, routes fully covered
// networks to MONITORING_ONLY without generating noisy PRs, and keeps shared
// hosting strictly in classification-only mode.
func EvaluateDiscoveryCandidateValue(in DiscoveryCandidateInput, masks ResearchCoverageMasks, known, guards map[uint32]bool) (DiscoveryEvaluation, error) {
	categories, rank := ClassifyDiscoveryPriority(in)
	eval := DiscoveryEvaluation{
		ASN:                in.ASN,
		Organization:       in.Organization,
		PresumedGroup:      in.PresumedGroup,
		AdmissionMode:      "none",
		DirectAuthority:    false,
		AutomaticAdmission: false,
		PriorityCategories: categories,
		PriorityRank:       rank,
	}
	if guards[in.ASN] {
		eval.RecommendedClass = "GLOBAL_GUARD_REJECT"
		eval.Disposition = "REJECTED_POLICY"
		eval.LifecycleStatus = "REJECTED_POLICY"
		eval.Reason = "global_guard"
		return eval, nil
	}

	sharedHosting := isSharedHostingCandidate(in)
	if sharedHosting {
		eval.RecommendedClass = "SHARED_INFRA"
		eval.AdmissionMode = "classification-only"
		eval.ClassificationOnly = true
		eval.DirectAuthority = false
	} else if known[in.ASN] {
		eval.RecommendedClass = "ALREADY_ADMITTED"
		eval.AdmissionMode = "protected"
	} else {
		eval.RecommendedClass = "UNKNOWN"
	}

	if len(in.IPv4Prefixes)+len(in.IPv6Prefixes) == 0 {
		eval.Disposition = "INACTIVE_MONITORING"
		eval.LifecycleStatus = "INACTIVE_MONITORING"
		eval.PREligible = false
		eval.Reason = "no_announced_prefixes"
		return eval, nil
	}

	coverage, err := computeExactResearchCoverage(in.IPv4Prefixes, in.IPv6Prefixes, masks)
	if err != nil {
		return eval, err
	}
	eval.Coverage = coverage

	if coverage["coverage_status"] != "EXACT" {
		eval.Disposition = "UNKNOWN_COVERAGE"
		eval.LifecycleStatus = "EVIDENCE_INSUFFICIENT"
		eval.PREligible = false
		eval.Reason = "incomplete_coverage_or_exclusion_masks"
		return eval, nil
	}

	eval.NetUncoveredV4 = fmt.Sprint(coverage["net_uncovered_v4_ips"])
	eval.NetUncoveredV6 = fmt.Sprint(coverage["net_uncovered_v6_ips"])

	v4Zero := isBigIntZero(eval.NetUncoveredV4)
	v6Zero := isBigIntZero(eval.NetUncoveredV6)
	if v4Zero && v6Zero {
		eval.Disposition = "MONITORING_ONLY"
		eval.LifecycleStatus = "ALREADY_COVERED"
		eval.MonitoringMode = "MONITORING_ONLY"
		eval.PREligible = false
		eval.NoisyPRSuppressed = true
		eval.Reason = "fully_covered_after_exclusions"
		return eval, nil
	}

	if eval.ClassificationOnly {
		eval.Disposition = "CLASSIFICATION_ONLY_REVIEW"
		eval.LifecycleStatus = "MANUAL_REVIEW"
		eval.PREligible = false
		eval.Reason = "shared_hosting_classification_only"
		return eval, nil
	}

	eval.Disposition = "REVIEW_CANDIDATE"
	eval.LifecycleStatus = "MANUAL_REVIEW"
	eval.PREligible = true
	eval.Reason = "positive_net_uncovered_after_exclusions"
	return eval, nil
}

func isBigIntZero(s string) bool {
	n, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	return ok && n.Sign() == 0
}

func sortedDiscoveryInputs(byASN map[uint32]*DiscoveryCandidateInput) []DiscoveryCandidateInput {
	asns := make([]uint32, 0, len(byASN))
	for asn := range byASN {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	out := make([]DiscoveryCandidateInput, 0, len(asns))
	for _, asn := range asns {
		out = append(out, *byASN[asn])
	}
	return out
}
