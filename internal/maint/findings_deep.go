package maint

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var bgpRecheckCadenceDays = []int{1, 7, 30, 90}

// IndependentRoutingStatus captures independent BGP visibility from a secondary
// routing source (e.g. RIPEstat routing-status).
type IndependentRoutingStatus struct {
	SourceStatus   string `json:"source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	Active         bool   `json:"active"`
	V4Prefixes     int    `json:"v4_prefixes"`
	V6Prefixes     int    `json:"v6_prefixes"`
	RISPeersSeeing int    `json:"ris_peers_seeing"`
}

// PrefixOriginObservation captures observed origin ASN(s) for a previously
// announced prefix.
type PrefixOriginObservation struct {
	SourceStatus string   `json:"source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	Origins      []uint32 `json:"origins,omitempty"`
}

// BGPOriginInvestigationInput provides all mock/fixture inputs for investigating
// BGP_ANNOUNCEMENTS_DISAPPEARED or BGP origin migration.
type BGPOriginInvestigationInput struct {
	ASN                 uint32                             `json:"asn"`
	PrimarySourceStatus string                             `json:"primary_source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	PrevHolder          string                             `json:"prev_holder,omitempty"`
	CurHolder           string                             `json:"cur_holder,omitempty"`
	PrevOrg             string                             `json:"prev_org,omitempty"`
	CurOrg              string                             `json:"cur_org,omitempty"`
	RegistrationCountry string                             `json:"registration_country,omitempty"`
	PrevIPv4            []string                           `json:"prev_ipv4,omitempty"`
	PrevIPv6            []string                           `json:"prev_ipv6,omitempty"`
	CurIPv4             []string                           `json:"cur_ipv4,omitempty"`
	CurIPv6             []string                           `json:"cur_ipv6,omitempty"`
	RoutingStatus       *IndependentRoutingStatus          `json:"routing_status,omitempty"`
	PrefixOrigins       map[string]PrefixOriginObservation `json:"prefix_origins,omitempty"`
	Attempts            int                                `json:"attempts"`
}

// BGPOriginInvestigationResult is the deterministic verdict for a BGP
// disappearance / origin migration investigation.
type BGPOriginInvestigationResult struct {
	ASN                 uint32              `json:"asn"`
	Subject             string              `json:"subject"`
	Lifecycle           string              `json:"lifecycle"`
	SubStatus           string              `json:"sub_status"`
	Severity            string              `json:"severity"`
	RecommendedAction   string              `json:"recommended_action"`
	AutoDeleteASN       bool                `json:"auto_delete_asn"`
	DirectExpansion     bool                `json:"direct_expansion"`
	ManualReview        bool                `json:"manual_review"`
	NextRecheck         string              `json:"next_recheck"`
	MigratedTo          map[string][]uint32 `json:"migrated_to,omitempty"`
	NewOriginASNs       []uint32            `json:"new_origin_asns,omitempty"`
	UnavailablePrefixes []string            `json:"unavailable_prefixes,omitempty"`
	Resolution          string              `json:"resolution"`
	EvidenceFingerprint string              `json:"evidence_fingerprint"`
}

// InvestigateBGPOriginMigration evaluates BGP disappearance and origin ASN
// migration using independent routing status and per-prefix origin checks.
// Invariants:
//   - Unavailable/timeout/error primary or prefix sources are NEVER negative evidence.
//   - Never auto-deletes an ASN or triggers automatic DIRECT expansion.
func InvestigateBGPOriginMigration(in BGPOriginInvestigationInput, now time.Time) BGPOriginInvestigationResult {
	nowUTC := now.UTC()
	res := BGPOriginInvestigationResult{
		ASN:             in.ASN,
		Subject:         fmt.Sprintf("AS%d", in.ASN),
		AutoDeleteASN:   false,
		DirectExpansion: false,
		ManualReview:    true,
	}

	if IsUnavailableSource(in.PrimarySourceStatus) {
		res.Lifecycle = "SOURCE_UNAVAILABLE"
		res.SubStatus = "SOURCE_UNAVAILABLE"
		res.Severity = "UNKNOWN"
		res.RecommendedAction = "RETRY_WHEN_SOURCE_AVAILABLE"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 1))
		res.Resolution = fmt.Sprintf("Primary BGP/registration source unavailable (%s); preserving registry state", in.PrimarySourceStatus)
		res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
		return res
	}

	routingActive := false
	routingUnavailable := false
	if in.RoutingStatus != nil {
		if IsUnavailableSource(in.RoutingStatus.SourceStatus) {
			routingUnavailable = true
		} else if in.RoutingStatus.Active || in.RoutingStatus.V4Prefixes > 0 || in.RoutingStatus.V6Prefixes > 0 {
			routingActive = true
		}
	}

	if len(in.CurIPv4) > 0 || len(in.CurIPv6) > 0 || routingActive {
		res.Lifecycle = "RESOLVED"
		res.SubStatus = "ACTIVE_CONFIRMED"
		res.Severity = "INFO"
		res.RecommendedAction = "NONE"
		res.NextRecheck = ""
		res.Resolution = fmt.Sprintf("Active BGP announcements confirmed (%d IPv4, %d IPv6, independent_active=%t)", len(in.CurIPv4), len(in.CurIPv6), routingActive)
		res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
		return res
	}

	prevHolder, curHolder := strings.TrimSpace(in.PrevHolder), strings.TrimSpace(in.CurHolder)
	prevOrg, curOrg := strings.TrimSpace(in.PrevOrg), strings.TrimSpace(in.CurOrg)
	ownerChanged := (prevHolder != "" && curHolder != "" && prevHolder != curHolder) ||
		(prevOrg != "" && curOrg != "" && prevOrg != curOrg)
	if ownerChanged {
		res.Lifecycle = "CONFIRMED"
		res.SubStatus = "OWNERSHIP_CHANGED"
		res.Severity = "HIGH"
		res.RecommendedAction = "CREATE_CORRECTIVE_PLAN_OWNERSHIP_CHANGE"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 7))
		res.Resolution = fmt.Sprintf("Holder/org changed while unannounced (holder: %q -> %q, org: %q -> %q)", prevHolder, curHolder, prevOrg, curOrg)
		res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
		return res
	}

	// Check whether prior prefixes migrated to another origin ASN.
	// Bounded sample: up to 3 IPv4 + 2 IPv6 prior prefixes, sorted deterministically.
	prevV4 := append([]string{}, in.PrevIPv4...)
	sort.Strings(prevV4)
	if len(prevV4) > 3 {
		prevV4 = prevV4[:3]
	}
	prevV6 := append([]string{}, in.PrevIPv6...)
	sort.Strings(prevV6)
	if len(prevV6) > 2 {
		prevV6 = prevV6[:2]
	}
	checked := append(prevV4, prevV6...)

	migratedTo := map[string][]uint32{}
	newOriginSet := map[uint32]bool{}
	unavailPrefixes := []string{}
	for _, pref := range checked {
		obs, exists := in.PrefixOrigins[pref]
		if !exists {
			continue
		}
		if IsUnavailableSource(obs.SourceStatus) {
			unavailPrefixes = append(unavailPrefixes, pref)
			continue
		}
		others := foreignOrigins(obs.Origins, in.ASN)
		if len(others) > 0 {
			migratedTo[pref] = others
			for _, o := range others {
				newOriginSet[o] = true
			}
		}
	}
	sort.Strings(unavailPrefixes)
	res.UnavailablePrefixes = unavailPrefixes

	if len(migratedTo) > 0 {
		newOrigins := make([]uint32, 0, len(newOriginSet))
		for asn := range newOriginSet {
			newOrigins = append(newOrigins, asn)
		}
		sort.Slice(newOrigins, func(i, j int) bool { return newOrigins[i] < newOrigins[j] })
		res.Lifecycle = "CONFIRMED"
		res.SubStatus = "MIGRATION_DETECTED"
		res.Severity = "HIGH"
		res.RecommendedAction = "ENQUEUE_MIGRATED_ORIGIN_FOR_RESEARCH"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 7))
		res.MigratedTo = migratedTo
		res.NewOriginASNs = newOrigins
		res.Resolution = fmt.Sprintf("Prior prefixes now originated by other ASN(s): %v (manual admission research required, no DIRECT expansion)", newOrigins)
		res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
		return res
	}

	// If independent routing status or all checked prefix probes were unavailable,
	// fail closed as SOURCE_UNAVAILABLE / INCONCLUSIVE rather than declaring inactivity.
	if routingUnavailable || (len(checked) > 0 && len(unavailPrefixes) == len(checked)) {
		res.Lifecycle = "SOURCE_UNAVAILABLE"
		res.SubStatus = "INCONCLUSIVE"
		res.Severity = "UNKNOWN"
		res.RecommendedAction = "RETRY_WHEN_SOURCE_AVAILABLE"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 1))
		res.Resolution = "Independent routing or prefix-origin sources unavailable; deferring without negative conclusion"
		res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
		return res
	}

	attempts := in.Attempts
	if attempts < 0 {
		attempts = 0
	}
	idx := attempts
	if idx >= len(bgpRecheckCadenceDays) {
		idx = len(bgpRecheckCadenceDays) - 1
	}
	days := bgpRecheckCadenceDays[idx]
	sub := "INACTIVE_MONITORING"
	if attempts == 0 {
		sub = "TEMPORARILY_UNOBSERVED"
	}
	holder := curHolder
	if holder == "" {
		holder = prevHolder
	}
	if holder == "" {
		holder = "UNKNOWN"
	}
	res.Lifecycle = "RECHECK_PENDING"
	res.SubStatus = sub
	res.Severity = "MEDIUM"
	res.RecommendedAction = "RETAIN_REGISTRY_AND_RECHECK"
	res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, days))
	res.Resolution = fmt.Sprintf("ASN registration preserved (holder=%s); 0 announcements observed (%s); next recheck in %dd", holder, sub, days)
	res.EvidenceFingerprint = computeBGPOriginFingerprint(res)
	return res
}

func computeBGPOriginFingerprint(res BGPOriginInvestigationResult) string {
	return findingFingerprint(map[string]any{
		"asn":                  res.ASN,
		"lifecycle":            res.Lifecycle,
		"sub_status":           res.SubStatus,
		"recommended_action":   res.RecommendedAction,
		"new_origin_asns":      res.NewOriginASNs,
		"unavailable_prefixes": res.UnavailablePrefixes,
	})
}

// =========================================================================
// Mixed-Hosting / Shared-Infra Deep Investigation
// =========================================================================

var (
	mixedHostingPublicPatterns = []string{
		"hosting", "vps", "vds", "colocation", "datacenter", "data center",
		"dedicated server", "shared hosting", "bulletproof",
	}
	mixedHostingThirdPartyPatterns = []string{
		"customers", "clients", "reseller", "b2b hosting", "tenant",
	}
	mixedHostingTransitPatterns = []string{
		"transit", "isp", "broadband", "access network", "backbone",
	}
	mixedHostingOperatorPatterns = []string{
		"carrier", "mobile operator", "telecom operator", "ixp",
	}
	mixedHostingCloudPatterns = []string{
		"cloud", "iaas", "paas", "compute",
	}
	mixedHostingFirstPartyPatterns = []string{
		"bank", "media", "retail", "enterprise", "corporate", "search", "portal",
	}
)

// MixedHostingInput captures multi-source attributes for evaluating whether an
// ASN is first-party corporate/service infra or third-party mixed hosting.
type MixedHostingInput struct {
	ASN                      uint32   `json:"asn"`
	GroupName                string   `json:"group_name"`
	PolicyClass              string   `json:"policy_class"`
	SourceStatus             string   `json:"source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	IndependentFamilies      []string `json:"independent_families,omitempty"`
	PeeringDBType            string   `json:"peeringdb_type,omitempty"`
	PeeringDBName            string   `json:"peeringdb_name,omitempty"`
	PeeringDBWebsite         string   `json:"peeringdb_website,omitempty"`
	Holder                   string   `json:"holder,omitempty"`
	OrgName                  string   `json:"org_name,omitempty"`
	ASName                   string   `json:"as_name,omitempty"`
	Descr                    []string `json:"descr,omitempty"`
	ProtectedCoveragePresent bool     `json:"protected_coverage_present,omitempty"`
}

// MixedHostingRoleEvidence summarizes corroborated signals for one role.
type MixedHostingRoleEvidence struct {
	Present  bool     `json:"present"`
	Families []string `json:"families"`
	Signals  []string `json:"signals"`
}

// MixedHostingAssessment holds the per-family role breakdown.
type MixedHostingAssessment struct {
	PolicyClass         string                              `json:"policy_class"`
	GroupName           string                              `json:"group_name"`
	PeeringDBType       string                              `json:"peeringdb_type"`
	IndependentFamilies []string                            `json:"independent_families"`
	Roles               map[string]MixedHostingRoleEvidence `json:"roles"`
	FirstPartyFamilies  []string                            `json:"first_party_families"`
	ThirdPartyFamilies  []string                            `json:"third_party_families"`
	CloudFamilies       []string                            `json:"cloud_families"`
}

// MixedHostingResult is the deterministic advisory verdict for mixed-hosting.
type MixedHostingResult struct {
	ASN                    uint32                  `json:"asn"`
	Subject                string                  `json:"subject"`
	Lifecycle              string                  `json:"lifecycle"`
	SubStatus              string                  `json:"sub_status"`
	Severity               string                  `json:"severity"`
	RecommendedAction      string                  `json:"recommended_action"`
	RetainProtectedCovered bool                    `json:"retain_protected_coverage"`
	DirectExpansion        bool                    `json:"direct_expansion"`
	ManualReview           bool                    `json:"manual_review"`
	NextRecheck            string                  `json:"next_recheck"`
	Resolution             string                  `json:"resolution"`
	Assessment             *MixedHostingAssessment `json:"assessment,omitempty"`
	EvidenceFingerprint    string                  `json:"evidence_fingerprint"`
}

func matchWordPatterns(text string, patterns []string) []string {
	lower := strings.ToLower(text)
	hits := []string{}
	for _, pat := range patterns {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(pat) + `\b`)
		if re.MatchString(lower) {
			hits = append(hits, pat)
		}
	}
	return hits
}

// AssessMixedHostingEvidence evaluates corporate, own-content, cloud, hosting,
// transit, and operator roles separately per independent source family.
// Never treats PeeringDB "Content" or a single keyword as proof of third-party
// commercial hosting.
func AssessMixedHostingEvidence(in MixedHostingInput) MixedHostingAssessment {
	roleNames := []string{
		"CORPORATE_SERVICES", "OWN_CONTENT", "CLOUD_SERVICES",
		"PUBLIC_HOSTING", "THIRD_PARTY_CLIENTS", "TRANSIT", "OPERATOR_INFRA", "MIXED_USE",
	}
	roleFam := make(map[string]map[string]bool, len(roleNames))
	roleSig := make(map[string]map[string]bool, len(roleNames))
	for _, r := range roleNames {
		roleFam[r] = map[string]bool{}
		roleSig[r] = map[string]bool{}
	}
	addRole := func(role, family, signal string) {
		roleFam[role][family] = true
		roleSig[role][signal] = true
	}

	whoisText := strings.TrimSpace(strings.Join(append([]string{in.OrgName, in.ASName}, in.Descr...), " "))
	bgpText := strings.TrimSpace(in.Holder)
	pdbText := strings.TrimSpace(strings.Join([]string{in.PeeringDBName, in.PeeringDBWebsite, in.PeeringDBType}, " "))
	pdbTypeLower := strings.ToLower(strings.TrimSpace(in.PeeringDBType))

	// PeeringDB type semantics: "Content" or "Enterprise" is first-party;
	// "NSP" / "Cable/DSL/ISP" is transit/operator.
	switch pdbTypeLower {
	case "content":
		addRole("OWN_CONTENT", "PEERINGDB", "peeringdb:content")
	case "enterprise":
		addRole("CORPORATE_SERVICES", "PEERINGDB", "peeringdb:enterprise")
	case "nsp", "cable/dsl/isp":
		addRole("TRANSIT", "PEERINGDB", "peeringdb:"+pdbTypeLower)
	}

	familyTexts := []struct {
		family string
		text   string
	}{
		{"RIR_REGISTRATION", whoisText},
		{"BGP_ROUTING", bgpText},
		{"PEERINGDB", pdbText},
	}

	groupLower := strings.ToLower(strings.TrimSpace(in.GroupName))
	for _, ft := range familyTexts {
		if ft.text == "" {
			continue
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingPublicPatterns) {
			addRole("PUBLIC_HOSTING", ft.family, "hosting:"+m)
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingThirdPartyPatterns) {
			addRole("THIRD_PARTY_CLIENTS", ft.family, "third_party:"+m)
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingTransitPatterns) {
			addRole("TRANSIT", ft.family, "transit:"+m)
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingOperatorPatterns) {
			addRole("OPERATOR_INFRA", ft.family, "operator:"+m)
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingCloudPatterns) {
			addRole("CLOUD_SERVICES", ft.family, "cloud:"+m)
		}
		for _, m := range matchWordPatterns(ft.text, mixedHostingFirstPartyPatterns) {
			addRole("CORPORATE_SERVICES", ft.family, "corporate:"+m)
		}
		if groupLower != "" && strings.Contains(strings.ToLower(ft.text), groupLower) {
			addRole("CORPORATE_SERVICES", ft.family, "group:"+groupLower)
		}
	}

	thirdPartySet := map[string]bool{}
	for _, r := range []string{"PUBLIC_HOSTING", "THIRD_PARTY_CLIENTS", "TRANSIT", "OPERATOR_INFRA"} {
		for f := range roleFam[r] {
			thirdPartySet[f] = true
		}
	}
	firstPartySet := map[string]bool{}
	for _, r := range []string{"OWN_CONTENT", "CORPORATE_SERVICES"} {
		for f := range roleFam[r] {
			firstPartySet[f] = true
		}
	}
	cloudSet := map[string]bool{}
	for f := range roleFam["CLOUD_SERVICES"] {
		cloudSet[f] = true
	}

	if len(firstPartySet) > 0 && len(thirdPartySet) > 0 {
		for f := range firstPartySet {
			addRole("MIXED_USE", f, "combined_first_and_third_party")
		}
		for f := range thirdPartySet {
			addRole("MIXED_USE", f, "combined_first_and_third_party")
		}
	}

	roles := make(map[string]MixedHostingRoleEvidence, len(roleNames))
	for _, r := range roleNames {
		fams := sortedKeys(roleFam[r])
		sigs := sortedKeys(roleSig[r])
		roles[r] = MixedHostingRoleEvidence{
			Present:  len(fams) > 0,
			Families: fams,
			Signals:  sigs,
		}
	}

	indepSet := map[string]bool{}
	for _, f := range in.IndependentFamilies {
		if t := strings.TrimSpace(f); t != "" {
			indepSet[t] = true
		}
	}

	return MixedHostingAssessment{
		PolicyClass:         in.PolicyClass,
		GroupName:           in.GroupName,
		PeeringDBType:       in.PeeringDBType,
		IndependentFamilies: sortedKeys(indepSet),
		Roles:               roles,
		FirstPartyFamilies:  sortedKeys(firstPartySet),
		ThirdPartyFamilies:  sortedKeys(thirdPartySet),
		CloudFamilies:       sortedKeys(cloudSet),
	}
}

// InvestigateMixedHosting produces a deterministic advisory verdict for
// POSSIBLE_MIXED_HOSTING.
// Invariants:
//   - Unavailable/timeout/error source -> SOURCE_UNAVAILABLE (retains PolicyClass).
//   - Corroborated mixed hosting requires >= 2 independent source families.
//   - Never falsely deletes protected coverage and never triggers DIRECT expansion.
func InvestigateMixedHosting(in MixedHostingInput, now time.Time) MixedHostingResult {
	nowUTC := now.UTC()
	res := MixedHostingResult{
		ASN:                    in.ASN,
		Subject:                fmt.Sprintf("AS%d", in.ASN),
		RetainProtectedCovered: true,
		DirectExpansion:        false,
		ManualReview:           true,
	}

	if IsUnavailableSource(in.SourceStatus) {
		res.Lifecycle = "SOURCE_UNAVAILABLE"
		res.SubStatus = "SOURCE_UNAVAILABLE"
		res.Severity = "UNKNOWN"
		res.RecommendedAction = "RETRY_WHEN_SOURCE_AVAILABLE"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 1))
		res.Resolution = fmt.Sprintf("Mixed-hosting research source unavailable (%s); retaining %s", in.SourceStatus, in.PolicyClass)
		res.EvidenceFingerprint = computeMixedHostingFingerprint(res)
		return res
	}

	assessment := AssessMixedHostingEvidence(in)
	res.Assessment = &assessment

	if len(assessment.ThirdPartyFamilies) >= 2 {
		res.Lifecycle = "CONFIRMED"
		res.SubStatus = "CONFIRMED_MIXED_HOSTING"
		res.Severity = "MEDIUM"
		res.RecommendedAction = "RECLASSIFY_SHARED_INFRA"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 30))
		res.Resolution = fmt.Sprintf(
			"Multi-source evidence (%s) confirms third-party hosting/operator infrastructure; prepare manual SHARED_INFRA reclassification without removing protected coverage",
			strings.Join(assessment.ThirdPartyFamilies, ", "),
		)
		res.EvidenceFingerprint = computeMixedHostingFingerprint(res)
		return res
	}

	if len(assessment.ThirdPartyFamilies) > 0 || len(assessment.CloudFamilies) > 0 {
		res.Lifecycle = "EVIDENCE_INSUFFICIENT"
		res.SubStatus = "EVIDENCE_INSUFFICIENT"
		res.Severity = "MEDIUM"
		res.RecommendedAction = "COLLECT_MULTI_SOURCE_INFRA_EVIDENCE"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 14))
		res.Resolution = fmt.Sprintf(
			"Single-source or ambiguous cloud/operator signal (third_party=%v, cloud=%v); retaining %s pending multi-source verification",
			assessment.ThirdPartyFamilies, assessment.CloudFamilies, in.PolicyClass,
		)
		res.EvidenceFingerprint = computeMixedHostingFingerprint(res)
		return res
	}

	if len(assessment.FirstPartyFamilies) >= 2 && len(assessment.IndependentFamilies) >= 2 {
		res.Lifecycle = "EXPECTED"
		res.SubStatus = "EXPECTED_FIRST_PARTY_INFRA"
		res.Severity = "INFO"
		res.RecommendedAction = "PERIODIC_RECHECK"
		res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 30))
		res.Resolution = fmt.Sprintf(
			"Multi-source evidence (%s) confirms first-party infrastructure; retaining %s",
			strings.Join(assessment.FirstPartyFamilies, ", "), in.PolicyClass,
		)
		res.EvidenceFingerprint = computeMixedHostingFingerprint(res)
		return res
	}

	res.Lifecycle = "EVIDENCE_INSUFFICIENT"
	res.SubStatus = "EVIDENCE_INSUFFICIENT"
	res.Severity = "MEDIUM"
	res.RecommendedAction = "COLLECT_MULTI_SOURCE_INFRA_EVIDENCE"
	res.NextRecheck = findingISO(nowUTC.AddDate(0, 0, 14))
	res.Resolution = fmt.Sprintf("Insufficient independent source families (%d) to reclassify %s; retaining safely", len(assessment.IndependentFamilies), in.PolicyClass)
	res.EvidenceFingerprint = computeMixedHostingFingerprint(res)
	return res
}

func computeMixedHostingFingerprint(res MixedHostingResult) string {
	var thirdParty, firstParty, cloud []string
	if res.Assessment != nil {
		thirdParty = res.Assessment.ThirdPartyFamilies
		firstParty = res.Assessment.FirstPartyFamilies
		cloud = res.Assessment.CloudFamilies
	}
	return findingFingerprint(map[string]any{
		"asn":                res.ASN,
		"lifecycle":          res.Lifecycle,
		"sub_status":         res.SubStatus,
		"recommended_action": res.RecommendedAction,
		"third_party":        thirdParty,
		"first_party":        firstParty,
		"cloud":              cloud,
	})
}
