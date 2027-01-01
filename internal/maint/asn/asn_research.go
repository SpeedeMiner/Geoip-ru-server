package asn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

// researchASN collects fresh evidence only. Discovery labels never become claims.
// Classification revalidates claims separately from collection.
func researchASN(ctx context.Context, asn uint32, fetch auditJSONFetcher, guards ...map[uint32]bool) map[string]any {
	return researchASNWithGeofeedClient(ctx, asn, fetch, nil, guards...)
}

func researchASNWithGeofeedClient(ctx context.Context, asn uint32, fetch auditJSONFetcher, geofeedClient *http.Client, guards ...map[uint32]bool) map[string]any {
	var guardMap map[uint32]bool
	if len(guards) > 0 {
		guardMap = guards[0]
	}
	subject := fmt.Sprintf("AS%d", asn)
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	sources := map[string]bool{}
	errors, mandatory := []string{}, []string{}
	regional, owner := []map[string]string{}, []map[string]string{}
	names, countries := map[string]map[string]bool{}, map[string]map[string]bool{}
	registrationCountry := ""
	orgHandles := map[string]bool{}
	prefixCountries := map[string]bool{}
	claim := func(source, issuer, dataset, lineage, object, kind, value string) {
		value = strings.Join(strings.Fields(value), " ")
		if kind == "REGIONAL_AFFILIATION" {
			value = researchCountry(value)
			if value != "" && strings.HasPrefix(source, "ripestat:prefix-whois:") {
				prefixCountries[value] = true
			}
			if value != "" && registrationCountry == "" && (source == "ripestat:rir-stats-country" || source == "rdap:ripe-autnum" || source == "ripestat:whois-as" || source == "ripestat:whois-org") {
				registrationCountry = value
			}
		} else {
			value = strings.ToLower(value)
		}
		if value == "" {
			return
		}
		row := map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": lineage, "source_family": lineage, "target": subject, "object_id": object, "observed_at": stamp, "claim_type": kind, "value": value}
		groups := names
		if kind == "REGIONAL_AFFILIATION" {
			regional = append(regional, row)
			groups = countries
		} else {
			owner = append(owner, row)
		}
		if groups[lineage] == nil {
			groups[lineage] = map[string]bool{}
		}
		groups[lineage][value] = true
	}
	request := func(source, endpoint string, required bool) map[string]any {
		if ctx.Err() != nil {
			errors = append(errors, source+": budget expired")
			if required {
				mandatory = append(mandatory, source)
			}
			return nil
		}
		doc, err := fetch(endpoint)
		if err == nil && doc != nil {
			return doc
		}
		errors = append(errors, source+": unavailable")
		if required {
			mandatory = append(mandatory, source)
		}
		return nil
	}
	invalid := func(source string, required bool) {
		errors = append(errors, source+": invalid or mismatched response")
		if required {
			mandatory = append(mandatory, source)
		}
	}
	ripe := func(source, endpoint, resource string, required bool) map[string]any {
		doc := request(source, "https://stat.ripe.net/data/"+endpoint+"/data.json?resource="+url.QueryEscape(resource), required)
		if doc == nil {
			return nil
		}
		data, ok := doc["data"].(map[string]any)
		if doc["status"] != "ok" || !ok || !researchResource(data, resource) {
			invalid(source, required)
			return nil
		}
		return data
	}
	const registration = "RIR_REGISTRATION"
	reg := func(source, issuer, dataset, object, kind, value string) {
		claim(source, issuer, dataset, registration, object, kind, value)
	}
	str := func(m map[string]any, key string) string { v, _ := m[key].(string); return strings.TrimSpace(v) }
	const geo = "REGIONAL_AFFILIATION"
	const identity = "ORGANIZATION_IDENTITY"
	holder, org, orgName, asName, pdbType, pdbName, pdbWebsite := "", "", "", "", "", "", ""
	announced := false
	v4, v6 := []string{}, []string{}
	descr, domains, rpki, geofeeds := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	if data := ripe("ripestat:as-overview", "as-overview", subject, true); data != nil {
		sources["ripestat:as-overview"] = true
		holder = str(data, "holder")
		announced, _ = data["announced"].(bool)
		block, _ := data["block"].(map[string]any)
		for _, country := range []string{str(data, "country"), str(block, "country")} {
			reg("ripestat:as-overview", "RIR", "AS_OVERVIEW", subject, geo, country)
		}
	}
	if data := ripe("ripestat:announced-prefixes", "announced-prefixes", subject, true); data != nil {
		rows, ok := data["prefixes"].([]any)
		p4, p6 := map[string]bool{}, map[string]bool{}
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			p, err := bgpindex.ParseStrictPrefix(str(row, "prefix"))
			if err != nil || p.Bits() == 0 {
				ok = false
				break
			}
			if p.Addr().Is4() {
				p4[p.String()] = true
			} else {
				p6[p.String()] = true
			}
		}
		if !ok {
			invalid("ripestat:announced-prefixes", true)
		} else {
			sources["ripestat:announced-prefixes"] = true
			v4, v6 = sortedKeys(p4), sortedKeys(p6)
			announced = announced || len(v4)+len(v6) > 0
		}
	}
	if data := ripe("ripestat:rir-stats-country", "rir-stats-country", subject, true); data != nil {
		rows, ok := data["located_resources"].([]any)
		if !ok {
			invalid("ripestat:rir-stats-country", true)
		} else {
			sources["ripestat:rir-stats-country"] = true
			for _, raw := range rows {
				row, _ := raw.(map[string]any)
				reg("ripestat:rir-stats-country", "RIR", "DELEGATED", subject, geo, str(row, "location"))
			}
		}
	}
	if data := request("rdap:ripe-autnum", fmt.Sprintf("https://rdap.db.ripe.net/autnum/%d", asn), false); data != nil {
		first, ok := auditInt(data["startAutnum"])
		last, ok2 := auditInt(data["endAutnum"])
		if !ok || !ok2 || first != int64(asn) || last != int64(asn) {
			invalid("rdap:ripe-autnum", false)
		} else {
			sources["rdap:ripe-autnum"] = true
			asName = str(data, "name")
			reg("rdap:ripe-autnum", "RIPE_NCC", "RDAP", subject, geo, str(data, "country"))
			entities, _ := data["entities"].([]any)
			for _, raw := range entities {
				entity, _ := raw.(map[string]any)
				handle := strings.ToUpper(str(entity, "handle"))
				isOrg := discoveryORG.FindString(handle) == handle && handle != ""
				registrant := false
				roles, _ := entity["roles"].([]any)
				for _, role := range roles {
					registrant = registrant || role == "registrant"
				}
				if isOrg {
					orgHandles[handle] = true
					if org == "" {
						org = handle
					}
				}
				if !isOrg && (!registrant || strings.HasSuffix(handle, "-MNT")) {
					continue
				}
				object := subject
				if isOrg {
					object = handle
				}
				card, _ := entity["vcardArray"].([]any)
				if len(card) != 2 {
					continue
				}
				props, _ := card[1].([]any)
				for _, rawProp := range props {
					prop, _ := rawProp.([]any)
					if len(prop) < 4 {
						continue
					}
					switch prop[0] {
					case "fn":
						value, _ := prop[3].(string)
						if orgName == "" {
							orgName = value
						}
						reg("rdap:ripe-autnum-org", "RIPE_NCC", "RDAP", object, identity, value)
					case "adr":
						params, _ := prop[1].(map[string]any)
						parts := strings.Split(strings.ReplaceAll(str(params, "label"), "\n", ","), ",")
						for i := len(parts) - 1; i >= 0; i-- {
							if c := researchCountry(parts[i]); c != "" {
								reg("rdap:ripe-autnum-org", "RIPE_NCC", "RDAP", object, geo, c)
								break
							}
						}
					case "email":
						value, _ := prop[3].(string)
						_, domain, ok := strings.Cut(value, "@")
						domain = strings.ToLower(strings.TrimSpace(domain))
						if ok && researchDomainCountry(domain) != "" {
							domains[domain] = true
							reg("rdap:email-domain:"+domain, "RIPE_NCC", "RDAP", domain, geo, researchDomainCountry(domain))
						}
					}
				}
			}
		}
	}
	whois := func(source, object, key string, prefix bool) {
		data := ripe(source, "whois", object, false)
		if data == nil {
			return
		}
		records, ok := data["records"].([]any)
		if !ok {
			invalid(source, false)
			return
		}
		matched := false
		for _, raw := range records {
			attrs, _ := raw.([]any)
			bound := false
			for _, a := range attrs {
				attr, _ := a.(map[string]any)
				if prefix {
					if researchPrefixWHOIS(str(attr, "key"), str(attr, "value"), object) {
						bound = true
					}
				} else if strings.EqualFold(str(attr, "key"), key) && strings.EqualFold(str(attr, "value"), object) {
					bound = true
				}
			}
			if !bound {
				continue
			}
			matched = true
			for _, a := range attrs {
				attr, _ := a.(map[string]any)
				value := str(attr, "value")
				switch strings.ToLower(str(attr, "key")) {
				case "country":
					reg(source, "RIR", "WHOIS", object, geo, value)
				case "org-name":
					if !prefix {
						if orgName == "" {
							orgName = value
						}
						reg(source, "RIR", "WHOIS", object, identity, value)
					}
				case "org":
					if !prefix && value != "" && discoveryORG.FindString(value) == value {
						value = strings.ToUpper(value)
						orgHandles[value] = true
						if org == "" {
							org = value
						}
					}
				case "as-name":
					if !prefix && asName == "" {
						asName = value
					}
				case "descr":
					if !prefix && value != "" {
						descr[value] = true
					}
				case "geofeed":
					if prefix && value != "" {
						geofeeds[value] = true
					}
				}
			}
		}
		if !matched {
			invalid(source, false)
			return
		}
		if prefix {
			sources["ripestat:prefix-whois"] = true
		} else if key == "aut-num" {
			sources["ripestat:whois"] = true
		} else {
			sources[source] = true
		}
	}
	whois("ripestat:whois-as", subject, "aut-num", false)
	if !sources["rdap:ripe-autnum"] && !sources["ripestat:whois"] {
		mandatory = append(mandatory, "ripe_registration_both_unavailable")
	}
	if len(orgHandles) > 1 {
		errors = append(errors, "conflicting registration organization handles")
	}
	if org != "" {
		whois("ripestat:whois-org", org, "organisation", false)
	}
	if data := request("peeringdb:net", fmt.Sprintf("https://www.peeringdb.com/api/net?asn=%d", asn), false); data != nil {
		rows, _ := data["data"].([]any)
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			n, ok := auditInt(row["asn"])
			if !ok || n != int64(asn) {
				invalid("peeringdb:net", false)
				continue
			}
			if !sources["peeringdb:net"] {
				pdbType, pdbName, pdbWebsite = str(row, "info_type"), str(row, "name"), str(row, "website")
			}
			sources["peeringdb:net"] = true
			claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", subject, identity, str(row, "name"))
			claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", subject, geo, researchDomainCountry(str(row, "website")))
		}
	}
	rpkiByAF := map[string]any{}
	for _, family := range []struct {
		name     string
		prefixes []string
	}{{"ipv4", v4}, {"ipv6", v6}} {
		statuses := map[string]bool{}
		checked := 0
		sample := family.prefixes[:min(2, len(family.prefixes))]
		for _, p := range sample {
			whois("ripestat:prefix-whois:"+p, p, "inet6num", true)
			q := url.Values{"resource": {subject}, "prefix": {p}}
			if doc := request("ripestat:rpki-validation", "https://stat.ripe.net/data/rpki-validation/data.json?"+q.Encode(), false); doc != nil {
				data, _ := doc["data"].(map[string]any)
				status := str(data, "status")
				if doc["status"] == "ok" && researchResource(data, subject) && (str(data, "prefix") == "" || str(data, "prefix") == p) && status != "" {
					sources["ripestat:rpki-validation"] = true
					rpki[strings.ToLower(status)] = true
					statuses[strings.ToLower(status)] = true
					checked++
				} else {
					invalid("ripestat:rpki-validation", false)
				}
			}
		}
		rpkiByAF[family.name] = map[string]any{"sampled": len(sample), "checked": checked, "statuses": sortedKeys(statuses)}
	}
	// Advisory IPv6 BGP more-specifics check: sample IPv6 prefixes broader than
	// /48 (where global BGP more-specifics can exist) to detect foreign/guard
	// subprefixes or confirmed same-origin more-specifics without turning
	// outages into mandatory errors.
	ipv6MoreSpecifics := []IPv6MoreSpecificsReport{}
	ipv6MoreSpecificConflicts := []IPv6MoreSpecificRoute{}
	ipv6MoreSpecificGuardRoutes := []IPv6MoreSpecificRoute{}
	hasGlobalGuardIPv6Subprefix := false
	if len(v6) > 0 && ctx.Err() == nil {
		sampledV6 := map[string]bool{}
		v6CheckList := make([]string, 0, min(4, len(v6)))
		for _, raw := range v6 {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && p.Bits() < 32 {
				if !sampledV6[raw] && len(v6CheckList) < 4 {
					sampledV6[raw] = true
					v6CheckList = append(v6CheckList, raw)
				}
			}
		}
		for _, raw := range v6 {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && p.Bits() < 48 {
				if !sampledV6[raw] && len(v6CheckList) < 4 {
					sampledV6[raw] = true
					v6CheckList = append(v6CheckList, raw)
				}
			}
		}
		for _, raw := range v6CheckList {
			if ctx.Err() != nil {
				break
			}
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				continue
			}
			ms := FetchIPv6MoreSpecifics(fetch, p, asn, guardMap)
			if ms.SourceStatus == "AVAILABLE" {
				sources["ripestat:routing-status"] = true
				if len(ms.MoreSpecifics) > 0 {
					ipv6MoreSpecifics = append(ipv6MoreSpecifics, ms)
				}
				if len(ms.ForeignOriginRoutes) > 0 {
					ipv6MoreSpecificConflicts = append(ipv6MoreSpecificConflicts, ms.ForeignOriginRoutes...)
				}
				if len(ms.GlobalGuardRoutes) > 0 {
					ipv6MoreSpecificGuardRoutes = append(ipv6MoreSpecificGuardRoutes, ms.GlobalGuardRoutes...)
					hasGlobalGuardIPv6Subprefix = true
				}
			}
		}
	}
	// Geofeed is advisory. Only a complete, unambiguous result agreeing with
	// the RIR registration can contribute an independent country signal.
	geofeedCountries, geofeedForeign := []string{}, []geofeedForeignPrefix{}
	geofeedComplete := false
	if len(geofeeds) > 0 && len(v4)+len(v6) > 0 {
		prefixes := make([]netip.Prefix, 0, len(v4)+len(v6))
		for _, raw := range append(append([]string{}, v4...), v6...) {
			if p, err := netip.ParsePrefix(raw); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		var feedErrors []string
		var complete bool
		geofeedCountries, geofeedForeign, feedErrors, complete = collectResearchGeofeeds(ctx, geofeedClient, sortedKeys(geofeeds), prefixes)
		geofeedComplete = complete
		errors = append(errors, feedErrors...)
		rirCountries := countries["RIR_REGISTRATION"]
		if complete && len(geofeedCountries) == 1 && geofeedRegional(geofeedCountries[0]) && len(rirCountries) == 1 && rirCountries[geofeedCountries[0]] {
			sources["operator:geofeed"] = true
			claim("operator:geofeed", "OPERATOR", "GEOFEED", "OPERATOR_GEOFEED", subject, geo, geofeedCountries[0])
		}
		regionalRIR := false
		for country := range rirCountries {
			regionalRIR = regionalRIR || geofeedRegional(country)
		}
		if !regionalRIR {
			geofeedForeign = []geofeedForeignPrefix{}
		}
	}
	shodanTags := map[string]bool{}
	shodanSampled := 0
	for _, ip := range selectShodanSampleIPv4(v4, shodanMaxSamplesPerASN) {
		if ctx.Err() != nil {
			break
		}
		doc, err := fetch(shodanBaseURL + "/" + ip.String())
		if err != nil || doc == nil {
			continue
		}
		shodanSampled++
		if tags, ok := doc["tags"].([]string); ok {
			for _, tag := range tags {
				shodanTags[strings.ToLower(strings.TrimSpace(tag))] = true
			}
		}
	}
	families := map[string]bool{}
	for s := range sources {
		switch s {
		case "peeringdb:net":
			families["PEERINGDB"] = true
		case "ripestat:announced-prefixes", "ripestat:routing-status":
			families["BGP_ROUTING"] = true
		case "ripestat:rpki-validation":
			families["RPKI"] = true
		case "operator:geofeed":
			families["OPERATOR_GEOFEED"] = true
		default:
			families[registration] = true
		}
	}
	if registrationCountry == "" {
		registrationCountry = "UNKNOWN"
	}
	evidence := map[string]any{"registration_country": registrationCountry, "org_handles": sortedKeys(orgHandles), "prefix_countries": sortedKeys(prefixCountries), "asn": asn, "fetched_at": stamp, "holder": holder, "announced": announced, "ipv4_prefixes": v4, "ipv6_prefixes": v6, "org_handle": org, "org_name": orgName, "as_name": asName, "descr": sortedKeys(descr), "email_domains": sortedKeys(domains), "geofeed_urls": sortedKeys(geofeeds), "peeringdb_type": pdbType, "peeringdb_name": pdbName, "peeringdb_website": pdbWebsite, "rpki_statuses": sortedKeys(rpki), "rpki_by_af": rpkiByAF, "sources": sortedKeys(sources), "country_signals": regional, "ownership_signals": owner, "errors": errors, "mandatory_source_errors": mandatory, "source_independence": map[string]any{"independent_families": sortedKeys(families), "regional": researchClaimSummary(countries, regional), "ownership": researchClaimSummary(names, owner)}}
	evidence["shodan_tags"] = sortedKeys(shodanTags)
	evidence["shodan_sampled_ips"] = shodanSampled
	evidence["geofeed_countries"] = geofeedCountries
	evidence["geofeed_foreign_prefixes"] = geofeedForeign
	evidence["geofeed_complete"] = geofeedComplete
	if len(ipv6MoreSpecifics) > 0 {
		evidence["ipv6_more_specifics"] = ipv6MoreSpecifics
	}
	if len(ipv6MoreSpecificConflicts) > 0 {
		evidence["ipv6_more_specific_conflicts"] = ipv6MoreSpecificConflicts
	}
	if len(ipv6MoreSpecificGuardRoutes) > 0 {
		evidence["ipv6_more_specific_global_guard_routes"] = ipv6MoreSpecificGuardRoutes
	}
	if hasGlobalGuardIPv6Subprefix {
		evidence["has_global_guard_ipv6_subprefix"] = true
	}
	return evidence
}

func researchCountry(raw string) string {
	value := strings.ToUpper(strings.TrimSpace(raw))
	switch value {
	case "RUSSIAN FEDERATION", "RUSSIA":
		return "RU"
	case "BELARUS", "REPUBLIC OF BELARUS":
		return "BY"
	case "KAZAKHSTAN", "REPUBLIC OF KAZAKHSTAN":
		return "KZ"
	}
	if len(value) == 2 && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z' && value != "XX" && value != "ZZ" {
		return value
	}
	return ""
}
func researchDomainCountry(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "" && u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	for _, p := range parts {
		if p == "" {
			return ""
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	switch parts[len(parts)-1] {
	case "ru":
		return "RU"
	case "by":
		return "BY"
	case "kz":
		return "KZ"
	}
	return ""
}
func researchResourceExact(data map[string]any, resource string) bool {
	value, ok := data["resource"].(string)
	return ok && (strings.EqualFold(value, resource) || strings.EqualFold("AS"+value, resource))
}
func researchResource(data map[string]any, resource string) bool {
	if data == nil {
		return false
	}
	_, ok := data["resource"]
	return !ok || researchResourceExact(data, resource)
}
func researchClaimSummary(groups map[string]map[string]bool, claims []map[string]string) map[string]any {
	families, values, conflicts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for lineage, group := range groups {
		if len(group) > 1 {
			conflicts[lineage] = true
		} else {
			families[lineage] = true
		}
		for v := range group {
			values[v] = true
		}
	}
	status := "UNKNOWN"
	if len(conflicts) > 0 || len(values) > 1 {
		status = "CONFLICT"
	} else if len(families) >= 2 {
		status = "CORROBORATED"
	}
	collapsed := []map[string]any{}
	seen := map[string]bool{}
	for i, c := range claims {
		lineage := c["upstream_lineage"]
		if seen[lineage] {
			collapsed = append(collapsed, map[string]any{"index": i, "collapsed_reason": "SHARED_UPSTREAM_LINEAGE"})
		}
		seen[lineage] = true
	}
	return map[string]any{"valid_claims": claims, "collapsed_sources": collapsed, "raw_source_count": len(claims), "effective_independent_count": len(families), "independent_families": sortedKeys(families), "values": sortedKeys(values), "status": status, "conflicting_lineages": sortedKeys(conflicts)}
}

// Prefix WHOIS can legitimately return a covering network or an IPv4 range.
// Do not borrow country attributes from unrelated organization/contact records.
func researchPrefixWHOIS(key, value, object string) bool {
	key = strings.ToLower(key)
	if key != "inetnum" && key != "inet6num" {
		return false
	}
	target, err := netip.ParsePrefix(object)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(value); err == nil {
		return p == p.Masked() && p.Addr().BitLen() == target.Addr().BitLen() && p.Bits() <= target.Bits() && p.Contains(target.Addr())
	}
	// A range may have non-CIDR endpoints. It must cover both ends of the target.
	lo, hi, ok := strings.Cut(value, " - ")
	if !ok || !target.Addr().Is4() || key != "inetnum" {
		return false
	}
	first, e1 := netip.ParseAddr(strings.TrimSpace(lo))
	last, e2 := netip.ParseAddr(strings.TrimSpace(hi))
	if e1 != nil || e2 != nil || !first.Is4() || !last.Is4() {
		return false
	}
	b := target.Addr().As4()
	start := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	end := start | uint32(0xffffffff>>target.Bits())
	lastTarget := netip.AddrFrom4([4]byte{byte(end >> 24), byte(end >> 16), byte(end >> 8), byte(end)})
	return first.Compare(target.Addr()) <= 0 && last.Compare(lastTarget) >= 0
}

func applyResearchEvidence(candidate map[string]any, evidence map[string]any, known, guards map[uint32]bool, masks researchCoverageMasks) bool {
	// Preserve discovery context for grouping only; never add it to fresh claims or sources.
	evidence["presumed_group"] = candidate["presumed_group"]
	evidence["discovery_reasons"] = candidate["discovery_reasons"]
	evidence["discovery_sources"] = candidate["discovery_sources"]
	candidate["research_evidence"] = evidence
	delete(candidate, "confirmed_ipv6_subprefixes")
	delete(candidate, "foreign_ipv6_more_specifics")
	for key, value := range evaluateResearchCandidate(evidence, known, guards) {
		candidate[key] = value
	}
	coverage := map[string]any{"coverage_status": "SOURCE_UNAVAILABLE", "dat_sha256": masks.DatSHA}
	for _, source := range evidence["sources"].([]string) {
		if source == "ripestat:announced-prefixes" {
			exact, err := computeExactResearchCoverage(evidence["ipv4_prefixes"].([]string), evidence["ipv6_prefixes"].([]string), masks)
			if err != nil {
				coverage = map[string]any{"coverage_status": "INVALID_ANNOUNCEMENTS", "error": err.Error()}
			} else {
				coverage = exact
			}
			break
		}
	}
	candidate["coverage"] = coverage
	delete(candidate, "preserve_triage_evidence")
	lifecycle := researchText(candidate["lifecycle_status"])
	affiliation := researchText(candidate["regional_affiliation"])
	netZeroAfterExclusions := coverage["coverage_status"] == "EXACT" && coverage["net_uncovered_after_exclusions_zero"] == true
	if netZeroAfterExclusions {
		candidate["monitoring_mode"] = "MONITORING_ONLY"
	}
	coveredUnknown := candidate["announcement_status"] == "ACTIVE" &&
		(lifecycle == "EVIDENCE_INSUFFICIENT" || lifecycle == "EVIDENCE_CONFLICTING") &&
		candidate["infrastructure_type"] == "UNKNOWN" &&
		(affiliation == "RU" || affiliation == "BY" || affiliation == "KZ") &&
		coverage["coverage_status"] == "EXACT" &&
		((fmt.Sprint(coverage["uncovered_v4_ips"]) == "0" && fmt.Sprint(coverage["uncovered_v6_ips"]) == "0") || netZeroAfterExclusions)
	if coverage["zero_gain_protected_shift"] == true || netZeroAfterExclusions {
		decision := candidate["decision_record"].(map[string]any)
		if netZeroAfterExclusions && coverage["zero_gain_protected_shift"] != true {
			decision["reasons"] = append(decision["reasons"].([]string), "Zero net uncovered IP delta strictly after applying all exclusions; moved to monitoring-only")
		} else {
			decision["reasons"] = append(decision["reasons"].([]string), "Zero uncovered IP delta in current DAT; admission preserves future routing protection")
		}
		// Shared infrastructure and other ungrouped non-corporate candidates
		// have no admission work to perform when they add no currently uncovered IPs.
		// Keep protected corporate candidates available for routing protection.
		recommendedClass := strings.TrimSpace(researchText(candidate["recommended_class"]))
		presumedGroup := strings.TrimSpace(researchText(candidate["presumed_group"]))
		legacyCovered := lifecycle != "REJECTED_POLICY" && lifecycle != "INACTIVE_MONITORING" && lifecycle != "ADMITTED" && recommendedClass != "UNKNOWN" && (recommendedClass == "SHARED_INFRA" || (presumedGroup == "" && recommendedClass != "CORE_CORPORATE"))
		if coveredUnknown || legacyCovered {
			candidate["lifecycle_status"] = "ALREADY_COVERED"
			if coveredUnknown {
				candidate["preserve_triage_evidence"] = true
			}
			if asn, ok := candidate["asn"].(uint32); ok {
				v4, _ := candidate["active_ipv4_prefixes"].([]string)
				v6, _ := candidate["active_ipv6_prefixes"].([]string)
				candidate["fingerprint"] = researchFingerprint(asn, researchText(candidate["organization"]), researchText(candidate["registration_country"]), researchText(candidate["regional_affiliation"]), researchText(candidate["recommended_class"]), "ALREADY_COVERED", v4, v6)
			}
		}
	}
	return len(evidence["mandatory_source_errors"].([]string)) != 0
}

// The first bounded page is deliberately stateless until 4I.1B.
func buildASNResearch(ctx context.Context, discovery map[string]any, fetch auditJSONFetcher, limit int, known, guards map[uint32]bool, masks researchCoverageMasks) map[string]any {
	candidates := discovery["candidates"].([]map[string]any)
	collected, unavailable := 0, 0
	for _, candidate := range candidates[:min(limit, len(candidates))] {
		if ctx.Err() != nil {
			break
		}
		evidence := researchASN(ctx, candidate["asn"].(uint32), fetch, guards)
		if ctx.Err() != nil {
			break
		}
		collected++
		if applyResearchEvidence(candidate, evidence, known, guards, masks) {
			unavailable++
		}
	}
	status := "COLLECTED"
	switch {
	case limit == 0:
		status = "SKIPPED"
	case ctx.Err() != nil:
		status = "PARTIAL_BUDGET"
	case collected < len(candidates):
		status = "PARTIAL_LIMIT"
	case unavailable > 0:
		status = "PARTIAL_SOURCE_UNAVAILABLE"
	}
	return map[string]any{"status": status, "total_candidates": len(candidates), "collected": collected, "mandatory_source_unavailable": unavailable, "limit": limit, "coverage_input_errors": masks.Errors, "dat_sha256": masks.DatSHA, "automatic_admission": false}
}

// Recompute source taxonomy and claim quorum from individual records, never a saved count.
func researchSourceSpec(source string) (issuer, dataset, family, endpoint, kind string) {
	endpoint = source
	switch {
	case strings.HasPrefix(source, "ripestat:prefix-whois:"):
		suffix := strings.TrimPrefix(source, "ripestat:prefix-whois:")
		p, err := netip.ParsePrefix(suffix)
		if err != nil || p != p.Masked() || p.String() != suffix {
			return "", "", "", "", ""
		}
		return "RIR", "WHOIS", "RIR_REGISTRATION", "ripestat:prefix-whois", "REGIONAL_AFFILIATION"
	case strings.HasPrefix(source, "rdap:email-domain:"):
		if !regexp.MustCompile(`^[a-z0-9.-]{1,253}$`).MatchString(strings.TrimPrefix(source, "rdap:email-domain:")) {
			return "", "", "", "", ""
		}
		return "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "rdap:ripe-autnum", "REGIONAL_AFFILIATION"
	}
	switch source {
	case "ripestat:as-overview":
		return "RIR", "AS_OVERVIEW", "RIR_REGISTRATION", endpoint, "REGIONAL_AFFILIATION"
	case "ripestat:rir-stats-country", "rir:delegated":
		return "RIR", "DELEGATED", "RIR_REGISTRATION", endpoint, "REGIONAL_AFFILIATION"
	case "nro:delegated":
		return "RIR", "DELEGATED_MIRROR", "RIR_REGISTRATION", endpoint, "REGIONAL_AFFILIATION"
	case "ripestat:whois", "ripestat:whois-as":
		return "RIR", "WHOIS", "RIR_REGISTRATION", "ripestat:whois", "BOTH"
	case "ripestat:whois-org":
		return "RIR", "WHOIS", "RIR_REGISTRATION", endpoint, "BOTH"
	case "ripestat:prefix-whois":
		return "RIR", "WHOIS", "RIR_REGISTRATION", endpoint, ""
	case "rdap:ripe-autnum", "rdap:ripe-autnum-org":
		return "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "rdap:ripe-autnum", "BOTH"
	case "ripe-db:organisation":
		return "RIPE_NCC", "WHOIS", "RIR_REGISTRATION", endpoint, "BOTH"
	case "rdap:email-domain":
		return "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "rdap:ripe-autnum", ""
	case "peeringdb:net":
		return "PEERINGDB", "NET", "PEERINGDB", endpoint, "ORGANIZATION_IDENTITY"
	case "peeringdb:website":
		return "PEERINGDB", "NET", "PEERINGDB", "peeringdb:net", "REGIONAL_AFFILIATION"
	case "operator:geofeed":
		return "OPERATOR", "GEOFEED", "OPERATOR_GEOFEED", endpoint, "REGIONAL_AFFILIATION"
	case "ripestat:announced-prefixes", "ripestat:routing-status", "ripestat:prefix-overview", "ripe-ris:prefixes", "routeviews:prefixes", "ipverse:asn-prefixes":
		return "", "", "BGP_ROUTING", endpoint, ""
	case "ripestat:rpki-validation":
		return "", "", "RPKI", endpoint, ""
	default:
		return "", "", "", "", ""
	}
}

func revalidateResearchClaims(e map[string]any, key, kind string) map[string]any {
	asn, _ := e["asn"].(uint32)
	subject := fmt.Sprintf("AS%d", asn)
	stamp, _ := e["fetched_at"].(string)
	_, stampErr := time.Parse(time.RFC3339Nano, stamp)
	sources := map[string]bool{}
	sourceList, _ := e["sources"].([]string)
	for _, source := range sourceList {
		sources[source] = true
	}
	prefixes := map[string]bool{}
	for _, field := range []string{"ipv4_prefixes", "ipv6_prefixes"} {
		ps, _ := e[field].([]string)
		for _, p := range ps {
			prefixes[p] = true
		}
	}
	records, _ := e[key].([]map[string]string)
	valid := []map[string]string{}
	groups := map[string]map[string]bool{}
	collapsed := []map[string]any{}
	for i, row := range records {
		source, obj, value := row["source"], row["object_id"], row["value"]
		issuer, dataset, family, endpoint, supports := researchSourceSpec(source)
		objectOK := obj == subject
		switch {
		case strings.HasPrefix(source, "ripestat:prefix-whois:"):
			objectOK = obj == strings.TrimPrefix(source, "ripestat:prefix-whois:") && prefixes[obj]
		case strings.HasPrefix(source, "rdap:email-domain:"):
			objectOK = obj == strings.TrimPrefix(source, "rdap:email-domain:")
		case source == "ripestat:whois-org" || source == "rdap:ripe-autnum-org" || source == "ripe-db:organisation":
			objectOK = objectOK || regexp.MustCompile(`^ORG-[A-Z0-9-]+$`).MatchString(obj)
		}
		valueOK := value != "" && value == strings.ToLower(strings.Join(strings.Fields(value), " "))
		if kind == "REGIONAL_AFFILIATION" {
			valueOK = len(value) == 2 && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z' && value != "XX" && value != "ZZ"
		}
		if asn == 0 || stampErr != nil || len(stamp) > 64 || !sources[endpoint] || (supports != kind && supports != "BOTH") || !objectOK || len(obj) > 253 || !valueOK || row["target"] != subject || row["observed_at"] != stamp || row["claim_type"] != kind || row["issuer"] != issuer || row["dataset"] != dataset || row["upstream_lineage"] != family || row["source_family"] != family {
			collapsed = append(collapsed, map[string]any{"index": i, "collapsed_reason": "MISSING_PROVENANCE"})
			continue
		}
		// A maintainer handle identifies a maintainer object, not an organization.
		if kind == "ORGANIZATION_IDENTITY" && source == "rdap:ripe-autnum-org" && strings.HasPrefix(value, "mnt-") {
			collapsed = append(collapsed, map[string]any{"index": i, "collapsed_reason": "MAINTAINER_HANDLE"})
			continue
		}
		if groups[family] == nil {
			groups[family] = map[string]bool{}
		} else {
			collapsed = append(collapsed, map[string]any{"index": i, "collapsed_reason": "SHARED_UPSTREAM_LINEAGE"})
		}
		comparisonValue := value
		if kind == "ORGANIZATION_IDENTITY" {
			comparisonValue = strings.ToLower(normalizeResearchGroup(value, asn))
		}
		groups[family][comparisonValue] = true
		valid = append(valid, row)
	}
	result := researchClaimSummary(groups, valid)
	result["raw_source_count"] = len(records)
	result["collapsed_sources"] = collapsed
	return result
}

func researchIndependence(e map[string]any) map[string]any {
	sources, _ := e["sources"].([]string)
	stamp, _ := e["fetched_at"].(string)
	_, err := time.Parse(time.RFC3339Nano, stamp)
	asn, _ := e["asn"].(uint32)
	families := map[string]bool{}
	collapsed := []map[string]any{}
	for i, source := range sources {
		_, _, family, _, _ := researchSourceSpec(source)
		reason := ""
		switch {
		case err != nil || len(stamp) > 64 || asn == 0:
			reason = "MISSING_PROVENANCE"
		case strings.HasPrefix(source, "ripe-db:inverse-org") || strings.HasPrefix(source, "ripe-db:inverse-mnt-by") || strings.HasPrefix(source, "ipverse:asn-info"):
			reason = "DISCOVERY_ONLY"
		case family == "":
			reason = "MISSING_PROVENANCE"
		case families[family]:
			reason = "SHARED_UPSTREAM_LINEAGE"
		default:
			families[family] = true
		}
		if reason != "" {
			collapsed = append(collapsed, map[string]any{"index": i, "collapsed_reason": reason})
		}
	}
	return map[string]any{"raw_source_count": len(sources), "effective_independent_count": len(families), "independent_families": sortedKeys(families), "collapsed_sources": collapsed, "ownership": revalidateResearchClaims(e, "ownership_signals", "ORGANIZATION_IDENTITY"), "regional": revalidateResearchClaims(e, "country_signals", "REGIONAL_AFFILIATION")}
}

// Recommendations are advisory even when all original research checks pass.
func evaluateResearchCandidate(e map[string]any, known, guards map[uint32]bool) map[string]any {
	asn, _ := e["asn"].(uint32)
	str := func(key string) string { v, _ := e[key].(string); return strings.TrimSpace(v) }
	list := func(key string) []string {
		v, _ := e[key].([]string)
		if v == nil {
			return []string{}
		}
		return v
	}
	org, holder, name := str("org_name"), str("holder"), str("as_name")
	best := org
	if best == "" {
		best = holder
	}
	if best == "" {
		best = name
	}
	if best == "" {
		best = fmt.Sprintf("AS%d", asn)
	}
	regCountry := str("registration_country")
	if regCountry == "" {
		regCountry = "UNKNOWN"
	}
	group, relationship := normalizeResearchGroup(best, asn), "INDEPENDENT"
	if org == "" && holder == "" {
		relationship = "UNKNOWN"
	}
	// SAME_ORG is a discovery hypothesis, not independent organization evidence.
	for _, reason := range list("discovery_reasons") {
		if str("presumed_group") != "" && (strings.Contains(reason, "inverse-org") || strings.Contains(strings.ToLower(reason), "org handle")) {
			group = strings.TrimSpace(strings.SplitN(str("presumed_group"), ",", 2)[0])
			relationship = "SAME_ORG"
			break
		}
	}
	independence := researchIndependence(e)
	owner := independence["ownership"].(map[string]any)
	regional := independence["regional"].(map[string]any)
	families := independence["independent_families"].([]string)
	ownershipConf, regionalConf, affiliation := "UNKNOWN", "UNKNOWN", "UNKNOWN"
	missing, conflicts, reasons := []string{}, []string{}, []string{}
	ov := owner["values"].([]string)
	switch {
	case owner["status"] == "CONFLICT":
		conflicts = append(conflicts, "CONFLICT: organization identity lineages disagree")
	case org != "" && holder != "" && owner["status"] == "CORROBORATED" && len(ov) == 1 && ov[0] == strings.ToLower(normalizeResearchGroup(org, asn)):
		ownershipConf = "HIGH"
	case org != "" || holder != "" || name != "":
		ownershipConf = "MEDIUM"
		missing = append(missing, "independent_organization_identity")
		if org == "" {
			missing = append(missing, "confirmed_organization_name")
		}
	default:
		missing = append(missing, "confirmed_organization_name")
	}
	rv := regional["values"].([]string)
	isRegional := func(s string) bool { return s == "RU" || s == "BY" || s == "KZ" }
	switch {
	case regional["status"] == "CONFLICT":
		affiliation, regionalConf = "MIXED", "LOW"
		conflicts = append(conflicts, "CONFLICT: regional affiliation lineages disagree")
	case len(rv) == 1 && isRegional(rv[0]):
		affiliation, regionalConf = rv[0], "LOW"
		for _, f := range regional["independent_families"].([]string) {
			if f == "RIR_REGISTRATION" {
				regionalConf = "MEDIUM"
			}
		}
		if regional["status"] == "CORROBORATED" {
			regionalConf = "HIGH"
		}
	case len(rv) > 0:
		affiliation, regionalConf = "FOREIGN", "MEDIUM"
		if regional["status"] == "CORROBORATED" {
			regionalConf = "HIGH"
		}
	default:
		missing = append(missing, "regional_country_signals")
	}
	blob := strings.ToLower(strings.Join(append([]string{holder, org, name, str("peeringdb_name")}, list("descr")...), " "))
	pdb := str("peeringdb_type")
	contains := func(keys string, word bool) bool {
		for _, k := range strings.Split(keys, "|") {
			if word {
				if regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `\b`).MatchString(blob) {
					return true
				}
			} else if strings.Contains(blob, k) {
				return true
			}
		}
		return false
	}
	sharedHosting := contains("shared hosting|web hosting|virtual hosting|reseller hosting|hosting provider|vps|vds|colocation|dedicated server", true)
	cdn := contains("cdn|content delivery|edge network|akamai|cloudflare|fastly|qrator|stormwall|ddos-guard|ngenix|cdnvideo|edgecenter|servicepipe|variti", true)
	isp := contains("hosting|vps|vds|colocation|datacenter|data center|dedicated|isp|telecom|telecommunication|broadband|transit|carrier|backbone|retn|retnet|retnnet|globalone|globalonebel|ddos-guard|birzha|server", true) || pdb == "Cable/DSL/ISP" || pdb == "NSP"
	cloud := contains("cloud|cloudstack|yandex.cloud|selectel|vk cloud|o2 cloud|cognitive cloud", false)
	corp := contains("bank|broker|capital|pension|university|polytech|institute|academy|arena|developer|consulting|technologies|media|novosti|tv|cdek|croc|aquaphor|biovitrum|philip morris|exchange|marketplace|bureau|state corporation", false) || pdb == "Enterprise" || pdb == "Educational/Research" || pdb == "Non-Profit"
	pdbFamily := false
	for _, f := range families {
		pdbFamily = pdbFamily || f == "PEERINGDB"
	}
	cloudOK := ownershipConf == "HIGH" && regionalConf == "HIGH" && (contains("yandex.cloud|selectel|vk cloud|sbercloud|cloud.ru|mcs.mail.ru|mts cloud|timeweb cloud|beget cloud|reg.ru cloud", false) || ((pdb == "Enterprise" || pdb == "Content") && (str("peeringdb_name") != "" || str("peeringdb_website") != "") && pdbFamily && len(families) >= 3))
	infra, infraConf := "UNKNOWN", "UNKNOWN"
	switch {
	case cdn && !corp:
		infra = "CDN"
		infraConf = "MEDIUM"
		if pdb != "" || (org != "" && holder != "") {
			infraConf = "HIGH"
		}
	case cloud && cloudOK && !corp:
		infra, infraConf = "CLOUD", "MEDIUM"
		if pdb != "" || (org != "" && str("org_handle") != "") {
			infraConf = "HIGH"
		}
	case sharedHosting:
		infra = "HOSTING"
		infraConf = "MEDIUM"
		if pdb != "" || (org != "" && holder != "") {
			infraConf = "HIGH"
		}
	case isp && !corp:
		infra = "HOSTING"
		if contains("isp|telecom|telecommunication|broadband|birzha|retn|retnet|retnnet|globalone|globalonebel|carrier|transit|backbone", false) {
			infra = "ISP"
		}
		infraConf = "MEDIUM"
		if pdb != "" || (org != "" && holder != "") {
			infraConf = "HIGH"
		}
	case cloud && !corp:
		infra, infraConf = "SHARED_CLOUD_UNVERIFIED", "LOW"
		missing = append(missing, "independent_local_cloud_corroboration")
	case corp && ownershipConf == "HIGH":
		infra, infraConf = "CORPORATE", "HIGH"
	default:
		missing = append(missing, "confirmed_infrastructure_purpose")
	}
	mandatory := append([]string{}, list("mandatory_source_errors")...)
	for _, err := range list("errors") {
		if strings.Contains(err, "as-overview") || strings.Contains(err, "announced-prefixes") || strings.Contains(err, "rir-stats-country") {
			mandatory = append(mandatory, err)
		}
	}
	status := "INSUFFICIENT"
	switch {
	case len(conflicts) > 0:
		status = "CONFLICTING"
	case len(list("sources")) == 0:
		status = "SOURCE_UNAVAILABLE"
	case len(mandatory) > 0:
		missing = append(missing, "mandatory_source_error")
	case ownershipConf == "HIGH" && regionalConf == "HIGH" && len(families) >= 2:
		status = "SUFFICIENT"
	default:
		if len(families) < 2 {
			missing = append(missing, "fewer_than_two_independent_source_families")
		}
		if regionalConf != "HIGH" {
			missing = append(missing, "high_confidence_regional_affiliation")
		}
	}
	v4, v6 := list("ipv4_prefixes"), list("ipv6_prefixes")
	announcement := "UNKNOWN"
	if len(v4)+len(v6) > 0 {
		announcement = "ACTIVE"
	} else {
		for _, s := range list("sources") {
			if s == "ripestat:announced-prefixes" {
				announcement = "INACTIVE"
			}
		}
	}
	class, risk, lifecycle := "UNKNOWN", "UNKNOWN", "EVIDENCE_INSUFFICIENT"
	if status == "SOURCE_UNAVAILABLE" {
		lifecycle = "SOURCE_UNAVAILABLE"
	} else if status == "CONFLICTING" {
		lifecycle = "EVIDENCE_CONFLICTING"
	}
	switch {
	case guards[asn]:
		class, risk, lifecycle = "GLOBAL_GUARD_REJECT", "HIGH", "REJECTED_POLICY"
		reasons = append(reasons, "Global Infrastructure Guard")
	case known[asn]:
		class, risk, lifecycle = "ALREADY_ADMITTED", "LOW", "ADMITTED"
		reasons = append(reasons, "Existing production registry")
	case affiliation == "FOREIGN" && !ixpRegionalCountry(regCountry) && regCountry != "UNKNOWN" && len(ixpDiscoverySources(e)) > 0 && announcement == "ACTIVE" && len(mandatory) == 0:
		class, risk, lifecycle = "SERVICE_OVERLAY_REVIEW", "HIGH", "MANUAL_REVIEW"
		reasons = append(reasons, "Foreign IXP member requires manual service overlay review")
	case affiliation == "FOREIGN":
		class, risk, lifecycle = "FOREIGN_REJECT", "HIGH", "REJECTED_POLICY"
		reasons = append(reasons, "Foreign regional affiliation")
	case infra == "CDN" || infra == "HOSTING" || infra == "ISP":
		class, risk = "SHARED_INFRA", "HIGH"
		if isRegional(affiliation) {
			risk = "MEDIUM"
		}
		if status == "SUFFICIENT" && isRegional(affiliation) && announcement == "ACTIVE" {
			lifecycle = "MANUAL_REVIEW"
		}
	case infra == "CLOUD" || infra == "SHARED_CLOUD_UNVERIFIED":
		class = "SHARED_INFRA"
		if isRegional(affiliation) {
			risk = "MEDIUM"
		}
		if infra == "CLOUD" && isRegional(affiliation) && status == "SUFFICIENT" && announcement == "ACTIVE" && infraConf == "HIGH" {
			class, risk, lifecycle = "LOCAL_CLOUD", "LOW", "MANUAL_REVIEW"
		}
	case infra == "CORPORATE":
		class = "CORE_CORPORATE"
		if status == "SUFFICIENT" && isRegional(affiliation) && announcement == "ACTIVE" {
			risk, lifecycle = "LOW", "MANUAL_REVIEW"
		} else if status == "CONFLICTING" {
			risk = "MEDIUM"
		}
	}
	if class == "CORE_CORPORATE" {
		for _, tag := range list("shodan_tags") {
			switch tag {
			case "vpn", "proxy", "tor", "cdn", "cloud":
				class, risk = "SHARED_INFRA", "HIGH"
				if isRegional(affiliation) && status == "SUFFICIENT" && announcement == "ACTIVE" {
					lifecycle = "MANUAL_REVIEW"
				}
				reasons = append(reasons, "Shodan InternetDB shared/proxy/cdn signal")
			}
			if class == "SHARED_INFRA" {
				break
			}
		}
	}
	if announcement == "INACTIVE" && class != "GLOBAL_GUARD_REJECT" && class != "ALREADY_ADMITTED" && class != "FOREIGN_REJECT" {
		lifecycle = "INACTIVE_MONITORING"
	}
	if relationship == "SAME_ORG" {
		reasons = append(reasons, "Discovery group is a hypothesis, not independent organization evidence")
	}
	prefixVerified := false
	rpkiStatuses := map[string]bool{}
	for _, value := range list("rpki_statuses") {
		rpkiStatuses[value] = true
		prefixVerified = prefixVerified || value == "valid"
	}
	for _, value := range list("prefix_countries") {
		prefixVerified = prefixVerified || isRegional(value)
	}
	signals := func(key string) []map[string]string {
		v, _ := e[key].([]map[string]string)
		if v == nil {
			return []map[string]string{}
		}
		return v
	}
	admissionMode := "none"
	switch class {
	case "SHARED_INFRA":
		admissionMode = "classification-only"
	case "CORE_CORPORATE", "LOCAL_CLOUD":
		admissionMode = "protected"
	case "SERVICE_OVERLAY_REVIEW":
		admissionMode = "overlay_review"
	}
	confirmedV6, foreignV6 := deriveIPv6SubprefixFields(e, asn, guards, affiliation, regional, families, list("sources"), mandatory, conflicts)
	out := map[string]any{
		"asn": asn, "organization": best, "org_handle": str("org_handle"),
		"proposed_group": group, "organization_relationship": relationship,
		"registration_country": regCountry, "regional_affiliation": affiliation,
		"ownership_confidence": ownershipConf, "regional_confidence": regionalConf,
		"infrastructure_confidence": infraConf, "infrastructure_type": infra,
		"false_direct_risk": risk, "evidence_status": status, "announcement_status": announcement,
		"recommended_class": class, "admission_mode": admissionMode, "lifecycle_status": lifecycle,
		"active_ipv4_prefixes": v4, "active_ipv6_prefixes": v6, "automatic_admission": false,
		"fingerprint": researchFingerprint(asn, best, regCountry, affiliation, class, lifecycle, v4, v6),
		"decision_record": map[string]any{
			"reasons": reasons, "sources": list("sources"), "source_independence": independence,
			"independent_families": families, "country_signals": signals("country_signals"),
			"ownership_signals": signals("ownership_signals"), "mandatory_source_errors": mandatory,
			"fetched_at": str("fetched_at"), "conflicts": conflicts, "missing_evidence": missing,
			"verified_facts": map[string]any{
				"org_name": org, "holder": holder, "as_name": name, "peeringdb_type": pdb,
				"rpki_statuses": sortedKeys(rpkiStatuses), "email_domains": list("email_domains"),
			},
			"evidence_checks": map[string]bool{
				"ownership_verified":              ownershipConf == "HIGH",
				"regional_verified":               regionalConf == "HIGH" && isRegional(affiliation),
				"infrastructure_purpose_verified": infraConf == "HIGH" && infra != "UNKNOWN" && infra != "SHARED_CLOUD_UNVERIFIED",
				"prefix_usage_verified":           len(v4)+len(v6) > 0 && prefixVerified,
				"no_third_party_hosting_signals":  !(cdn || isp || cloud),
			},
			"rules_version": "v42-auto-research-v3-lineage-go-advisory",
		},
	}
	if len(confirmedV6) > 0 {
		out["confirmed_ipv6_subprefixes"] = confirmedV6
	}
	if len(foreignV6) > 0 {
		out["foreign_ipv6_more_specifics"] = foreignV6
	}
	return out
}

func decodeIPv6MoreSpecificReports(raw any) []IPv6MoreSpecificsReport {
	if raw == nil {
		return nil
	}
	if typed, ok := raw.([]IPv6MoreSpecificsReport); ok {
		return typed
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []IPv6MoreSpecificsReport
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func decodeIPv6MoreSpecificRoutes(raw any) []IPv6MoreSpecificRoute {
	if raw == nil {
		return nil
	}
	if typed, ok := raw.([]IPv6MoreSpecificRoute); ok {
		return typed
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []IPv6MoreSpecificRoute
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

// deriveIPv6SubprefixFields bridges fresh IPv6 BGP more-specific observations
// from asn_research into candidate state fields consumed by admission planning:
//   - foreign_ipv6_more_specifics: canonical CIDRs from foreign-origin and Global Guard more-specifics
//   - confirmed_ipv6_subprefixes: same-origin more-specifics corroborated by >=2 independent
//     evidence families including a non-BGP regional family (e.g. RIR_REGISTRATION / OPERATOR_GEOFEED)
//     and an unambiguous regional country, without fabricating claims on outage or conflict.
func deriveIPv6SubprefixFields(
	e map[string]any,
	asn uint32,
	guards map[uint32]bool,
	affiliation string,
	regional map[string]any,
	families, sources, mandatory, conflicts []string,
) ([]ConfirmedIPv6Subprefix, []string) {
	reports := decodeIPv6MoreSpecificReports(e["ipv6_more_specifics"])
	conflictRoutes := decodeIPv6MoreSpecificRoutes(e["ipv6_more_specific_conflicts"])
	guardRoutes := decodeIPv6MoreSpecificRoutes(e["ipv6_more_specific_global_guard_routes"])

	foreignSet := map[string]bool{}
	addForeign := func(rawPrefix string) {
		if p, err := canonicalIPv6Subprefix(rawPrefix); err == nil {
			foreignSet[p.String()] = true
		}
	}
	for _, rep := range reports {
		if rep.SourceStatus != "AVAILABLE" {
			continue
		}
		for _, r := range rep.ForeignOriginRoutes {
			addForeign(r.Prefix)
		}
		for _, r := range rep.GlobalGuardRoutes {
			addForeign(r.Prefix)
		}
		for _, r := range rep.MoreSpecifics {
			if guards[r.OriginASN] || (asn > 0 && r.OriginASN != asn) {
				addForeign(r.Prefix)
			}
		}
	}
	for _, r := range conflictRoutes {
		addForeign(r.Prefix)
	}
	for _, r := range guardRoutes {
		addForeign(r.Prefix)
	}
	foreignCIDRs := sortedKeys(foreignSet)

	isRegional := affiliation == "RU" || affiliation == "BY" || affiliation == "KZ"
	if asn == 0 || guards[asn] || !isRegional || len(mandatory) > 0 || len(conflicts) > 0 || len(families) < 2 {
		return nil, foreignCIDRs
	}
	if regional["status"] == "CONFLICT" {
		return nil, foreignCIDRs
	}
	rv, _ := regional["values"].([]string)
	if len(rv) != 1 || rv[0] != affiliation {
		return nil, foreignCIDRs
	}
	regFamilies, _ := regional["independent_families"].([]string)
	hasNonBGPRegional := false
	for _, fam := range regFamilies {
		if fam != "" && fam != "BGP_ROUTING" {
			hasNonBGPRegional = true
			break
		}
	}
	if !hasNonBGPRegional {
		return nil, foreignCIDRs
	}

	sameSet := map[string]bool{}
	for _, rep := range reports {
		if rep.SourceStatus != "AVAILABLE" {
			continue
		}
		for _, raw := range rep.SameOriginPrefixes {
			p, err := canonicalIPv6Subprefix(raw)
			if err != nil || p.Bits() < DefaultMinPreservedIPv6PrefixLen {
				continue
			}
			// Never nominate an exact prefix that also has a foreign or Global Guard origin (MOAS).
			if foreignSet[p.String()] {
				continue
			}
			sameSet[p.String()] = true
		}
	}
	if len(sameSet) == 0 {
		return nil, foreignCIDRs
	}
	confirmed := make([]ConfirmedIPv6Subprefix, 0, len(sameSet))
	for _, pfx := range sortedKeys(sameSet) {
		confirmed = append(confirmed, ConfirmedIPv6Subprefix{
			Prefix:              pfx,
			OriginASN:           asn,
			Country:             affiliation,
			EvidenceSources:     append([]string{}, sources...),
			IndependentFamilies: append([]string{}, families...),
			MoreSpecificBGP:     true,
		})
	}
	return confirmed, foreignCIDRs
}

func normalizeResearchGroup(org string, asn uint32) string {
	cleaned := strings.Join(strings.Fields(org), " ")
	if cleaned == "" {
		return fmt.Sprintf("AS%d", asn)
	}
	// Remove only anchored legal forms and explicit network labels.
	const legal = `(?:republican unitary telecommunication enterprise|closed joint[ -]stock company|public joint[ -]stock company|joint[ -]stock company|limited liability company|state corporation(?: bank of development)?|non-state pension fund|autonomous non-profit organization|s\.r\.o\.?|llc|llp|jsc|pjsc|ojsc|cjsc|ao|pao|ooo|zao|ano|ltd|inc|gmbh|co\.?)`
	prefix := regexp.MustCompile(`(?i)^` + legal + `\s+`)
	suffix := regexp.MustCompile(`(?i)[,\s]+` + legal + `\.?$`)
	label := regexp.MustCompile(fmt.Sprintf(`(?i)(?:\s+as%d|[-\s]+as|\.(?:ru|kz|by))$`, asn))
	for {
		stripped := strings.Trim(prefix.ReplaceAllString(cleaned, ""), " \"'.,")
		stripped = strings.Trim(suffix.ReplaceAllString(stripped, ""), " \"'.,")
		stripped = strings.Trim(label.ReplaceAllString(stripped, ""), " \"'.,")
		// Some LLP registrations append the operating entity designation.
		if strings.HasSuffix(strings.ToLower(cleaned), " llp") && strings.HasSuffix(strings.ToLower(stripped), " operations") {
			stripped = strings.TrimSpace(stripped[:len(stripped)-len(" operations")])
		}
		if stripped == cleaned || len([]rune(stripped)) < 3 {
			break
		}
		cleaned = stripped
	}
	runes := []rune(cleaned)
	return string(runes[:min(64, len(runes))])
}

// Match the pinned Python json.dumps(sort_keys=True) fingerprint wire format.
// MANUAL_REVIEW intentionally fingerprints differently from AUTO_APPROVED.
func researchFingerprint(asn uint32, org, regCountry, affiliation, class, lifecycle string, v4, v6 []string) string {
	quote := func(value string) string {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		// Encoding a string into a bytes.Buffer cannot fail.
		_ = enc.Encode(value)
		var out strings.Builder
		for _, r := range strings.TrimSuffix(buf.String(), "\n") {
			if r < 0x7f {
				out.WriteRune(r)
			} else if r <= 0xffff {
				fmt.Fprintf(&out, `\u%04x`, r)
			} else {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
			}
		}
		return out.String()
	}
	array := func(values []string) string {
		parts := make([]string, len(values))
		for i, value := range values {
			parts[i] = quote(value)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	payload := fmt.Sprintf(`{"asn": %d, "lifecycle": %s, "org": %s, "rec_class": %s, "reg_country": %s, "regional_aff": %s, "v4": %s, "v6": %s}`, asn, quote(lifecycle), quote(org), quote(class), quote(regCountry), quote(affiliation), array(v4), array(v6))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))[:16]
}
