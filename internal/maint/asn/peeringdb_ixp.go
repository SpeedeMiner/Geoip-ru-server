package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	peeringDBIXPLimit        = 25
	peeringDBIXPPageSize     = 250
	peeringDBIXPMaxPages     = 40
	peeringDBIXPMaxRIRChecks = 250
	peeringDBIXPMaxBody      = 8 << 20
	peeringDBIXPInterval     = 1500 * time.Millisecond
)

type peeringDBIXP struct {
	ID      int
	Name    string
	Country string
}

// The first four IDs are the requested exchange IDs. PeeringDB also lists
// MSK-IX Saint-Petersburg as 107 and PITER-IX Saint-Petersburg as 2149.
// Historical DATAIX is listed as GNM-IX (358); check the returned IX name
// before attributing any membership to an exchange.
var peeringDBIXPs = []peeringDBIXP{
	{100, "MSK-IX", "RU"},
	{268, "SPB-IX", "RU"},
	{450, "DATAIX", "RU"},
	{1060, "Piter-IX", "RU"},
	{2497, "KazNIX", "KZ"},
	{275, "BY-IX", "BY"},
	{107, "SPB-IX", "RU"},
	{2149, "Piter-IX", "RU"},
	{358, "DATAIX", "NL"},
}

var peeringDBIXPTransitDenylist = map[uint32]struct{}{
	112: {}, 174: {}, 1299: {}, 2914: {}, 3257: {},
	3356: {}, 6461: {}, 6762: {}, 6939: {}, 7018: {},
}

type peeringDBIXPMember struct {
	ASN         uint32 `json:"asn"`
	IXID        int    `json:"ix_id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Operational *bool  `json:"operational"`
}

// Names in netixlan are "exchange: network". Reject mismatches so a
// reassigned or obsolete ID cannot attribute an unrelated network to an IXP.
func peeringDBIXPNameMatches(ix peeringDBIXP, name string) bool {
	exchange, _, ok := strings.Cut(name, ":")
	if !ok && ix.ID != 358 {
		return false
	}
	exchange = strings.ToUpper(strings.TrimSpace(exchange))
	switch ix.ID {
	case 107:
		return strings.HasPrefix(exchange, "MSK-IX SAINT-PETERSBURG")
	case 358:
		return exchange == "GNM-IX" || strings.HasPrefix(exchange, "GNM-IX ")
	default:
		return exchange == strings.ToUpper(ix.Name) || strings.HasPrefix(exchange, strings.ToUpper(ix.Name)+" ")
	}
}

func waitPeeringDBIXP(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Fetch every page before using the membership snapshot. A partial response
// is retried on the next daily audit and never starts the weekly cooldown.
func fetchPeeringDBIXP(ctx context.Context, client *http.Client, wait func(context.Context, time.Duration) error) (map[uint32]map[string]bool, []string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	bounded := *client
	bounded.Timeout = 15 * time.Second
	members := map[uint32]map[string]bool{}
	warnings := []string{}
	requests := 0
	for _, ix := range peeringDBIXPs {
		for page := 0; page < peeringDBIXPMaxPages; page++ {
			if requests > 0 {
				if err := wait(ctx, peeringDBIXPInterval); err != nil {
					return nil, warnings, err
				}
			}
			url := fmt.Sprintf("https://www.peeringdb.com/api/netixlan?ix_id=%d&depth=0&limit=%d&skip=%d", ix.ID, peeringDBIXPPageSize, page*peeringDBIXPPageSize)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return nil, warnings, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "Geoip-ru-server-v42-audit/1.0")
			requests++
			resp, err := bounded.Do(req)
			if err != nil {
				return nil, warnings, fmt.Errorf("IX %d: %w", ix.ID, err)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				return nil, warnings, fmt.Errorf("IX %d: HTTP %d", ix.ID, resp.StatusCode)
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, peeringDBIXPMaxBody))
			_ = resp.Body.Close()
			// A full buffer may be truncated, so reject it as well.
			if readErr != nil || len(raw) >= peeringDBIXPMaxBody {
				return nil, warnings, fmt.Errorf("IX %d: invalid or oversized response", ix.ID)
			}
			var doc struct {
				Data []peeringDBIXPMember `json:"data"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || doc.Data == nil || len(doc.Data) > peeringDBIXPPageSize {
				return nil, warnings, fmt.Errorf("IX %d: invalid response", ix.ID)
			}
			for _, member := range doc.Data {
				if member.IXID != ix.ID || member.ASN == 0 || (member.Status != "" && member.Status != "ok") || (member.Operational != nil && !*member.Operational) {
					continue
				}
				if !peeringDBIXPNameMatches(ix, member.Name) {
					warnings = append(warnings, fmt.Sprintf("IX %d: exchange name mismatch", ix.ID))
					continue
				}
				if members[member.ASN] == nil {
					members[member.ASN] = map[string]bool{}
				}
				members[member.ASN][ix.Name] = true
			}
			if len(doc.Data) < peeringDBIXPPageSize {
				break
			}
			if page == peeringDBIXPMaxPages-1 {
				return nil, warnings, fmt.Errorf("IX %d: page limit exceeded", ix.ID)
			}
		}
	}
	return members, researchStrings(warnings), nil
}

func ixpDiscoverySources(entry map[string]any) []string {
	sources := researchStrings(entry["evidence_sources"], entry["discovery_sources"])
	if s := researchText(entry["discovery_source"]); s != "" {
		sources = researchStrings(sources, []string{s})
	}
	out := []string{}
	for _, source := range sources {
		if strings.HasPrefix(source, "peeringdb:ixp:") && len(source) > len("peeringdb:ixp:") {
			out = append(out, source)
		}
	}
	return out
}

func allIXPDiscoverySources(entry map[string]any) []string {
	sources := researchStrings(entry["evidence_sources"], entry["discovery_sources"])
	if s := researchText(entry["discovery_source"]); s != "" {
		sources = researchStrings(sources, []string{s})
	}
	out := []string{}
	for _, source := range sources {
		if (strings.HasPrefix(source, "peeringdb:ixp:") && len(source) > len("peeringdb:ixp:")) ||
			(strings.HasPrefix(source, "peeringdb:ru-ixp-member:") && len(source) > len("peeringdb:ru-ixp-member:")) {
			out = append(out, source)
		}
	}
	return out
}

func ixpRegionalCountry(country string) bool {
	return country == "RU" || country == "BY" || country == "KZ"
}

// A country must be established from RIR data before an ASN enters research.
// Unknown or mismatched responses cannot establish foreign registration.
func peeringDBIXPRIRCountry(asn uint32, fetch auditJSONFetcher) (string, error) {
	subject := fmt.Sprintf("AS%d", asn)
	doc, err := fetch("https://stat.ripe.net/data/rir-stats-country/data.json?resource=" + subject)
	if err != nil {
		return "", err
	}
	data, _ := doc["data"].(map[string]any)
	rows, ok := data["located_resources"].([]any)
	if doc["status"] != "ok" || !ok {
		return "", fmt.Errorf("invalid RIR response")
	}
	if params, ok := data["parameters"].(map[string]any); ok && params["query_resource"] != nil && !researchResourceExact(map[string]any{"resource": params["query_resource"]}, subject) {
		return "", fmt.Errorf("mismatched RIR query resource")
	}
	country := ""
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if !researchResourceExact(row, subject) {
			return "", fmt.Errorf("mismatched RIR resource")
		}
		location := researchCountry(researchText(row["location"]))
		if ixpRegionalCountry(location) {
			return location, nil
		}
		if location != "" && country == "" {
			country = location
		}
	}
	return country, nil
}

// discoverPeeringDBIXP enqueues advisory candidates into the existing
// research state. Only a completed scan starts the seven-day cooldown.
func discoverPeeringDBIXP(ctx context.Context, state map[string]any, known, guards map[uint32]bool, client *http.Client, fetch auditJSONFetcher, now time.Time, wait func(context.Context, time.Duration) error) map[string]any {
	return discoverPeeringDBIXPWithOptions(ctx, state, known, guards, client, fetch, now, wait, false)
}

// discoverPeeringDBRussianIXP enqueues both foreign-registered and regional
// RU/BY/KZ IXP members while preserving caps, deduplication, and advisory-only
// semantics.
func discoverPeeringDBRussianIXP(ctx context.Context, state map[string]any, known, guards map[uint32]bool, client *http.Client, fetch auditJSONFetcher, now time.Time, wait func(context.Context, time.Duration) error) map[string]any {
	return discoverPeeringDBIXPWithOptions(ctx, state, known, guards, client, fetch, now, wait, true)
}

func discoverPeeringDBIXPWithOptions(ctx context.Context, state map[string]any, known, guards map[uint32]bool, client *http.Client, fetch auditJSONFetcher, now time.Time, wait func(context.Context, time.Duration) error, includeRegional bool) map[string]any {
	report := map[string]any{"status": "SKIPPED", "automatic_admission": false, "candidates": []map[string]any{}, "warnings": []string{}}
	last := researchTime(state["peeringdb_ixp_last_run_at"])
	if !last.IsZero() && !last.After(now) && now.Sub(last) < 7*24*time.Hour {
		report["status"] = "COOLDOWN"
		return report
	}
	members, warnings, err := fetchPeeringDBIXP(ctx, client, wait)
	if err != nil {
		report["status"] = "SOURCE_UNAVAILABLE"
		report["warnings"] = append(warnings, "PeeringDB IXP discovery: "+err.Error())
		return report
	}
	candidates, _ := state["candidates"].(map[string]any)
	asns := make([]uint32, 0, len(members))
	for asn := range members {
		entry, _ := candidates[fmt.Sprint(asn)].(map[string]any)
		seen := len(ixpDiscoverySources(entry)) > 0
		if includeRegional {
			seen = len(allIXPDiscoverySources(entry)) > 0
		}
		if _, denied := peeringDBIXPTransitDenylist[asn]; denied || known[asn] || guards[asn] || entry["lifecycle_status"] == "REJECTED_POLICY" || seen {
			continue
		}
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	cursor, _ := researchCounter(state["peeringdb_ixp_cursor_asn"])
	start := sort.Search(len(asns), func(i int) bool { return uint64(asns[i]) > uint64(cursor) })
	if start == len(asns) {
		start = 0
	}
	// Resume at the next ASN after a cap or a temporary RIR failure.
	ordered := asns[start:]
	rows := []map[string]any{}
	checks := 0
	lastChecked := uint32(0)
	interrupted := false
	for _, asn := range ordered {
		if len(rows) == peeringDBIXPLimit || checks == peeringDBIXPMaxRIRChecks {
			break
		}
		if ctx.Err() != nil {
			warnings = append(warnings, "PeeringDB IXP RIR checks: budget expired")
			interrupted = true
			break
		}
		checks++
		country, err := peeringDBIXPRIRCountry(asn, fetch)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("AS%d RIR lookup unavailable: %v", asn, err))
			interrupted = true
			break
		}
		lastChecked = asn
		regional := ixpRegionalCountry(country)
		if country == "" || (regional && !includeRegional) {
			continue
		}
		sources, reasons := []string{}, []string{}
		for _, name := range sortedKeys(members[asn]) {
			if regional {
				sources = append(sources, "peeringdb:ru-ixp-member:"+name)
				reasons = append(reasons, "PeeringDB regional member at "+name)
			} else {
				sources = append(sources, "peeringdb:ixp:"+name)
				reasons = append(reasons, "PeeringDB member at "+name+" (non-RIR-RU/BY/KZ ASN)")
			}
		}
		cats, rank := ClassifyDiscoveryPriority(DiscoveryCandidateInput{
			ASN:                asn,
			Country:            country,
			DiscoverySources:   sources,
			DiscoveryReasons:   reasons,
			IsRussianIXPMember: includeRegional,
			AutomaticAdmission: false,
		})
		rows = append(rows, map[string]any{
			"asn":                  asn,
			"discovery_sources":    sources,
			"discovery_reasons":    reasons,
			"discovery_source":     sources[0],
			"discovery_reason":     reasons[0],
			"registration_country": country,
			"priority_categories":  cats,
			"priority_rank":        rank,
			"automatic_admission":  false,
		})
	}
	if lastChecked != 0 {
		state["peeringdb_ixp_cursor_asn"] = lastChecked
	}
	complete := !interrupted && (checks == len(ordered) || len(rows) == peeringDBIXPLimit)
	if complete && checks == len(ordered) {
		state["peeringdb_ixp_cursor_asn"] = 0
	}
	if complete {
		state["peeringdb_ixp_last_run_at"] = now.UTC().Format(time.RFC3339Nano)
		report["status"] = "COLLECTED"
	} else {
		report["status"] = "PARTIAL"
	}
	state["peeringdb_ixp_checkpoint_at"] = now.UTC().Format(time.RFC3339Nano)
	enqueueResearchCandidates(state, rows, now)
	report["candidates"], report["warnings"], report["rir_checks"] = rows, researchStrings(warnings), checks
	return report
}
