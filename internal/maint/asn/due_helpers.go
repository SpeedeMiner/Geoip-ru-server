package asn

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"time"
)

func enqueueMigratedOrigins(research map[string]any, origins []uint32, known, guards map[uint32]bool, source string, now time.Time) bool {
	if research == nil || len(origins) == 0 {
		return false
	}
	cands, ok := research["candidates"].(map[string]any)
	if !ok {
		cands = map[string]any{}
		research["candidates"] = cands
	}
	changed := false
	nowISO := findingISO(now)
	for _, asn := range origins {
		if asn == 0 || known[asn] || guards[asn] {
			continue
		}
		key := strconv.FormatUint(uint64(asn), 10)
		if _, exists := cands[key]; exists {
			continue
		}
		cands[key] = map[string]any{
			"asn":                 asn,
			"lifecycle_status":    "RESEARCH_PENDING",
			"discovered_at":       nowISO,
			"updated_at":          nowISO,
			"source":              source,
			"automatic_admission": false,
			"decision":            "MANUAL_REVIEW",
		}
		changed = true
	}
	return changed
}

func fetchIndependentRoutingStatus(fetch auditJSONFetcher, asn uint32) *IndependentRoutingStatus {
	doc, err := fetch(fmt.Sprintf("https://stat.ripe.net/data/routing-status/data.json?resource=AS%d", asn))
	if err != nil || doc["status"] != "ok" {
		return &IndependentRoutingStatus{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		return &IndependentRoutingStatus{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	out := &IndependentRoutingStatus{SourceStatus: "AVAILABLE"}
	if ann, ok := data["announced_space"].(map[string]any); ok {
		if v4, ok := ann["v4"].(map[string]any); ok {
			if n, ok := auditInt(v4["prefixes"]); ok {
				out.V4Prefixes = int(n)
			}
		}
		if v6, ok := ann["v6"].(map[string]any); ok {
			if n, ok := auditInt(v6["prefixes"]); ok {
				out.V6Prefixes = int(n)
			}
		}
	}
	if vis, ok := data["visibility"].(map[string]any); ok {
		for _, af := range []string{"v4", "v6"} {
			if fam, ok := vis[af].(map[string]any); ok {
				if n, ok := auditInt(fam["ris_peers_seeing"]); ok && int(n) > out.RISPeersSeeing {
					out.RISPeersSeeing = int(n)
				}
			}
		}
	}
	out.Active = out.V4Prefixes > 0 || out.V6Prefixes > 0 || out.RISPeersSeeing > 0
	return out
}

func fetchPrefixOriginObservation(fetch auditJSONFetcher, prefix string) PrefixOriginObservation {
	doc, err := fetch("https://stat.ripe.net/data/prefix-overview/data.json?" + url.Values{"resource": {prefix}}.Encode())
	if err != nil || doc["status"] != "ok" {
		return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	data, ok := doc["data"].(map[string]any)
	if !ok {
		return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	rawASNs, ok := data["asns"].([]any)
	if !ok {
		return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
	}
	origins := make([]uint32, 0, len(rawASNs))
	for _, raw := range rawASNs {
		entry, _ := raw.(map[string]any)
		n, ok := auditInt(entry["asn"])
		if !ok || n <= 0 || n > 4294967295 {
			return PrefixOriginObservation{SourceStatus: "SOURCE_UNAVAILABLE"}
		}
		origins = append(origins, uint32(n))
	}
	return PrefixOriginObservation{
		SourceStatus: "AVAILABLE",
		Origins:      normalizeSortedOrigins(origins),
	}
}

func normalizeSortedOrigins(origins []uint32) []uint32 {
	seen := map[uint32]bool{}
	out := make([]uint32, 0, len(origins))
	for _, origin := range origins {
		if origin != 0 && !seen[origin] {
			seen[origin] = true
			out = append(out, origin)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
