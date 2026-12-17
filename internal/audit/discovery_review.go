package audit

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type discoveryReviewKey struct {
	route  netip.Prefix
	origin uint32
}

type discoveryReviewInputs struct {
	asOf      time.Time
	routeAt   time.Time
	admission ipset.Space
	effective *ipset.Space
	evidence  map[discoveryReviewKey][]maint.DiscoveryPrefixEvidence
	status    string
}

type discoveryReviewDocument struct {
	Schema                string                          `json:"schema"`
	ReleaseManifestSHA256 string                          `json:"release_manifest_sha256"`
	RISIPv4SHA256         string                          `json:"ris_ipv4_sha256"`
	RISIPv6SHA256         string                          `json:"ris_ipv6_sha256"`
	RISObservedAt         string                          `json:"ris_observed_at"`
	EffectiveSHA256       string                          `json:"effective_sha256"`
	Rows                  []maint.DiscoveryPrefixEvidence `json:"rows"`
}

// The effective mask is a separate, independently pinned same-generation
// input. Missing/corrupt input is not a measured empty mask.
func readDiscoveryEffective(path, digest string) *ipset.Space {
	raw, ok := discoveryPinnedBytes(path, digest, replay.MaxAssetBytes)
	if !ok {
		return nil
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(raw), "\n") {
		p, present, err := replay.ParseBlockedLine(line)
		if err != nil {
			return nil
		}
		if present {
			prefixes = append(prefixes, p)
		}
	}
	s, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return nil
	}
	return &s
}

func readDiscoveryReview(opts PositiveDiscoveryOptions, asOf time.Time, admission ipset.Space) discoveryReviewInputs {
	out := discoveryReviewInputs{asOf: asOf, admission: admission, status: "NOT_MEASURED"}
	out.routeAt, _ = time.Parse(time.RFC3339Nano, opts.RISObservedAt)
	out.effective = readDiscoveryEffective(opts.EffectivePath, opts.EffectiveSHA256)
	if opts.ReviewEvidence == "" && opts.ReviewEvidenceSHA256 == "" {
		return out
	}
	out.status = "UNKNOWN"
	raw, ok := discoveryPinnedBytes(opts.ReviewEvidence, opts.ReviewEvidenceSHA256, 16<<20)
	var doc discoveryReviewDocument
	if !ok || json.Unmarshal(raw, &doc) != nil || doc.Schema != "v42-discovery-prefix-review-v1" || doc.Rows == nil ||
		doc.ReleaseManifestSHA256 != opts.ReleaseManifestSHA256 || doc.RISIPv4SHA256 != opts.RISIPv4SHA256 ||
		doc.RISIPv6SHA256 != opts.RISIPv6SHA256 || doc.RISObservedAt != opts.RISObservedAt ||
		doc.EffectiveSHA256 != opts.EffectiveSHA256 {
		return out
	}
	byRoute := map[discoveryReviewKey][]maint.DiscoveryPrefixEvidence{}
	seen := map[struct {
		discoveryReviewKey
		prefix netip.Prefix
	}]bool{}
	for _, e := range doc.Rows {
		p, route := e.Prefix, e.Route
		if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() ||
			!route.IsValid() || route != route.Masked() || route.Bits() == 0 || route.Addr().Is4In6() ||
			p.Addr().BitLen() != route.Addr().BitLen() || route.Bits() > p.Bits() || !route.Contains(p.Addr()) || e.Origin == 0 {
			return out
		}
		key := discoveryReviewKey{route, e.Origin}
		exact := struct {
			discoveryReviewKey
			prefix netip.Prefix
		}{key, p}
		if seen[exact] {
			return out // conflicting or repeated evidence rows cannot choose a winner
		}
		seen[exact] = true
		byRoute[key] = append(byRoute[key], e)
	}
	for key := range byRoute {
		rows := byRoute[key]
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Prefix.Bits() != rows[j].Prefix.Bits() {
				return rows[i].Prefix.Bits() > rows[j].Prefix.Bits()
			}
			return rows[i].Prefix.Addr().Compare(rows[j].Prefix.Addr()) < 0
		})
	}
	out.evidence, out.status = byRoute, "PARTIAL_REVIEW"
	return out
}

func discoveryOriginFresh(raw string, asOf time.Time) bool {
	stamp, err := time.Parse(time.RFC3339Nano, raw)
	return err == nil && !stamp.After(asOf) && !stamp.Before(asOf.Add(-24*time.Hour))
}

// Only split at exact reviewed scopes within an already clipped BGP lead.
// A broader or overlapping record cannot authorize a residual fragment.
func classifyDiscoveryRows(rows []DiscoveryCandidate, review discoveryReviewInputs) []DiscoveryCandidate {
	out := make([]DiscoveryCandidate, 0, len(rows))
	scoped := func(row DiscoveryCandidate, p netip.Prefix) DiscoveryCandidate {
		row.Prefix = p
		attribution := map[string][]netip.Prefix{}
		for name, cidrs := range row.Attribution {
			if clipped := discoveryClip(cidrs, p); len(clipped) != 0 {
				attribution[name] = clipped
			}
		}
		row.Attribution = attribution
		return row
	}
	for _, row := range rows {
		row.NextReview = review.asOf.Add(24 * time.Hour)
		row.ROV = "UNKNOWN"
		if row.Route.IsValid() && !review.routeAt.IsZero() {
			if due := review.routeAt.Add(24 * time.Hour); due.Before(row.NextReview) {
				row.NextReview = due
			}
		}
		if row.Tier != "TIER_2" || len(row.Origins) != 1 {
			out = append(out, row)
			continue
		}
		evidence := review.evidence[discoveryReviewKey{row.Route, row.Origins[0]}]
		if len(evidence) == 0 {
			out = append(out, row)
			continue
		}
		remaining, _ := ipset.FromPrefixes([]netip.Prefix{row.Prefix})
		for _, e := range evidence {
			if e.Prefix.Bits() < row.Prefix.Bits() || !row.Prefix.Contains(e.Prefix.Addr()) {
				continue
			}
			one, _ := ipset.FromPrefixes([]netip.Prefix{e.Prefix})
			if !remaining.Intersect(one).Equal(one) {
				continue
			}
			masksClear := review.effective != nil && one.Intersect(review.admission).IsEmpty() && one.Intersect(*review.effective).IsEmpty()
			d := maint.EvaluateDiscoveryPrefixReview(e.Prefix, row.Route, row.Origins[0], e, review.asOf, masksClear)
			piece := scoped(row, e.Prefix)
			piece.Tier, piece.Reason, piece.ROV = d.Tier, d.Reason, d.ROV
			if d.NextReview.Before(piece.NextReview) {
				piece.NextReview = d.NextReview
			}
			out = append(out, piece)
			remaining = remaining.Subtract(one)
		}
		for _, p := range remaining.ToCIDRs() {
			out = append(out, scoped(row, p))
		}
	}
	return out
}

func discoveryTierSpace(rows []DiscoveryCandidate, tier string) ipset.Space {
	var prefixes []netip.Prefix
	for _, row := range rows {
		if row.Tier == tier {
			prefixes = append(prefixes, row.Prefix)
		}
	}
	space, _ := ipset.FromPrefixes(prefixes)
	return space
}
