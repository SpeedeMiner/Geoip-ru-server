package maint

import (
	"net/netip"
	"regexp"
	"time"
)

// DiscoveryPrefixEvidence is a locally reviewed, pinned evidence record, not
// an acquisition adapter. The caller must verify the underlying primary
// sources and their export rights before supplying it. Never publish rows.
type DiscoveryPrefixEvidence struct {
	Prefix netip.Prefix           `json:"prefix"`
	Route  netip.Prefix           `json:"route"`
	Origin uint32                 `json:"origin"`
	Claims []DiscoveryPrefixClaim `json:"claims"`
	ROV    DiscoveryPrefixROV     `json:"rov"`
}

type DiscoveryPrefixClaim struct {
	Kind       string       `json:"kind"`
	Source     string       `json:"source"`
	Lineage    string       `json:"lineage"`
	Export     string       `json:"export"`
	Digest     string       `json:"sha256"`
	ObservedAt string       `json:"observed_at"`
	Status     string       `json:"status"`
	Prefix     netip.Prefix `json:"prefix"`
	Origin     uint32       `json:"origin"`
	Country    string       `json:"country"`
}

type DiscoveryVRP struct {
	Prefix    netip.Prefix `json:"prefix"`
	ASN       uint32       `json:"asn"`
	MaxLength int          `json:"maxLength"`
}

// VRPs must be the complete covering set from an already validated public
// export. A caller-supplied digest is a byte identity, not cryptographic RPKI
// verification or independent verification of the operator's geography.
type DiscoveryPrefixROV struct {
	Status     string         `json:"status"`
	ObservedAt string         `json:"observed_at"`
	Digest     string         `json:"sha256"`
	Export     string         `json:"export"`
	Complete   bool           `json:"complete"`
	Route      netip.Prefix   `json:"route"`
	Origin     uint32         `json:"origin"`
	VRPs       []DiscoveryVRP `json:"vrps"`
}

type DiscoveryPrefixDecision struct {
	Tier       string
	Reason     string
	ROV        string
	NextReview time.Time
}

var discoveryEvidenceDigest = regexp.MustCompile("^[0-9a-f]{64}$")
var discoveryEvidenceCountry = regexp.MustCompile("^[A-Z]{2}$")

// Exact, canonical scope is required; never expand one claim to an ASN.
func validDiscoveryPrefix(p netip.Prefix) bool {
	return p.IsValid() && p == p.Masked() && p.Bits() > 0 && !p.Addr().Is4In6()
}

func discoveryReviewStamp(raw string, asOf time.Time, ttl time.Duration) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	return t, err == nil && !t.After(asOf) && !t.Before(asOf.Add(-ttl))
}

// DiscoveryROVStatus implements origin authorization only, following the
// existing Wave 9 contract. A valid covering VRP wins over all nonmatches.
func DiscoveryROVStatus(route netip.Prefix, origin uint32, e DiscoveryPrefixROV, asOf time.Time) string {
	if !validDiscoveryPrefix(route) || origin == 0 || e.Route != route || e.Origin != origin ||
		e.Status != "AVAILABLE" || e.Export != "PUBLIC" || !e.Complete || e.VRPs == nil ||
		!discoveryEvidenceDigest.MatchString(e.Digest) {
		return "UNKNOWN"
	}
	if _, ok := discoveryReviewStamp(e.ObservedAt, asOf, 24*time.Hour); !ok {
		return "UNKNOWN"
	}
	covered, sameOrigin, valid := false, false, false
	for _, vrp := range e.VRPs {
		p := vrp.Prefix
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || vrp.MaxLength < p.Bits() || vrp.MaxLength > p.Addr().BitLen() ||
			p.Addr().BitLen() != route.Addr().BitLen() || p.Bits() > route.Bits() || !p.Contains(route.Addr()) {
			return "UNKNOWN"
		}
		covered = true
		if vrp.ASN == origin {
			sameOrigin = true
			if route.Bits() <= vrp.MaxLength {
				valid = true
			}
		}
	}
	switch {
	case valid:
		return "VALID"
	case sameOrigin:
		return "INVALID_LENGTH"
	case covered:
		return "INVALID_ASN"
	default:
		return "NOT_FOUND"
	}
}

// EvaluateDiscoveryPrefixReview reuses the ASN research source taxonomy and
// 14-day freshness policy, but requires independent exact-prefix operator
// locality rather than ASN affiliation. The result is always manual review.
func EvaluateDiscoveryPrefixReview(prefix, route netip.Prefix, origin uint32, e DiscoveryPrefixEvidence, asOf time.Time, masksClear bool) DiscoveryPrefixDecision {
	d := DiscoveryPrefixDecision{Tier: "TIER_2", Reason: "independent_exact_locality_and_policy_review_required", ROV: "UNKNOWN", NextReview: asOf.Add(24 * time.Hour)}
	if !validDiscoveryPrefix(prefix) || !validDiscoveryPrefix(route) || origin == 0 ||
		prefix.Addr().BitLen() != route.Addr().BitLen() || route.Bits() > prefix.Bits() || !route.Contains(prefix.Addr()) ||
		e.Prefix != prefix || e.Route != route || e.Origin != origin {
		d.Tier, d.Reason = "UNKNOWN", "unbound_exact_evidence"
		return d
	}
	d.ROV = DiscoveryROVStatus(route, origin, e.ROV, asOf)
	if d.ROV != "UNKNOWN" {
		stamp, _ := discoveryReviewStamp(e.ROV.ObservedAt, asOf, 24*time.Hour)
		if due := stamp.Add(24 * time.Hour); due.Before(d.NextReview) {
			d.NextReview = due
		}
	}
	// RIR assignment and registration share a lineage. Positive upstream
	// GeoIP, ASN metadata, mirrors and RPKI never vote for locality.
	countries := map[string]string{}
	rirDigests, operatorDigests := map[string]bool{}, map[string]bool{}
	for _, c := range e.Claims {
		if c.Prefix != prefix || c.Origin != origin || c.Status != "CONFIRMED" || c.Export != "PUBLIC" ||
			!discoveryEvidenceDigest.MatchString(c.Digest) || !discoveryEvidenceCountry.MatchString(c.Country) ||
			c.Country == "XX" || c.Country == "ZZ" || planningFresh(c.ObservedAt, asOf) != "" {
			continue
		}
		stamp, ok := discoveryReviewStamp(c.ObservedAt, asOf, 14*24*time.Hour)
		if !ok {
			continue
		}
		_, _, family, _, _ := researchSourceSpec(c.Source)
		switch c.Kind {
		case "RIR_ASSIGNMENT":
			if c.Source != "rir:delegated" || family != "RIR_REGISTRATION" || c.Lineage != family {
				continue
			}
		case "RIR_REGISTRATION":
			if c.Source != "ripestat:prefix-whois:"+prefix.String() || family != "RIR_REGISTRATION" || c.Lineage != family {
				continue
			}
		case "OPERATOR_NON_TARGET":
			if c.Source != "operator:service-inventory" || c.Lineage != "OPERATOR_PRIMARY" {
				continue
			}
		case "OPERATOR_LOCALITY":
			if (c.Source != "operator:geofeed" && c.Source != "operator:service-inventory") || c.Lineage != "OPERATOR_PRIMARY" {
				continue
			}
		default:
			continue
		}
		if prev := countries[c.Kind]; prev != "" && prev != c.Country {
			d.Tier, d.Reason = "UNKNOWN", "conflicting_exact_evidence"
			return d
		}
		countries[c.Kind] = c.Country
		if c.Kind == "OPERATOR_LOCALITY" || c.Kind == "OPERATOR_NON_TARGET" {
			operatorDigests[c.Digest] = true
		} else {
			rirDigests[c.Digest] = true
		}
		if due := stamp.Add(14 * 24 * time.Hour); due.Before(d.NextReview) {
			d.NextReview = due
		}
	}
	assignment, registration, locality := countries["RIR_ASSIGNMENT"], countries["RIR_REGISTRATION"], countries["OPERATOR_LOCALITY"]
	if assignment == "" || registration == "" || locality == "" {
		return d
	}
	independent := false
	for digest := range operatorDigests {
		if !rirDigests[digest] {
			independent = true
		}
	}
	if !independent {
		d.Reason = "correlated_evidence_digest"
		return d
	}
	if assignment != registration || assignment != locality {
		d.Tier, d.Reason = "UNKNOWN", "conflicting_exact_evidence"
		return d
	}
	if !isRegionalCountryCode(locality) {
		if countries["OPERATOR_NON_TARGET"] != locality {
			d.Reason = "foreign_location_does_not_establish_non_target_purpose"
			return d
		}
		d.Tier, d.Reason = "TIER_3", "independent_exact_nonregional_non_target_evidence"
		return d
	}
	if countries["OPERATOR_NON_TARGET"] != "" {
		d.Tier, d.Reason = "UNKNOWN", "conflicting_exact_service_purpose"
		return d
	}
	if !masksClear {
		d.Reason = "effective_or_admission_mask_review_required"
		return d
	}
	if d.ROV != "VALID" {
		d.Reason = "exact_origin_authorization_not_confirmed"
		return d
	}
	d.Tier, d.Reason = "TIER_1", "independent_exact_regional_evidence_manual_review"
	return d
}
