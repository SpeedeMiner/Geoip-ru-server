package probe

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultMinExitAgreement = 2
	DefaultExpectedCountry  = "RU"
	MaxValidASN             = 0xffffffff
)

var (
	countryCodeRe = regexp.MustCompile(`^[A-Z]{2}$`)
	asnExtractRe  = regexp.MustCompile(`^(?:AS)?([1-9][0-9]{0,9})(?: .*)?$`)
)

// IsUnavailableProbeStatus enforces the strict v42 invariant:
// unavailable/timeout/error statuses are NEVER negative evidence about a target.
func IsUnavailableProbeStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "unavailable", "timeout", "error", "probe_error", "tcp_timeout", "dns_timeout", "tls_timeout", "http_timeout", "unknown_unavailable":
		return true
	default:
		return false
	}
}

// ExitMetadataSample represents one external metadata response checking the tunnel exit.
type ExitMetadataSample struct {
	Source  string `json:"source"`
	Status  string `json:"status"` // "ok" | "unavailable" | "timeout" | "error"
	IP      string `json:"ip,omitempty"`
	ASN     string `json:"asn,omitempty"` // accepts "12345", "AS12345", or "AS12345 Org"
	Country string `json:"country,omitempty"`
	Error   string `json:"error,omitempty"`
}

// HostBaselineIdentity captures the host's external identity before tunnel bring-up
// so host-leak checks can fail closed if the tunnel exposes the host IP.
type HostBaselineIdentity struct {
	IPv4    string `json:"ipv4"`
	ASN     uint32 `json:"asn,omitempty"`
	Country string `json:"country,omitempty"`
}

// ExitIdentity is a verified, multi-source-agreed tunnel exit identity.
type ExitIdentity struct {
	IPv4            string   `json:"ipv4"`
	ASN             uint32   `json:"asn"`
	Country         string   `json:"country"`
	HTTPSStatus     int      `json:"https_status"`
	AgreeingSources int      `json:"agreeing_sources"`
	MetadataSources []string `json:"metadata_sources"`
	CheckedAt       string   `json:"checked_at,omitempty"`
}

// ParseASN parses an ASN string ("12345", "AS12345", "AS12345 Org") into a valid uint32.
func ParseASN(raw string) (uint32, error) {
	m := asnExtractRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, fmt.Errorf("invalid ASN %q", raw)
	}
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || v == 0 || v > MaxValidASN {
		return 0, fmt.Errorf("ASN out of valid 32-bit range: %q", raw)
	}
	return uint32(v), nil
}

// VerifyExitIdentity checks exit metadata samples and control HTTPS status.
// Fail-closed on conflict, insufficient agreeing sources, wrong country, or non-200 control.
// Samples with unavailable/timeout/error status are skipped rather than treated as negative target evidence.
func VerifyExitIdentity(samples []ExitMetadataSample, controlHTTPStatus int, expectedCountry string, minAgreement int) (ExitIdentity, string, error) {
	if expectedCountry == "" {
		expectedCountry = DefaultExpectedCountry
	}
	if !countryCodeRe.MatchString(expectedCountry) {
		return ExitIdentity{}, "INVALID_EXPECTED_COUNTRY", fmt.Errorf("invalid expected country %q", expectedCountry)
	}
	if minAgreement < DefaultMinExitAgreement {
		minAgreement = DefaultMinExitAgreement
	}

	type idKey struct {
		ip      string
		asn     uint32
		country string
	}
	votes := make(map[idKey]map[string]struct{})
	seenSources := make(map[string]struct{})

	for _, s := range samples {
		src := strings.TrimSpace(s.Source)
		if src == "" {
			continue
		}
		if _, dup := seenSources[src]; dup {
			continue
		}
		seenSources[src] = struct{}{}

		if IsUnavailableProbeStatus(s.Status) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(s.Status)) != "ok" {
			continue
		}
		addr, err := ParsePublicIPv4(s.IP)
		if err != nil {
			continue
		}
		asn, err := ParseASN(s.ASN)
		if err != nil {
			continue
		}
		country := strings.TrimSpace(s.Country)
		if !countryCodeRe.MatchString(country) {
			continue
		}
		key := idKey{ip: addr.String(), asn: asn, country: country}
		if len(votes) > 0 {
			if _, exists := votes[key]; !exists {
				return ExitIdentity{}, "EXIT_METADATA_CONFLICT", fmt.Errorf("conflicting exit metadata across sources")
			}
		}
		if votes[key] == nil {
			votes[key] = make(map[string]struct{})
		}
		votes[key][src] = struct{}{}
	}

	if len(votes) == 0 {
		return ExitIdentity{}, "EXIT_IDENTITY_UNAVAILABLE", fmt.Errorf("no valid exit metadata samples available")
	}

	var agreedKey idKey
	var agreedSources []string
	for k, srcs := range votes {
		agreedKey = k
		for s := range srcs {
			agreedSources = append(agreedSources, s)
		}
	}
	sort.Strings(agreedSources)

	if len(agreedSources) < minAgreement {
		return ExitIdentity{}, "INSUFFICIENT_EXIT_AGREEMENT", fmt.Errorf("only %d agreeing exit metadata source(s), need %d", len(agreedSources), minAgreement)
	}
	if agreedKey.country != expectedCountry {
		return ExitIdentity{}, "EXIT_COUNTRY_MISMATCH", fmt.Errorf("exit country %q does not match expected %q", agreedKey.country, expectedCountry)
	}
	if controlHTTPStatus != 200 {
		return ExitIdentity{}, "CONTROL_HTTPS_UNVERIFIED", fmt.Errorf("control HTTPS status %d != 200", controlHTTPStatus)
	}

	return ExitIdentity{
		IPv4:            agreedKey.ip,
		ASN:             agreedKey.asn,
		Country:         agreedKey.country,
		HTTPSStatus:     controlHTTPStatus,
		AgreeingSources: len(agreedSources),
		MetadataSources: agreedSources,
	}, "VERIFIED", nil
}

// SameExitIdentity verifies that preflight and postflight exit identities are valid and identical.
func SameExitIdentity(before, after *ExitIdentity, expectedCountry string, minAgreement int) bool {
	if before == nil || after == nil {
		return false
	}
	if expectedCountry == "" {
		expectedCountry = DefaultExpectedCountry
	}
	if minAgreement < DefaultMinExitAgreement {
		minAgreement = DefaultMinExitAgreement
	}
	if _, err := ParsePublicIPv4(before.IPv4); err != nil {
		return false
	}
	if _, err := ParsePublicIPv4(after.IPv4); err != nil {
		return false
	}
	if before.ASN == 0 || after.ASN == 0 {
		return false
	}
	return before.Country == expectedCountry &&
		after.Country == expectedCountry &&
		before.HTTPSStatus == 200 &&
		after.HTTPSStatus == 200 &&
		before.AgreeingSources >= minAgreement &&
		after.AgreeingSources >= minAgreement &&
		before.IPv4 == after.IPv4 &&
		before.ASN == after.ASN
}

// TunnelIdentityVerdict captures the fail-closed evaluation of host baseline vs tunnel exit.
type TunnelIdentityVerdict struct {
	Verified               bool   `json:"verified"`
	Status                 string `json:"status"`
	Reason                 string `json:"reason"`
	HostLeakDetected       bool   `json:"host_leak_detected"`
	ExitStable             bool   `json:"exit_stable"`
	TargetNegativeEvidence bool   `json:"target_negative_evidence"`
}

// EvaluateTunnelIdentity compares host baseline identity against tunnel preflight and postflight
// exit identities, enforcing fail-closed semantics on host leaks, identity drift, missing checks,
// and duplicate exit IP/ASN reuse.
func EvaluateTunnelIdentity(
	hostBefore *HostBaselineIdentity,
	preflight *ExitIdentity,
	postflight *ExitIdentity,
	expectedCountry string,
	seenExitIPs map[string]struct{},
	seenExitASNs map[uint32]struct{},
) TunnelIdentityVerdict {
	if hostBefore == nil {
		return TunnelIdentityVerdict{
			Verified: false, Status: "REJECTED", Reason: "HOST_BASELINE_MISSING",
			TargetNegativeEvidence: false,
		}
	}
	hostAddr, err := ParsePublicIPv4(hostBefore.IPv4)
	if err != nil {
		return TunnelIdentityVerdict{
			Verified: false, Status: "REJECTED", Reason: "HOST_BASELINE_INVALID",
			TargetNegativeEvidence: false,
		}
	}
	if preflight == nil || !SameExitIdentity(preflight, preflight, expectedCountry, DefaultMinExitAgreement) {
		return TunnelIdentityVerdict{
			Verified: false, Status: "POSTFLIGHT_INCONCLUSIVE", Reason: "PREFLIGHT_EXIT_UNVERIFIED",
			TargetNegativeEvidence: false,
		}
	}
	if preflight.IPv4 == hostAddr.String() {
		return TunnelIdentityVerdict{
			Verified: false, Status: "HOST_LEAK_DETECTED", Reason: "TUNNEL_PREFLIGHT_MATCHES_HOST_IP",
			HostLeakDetected: true, ExitStable: false, TargetNegativeEvidence: false,
		}
	}
	if seenExitIPs != nil {
		if _, dup := seenExitIPs[preflight.IPv4]; dup {
			return TunnelIdentityVerdict{
				Verified: false, Status: "DUPLICATE_EXIT_IP", Reason: "EXIT_IP_ALREADY_MEASURED",
				TargetNegativeEvidence: false,
			}
		}
	}
	if seenExitASNs != nil {
		if _, dup := seenExitASNs[preflight.ASN]; dup {
			return TunnelIdentityVerdict{
				Verified: false, Status: "DUPLICATE_REPORTED_ASN", Reason: "EXIT_ASN_ALREADY_MEASURED",
				TargetNegativeEvidence: false,
			}
		}
	}
	if postflight == nil {
		return TunnelIdentityVerdict{
			Verified: false, Status: "POSTFLIGHT_INCONCLUSIVE", Reason: "POSTFLIGHT_EXIT_MISSING",
			TargetNegativeEvidence: false,
		}
	}
	if postflight.IPv4 == hostAddr.String() {
		return TunnelIdentityVerdict{
			Verified: false, Status: "HOST_LEAK_DETECTED", Reason: "TUNNEL_POSTFLIGHT_MATCHES_HOST_IP",
			HostLeakDetected: true, ExitStable: false, TargetNegativeEvidence: false,
		}
	}
	if !SameExitIdentity(preflight, postflight, expectedCountry, DefaultMinExitAgreement) {
		return TunnelIdentityVerdict{
			Verified: false, Status: "POSTFLIGHT_INCONCLUSIVE", Reason: "EXIT_IDENTITY_CHANGED",
			HostLeakDetected: false, ExitStable: false, TargetNegativeEvidence: false,
		}
	}
	return TunnelIdentityVerdict{
		Verified:               true,
		Status:                 "VERIFIED",
		Reason:                 "EXIT_IDENTITY_STABLE_AND_ISOLATED",
		HostLeakDetected:       false,
		ExitStable:             true,
		TargetNegativeEvidence: false,
	}
}
