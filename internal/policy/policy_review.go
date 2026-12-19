package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var policyDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

type policyProvenance struct {
	Issuer  string `json:"issuer"`
	URL     string `json:"evidence_url"`
	SHA     string `json:"sha256"`
	Checked string `json:"checked_at"`
}

func cleanPolicyField(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && strings.IndexFunc(value, func(r rune) bool {
		return r < 32 || r == 127
	}) == -1
}

func policyEvidenceURL(value string) bool {
	if !cleanPolicyField(value) {
		return false
	}
	ref, err := url.Parse(value)
	if err != nil || ref.Scheme != "https" || ref.User != nil ||
		strings.Trim(ref.Path, "/") == "" || ref.Fragment != "" || strings.ContainsAny(ref.Host, "\\%") {
		return false
	}
	host := ref.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		prefix := netip.PrefixFrom(ip, ip.BitLen())
		return policyGlobalPrefix(prefix) && !policyReservedPrefix(prefix)
	}
	if strings.Contains(host, ":") {
		return false
	}
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !policyDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (p policyProvenance) verified(at time.Time) bool {
	stamp, err := time.Parse(time.RFC3339Nano, p.Checked)
	return err == nil && at.Sub(stamp) >= 0 && at.Sub(stamp) <= 14*24*time.Hour &&
		cleanPolicyField(p.Issuer) && policyEvidenceURL(p.URL) && holdDigest.MatchString(p.SHA)
}

func (p policyProvenance) independent(other policyProvenance) bool {
	return !strings.EqualFold(p.Issuer, other.Issuer) && p.SHA != other.SHA && !strings.EqualFold(p.URL, other.URL)
}

type policyRFObservation struct {
	policyProvenance
	IP             string          `json:"ip"`
	AF             int             `json:"af"`
	ASN            uint32          `json:"ru_asn"`
	Collector      string          `json:"collector"`
	Egress         string          `json:"egress_ip"`
	Country        string          `json:"egress_country"`
	EgressVerified bool            `json:"egress_verified"`
	ControlOK      bool            `json:"control_ok"`
	Port           uint16          `json:"port"`
	Reachable      *bool           `json:"reachable"`
	Outcome        string          `json:"outcome"`
	TCP            string          `json:"tcp"`
	HTTP           json.RawMessage `json:"http_status"`
}

func (o policyRFObservation) verified(at time.Time, target netip.Addr) bool {
	egress, err := netip.ParseAddr(o.Egress)
	family := 6
	if target.Is4() {
		family = 4
	}
	return o.policyProvenance.verified(at) && o.IP == target.String() && o.AF == family && o.ASN != 0 &&
		cleanPolicyField(o.Collector) && err == nil && egress.String() == o.Egress &&
		egress.BitLen() == target.BitLen() && !egress.Is4In6() && egress.Zone() == "" &&
		policyGlobalPrefix(netip.PrefixFrom(egress, egress.BitLen())) &&
		!policyReservedPrefix(netip.PrefixFrom(egress, egress.BitLen())) && o.Country == "RU" && o.EgressVerified &&
		o.ControlOK && o.Port != 0 && o.Reachable != nil && !*o.Reachable &&
		o.Outcome == "IP_LAYER_DENIED" && o.TCP == "IP_LAYER_DENIED" && string(o.HTTP) == "null"
}

type policyNetworkReview struct {
	policyProvenance
	CIDR           string `json:"cidr"`
	PolicySHA      string `json:"policy_sha256"`
	Approved       bool   `json:"approved"`
	ImpactReviewed bool   `json:"impact_reviewed"`
}

type policyNetworkEvidence struct {
	policyProvenance
	CIDR        string `json:"cidr"`
	Kind        string `json:"kind"`
	Dedicated   bool   `json:"dedicated_network"`
	NetworkWide bool   `json:"network_wide_ip_policy"`
}

func reviewPolicyRF(observations []policyRFObservation, prefix netip.Prefix, reviewed time.Time) bool {
	if len(observations) < 2 {
		return false
	}
	for _, row := range observations {
		target, err := netip.ParseAddr(row.IP)
		if err != nil || !prefix.Contains(target) || !row.verified(reviewed, target) {
			return false
		}
	}
	for i, left := range observations {
		for _, right := range observations[i+1:] {
			if left.IP == right.IP && left.ASN != right.ASN && left.Egress != right.Egress &&
				!strings.EqualFold(left.Collector, right.Collector) && left.independent(right.policyProvenance) {
				return true
			}
		}
	}
	return false
}

func reviewPolicyScope(prefix netip.Prefix, kind, raw, scope string, verified time.Time, requireRF bool) bool {
	var proof struct {
		Schema       string                `json:"schema"`
		CIDR         string                `json:"cidr"`
		Kind         string                `json:"kind"`
		Scope        string                `json:"scope"`
		Reviewed     string                `json:"reviewed_at"`
		Observations json.RawMessage       `json:"observations"`
		Policy       json.RawMessage       `json:"policy"`
		Reviews      []policyNetworkReview `json:"reviews"`
	}
	if policyUniqueJSON([]byte(raw), &proof) != nil || proof.Schema != "v42-ip-layer-review-v1" || proof.Scope != scope ||
		proof.CIDR != prefix.String() || proof.Kind != kind || (kind != "IP_LAYER_BLOCK" && kind != "INBOUND_GEO_IP_BLOCK") {
		return false
	}
	reviewed, err := time.Parse(time.RFC3339Nano, proof.Reviewed)
	if err != nil || reviewed.UTC().Format(time.DateOnly) != verified.Format(time.DateOnly) {
		return false
	}
	if prefix.Bits() == prefix.Addr().BitLen() {
		var observations []policyRFObservation
		if proof.Scope != "HOST" || proof.Policy != nil || json.Unmarshal(proof.Observations, &observations) != nil ||
			!reviewPolicyRF(observations, prefix, reviewed) {
			return false
		}
		return true
	}
	var evidence policyNetworkEvidence
	if requireRF {
		var observations []policyRFObservation
		if json.Unmarshal(proof.Observations, &observations) != nil || !reviewPolicyRF(observations, prefix, reviewed) {
			return false
		}
	} else if proof.Observations != nil {
		return false
	}
	if proof.Scope != "PREFIX" || json.Unmarshal(proof.Policy, &evidence) != nil ||
		!evidence.verified(reviewed) || evidence.CIDR != proof.CIDR || evidence.Kind != kind ||
		!evidence.NetworkWide || !evidence.Dedicated || len(proof.Reviews) < 2 {
		return false
	}
	for _, review := range proof.Reviews {
		if !review.verified(reviewed) || review.CIDR != proof.CIDR || review.PolicySHA != evidence.SHA ||
			!review.Approved || !review.ImpactReviewed {
			return false
		}
	}
	for i, left := range proof.Reviews {
		if !left.independent(evidence.policyProvenance) {
			continue
		}
		for _, right := range proof.Reviews[i+1:] {
			if left.independent(right.policyProvenance) && right.independent(evidence.policyProvenance) {
				return true
			}
		}
	}
	return false
}

func readPolicyReviewedUnreachable(snapshot policySnapshot) (policyInputs, error) {
	today, dateErr := time.Parse(time.DateOnly, snapshot.AsOf)
	if dateErr != nil {
		return nil, dateErr
	}
	sets := make(policyInputs)
	seen := make(map[netip.Prefix]bool)
	file, ok := snapshot.Files["reviewed-unreachable"]
	if !ok {
		return nil, errors.New("missing reviewed-unreachable snapshot")
	}
	data, err := readSmallPolicyFile(file, 32<<20)
	if err != nil {
		return nil, err
	}
	header, _, _ := strings.Cut(strings.TrimPrefix(string(data), "\ufeff"), "\n")
	legacy := strings.TrimSuffix(header, "\r") == "cidr\tkind\tevidence\tverified_on\treview_after"
	columns := []string{"cidr", "kind", "evidence", "verified_on", "review_after"}
	if !legacy {
		columns = append(columns, "level", "scope")
	}
	err = snapshot.table("reviewed-unreachable", '\t', columns, func(row []string) error {
		net, err := policyCIDR(row[0])
		verified, verr := time.Parse(time.DateOnly, row[3])
		review, rerr := time.Parse(time.DateOnly, row[4])
		// Historical snapshots retain their original, Core-subordinate authority.
		level, scope := "ORDINARY", "PREFIX"
		if err == nil && net.Bits() == net.Addr().BitLen() {
			scope = "HOST"
		}
		if !legacy {
			level, scope = row[5], row[6]
		}
		key := "reviewed-unreachable"
		switch level {
		case "ORDINARY":
		case "VERIFIED_IP_LAYER":
			key = "verified-ip-layer"
		default:
			return errors.New("F-016 finding: unknown unreachable review level")
		}
		if err != nil || verr != nil || rerr != nil || net.String() != row[0] || net.Bits() == 0 ||
			seen[net] || today.Before(verified) || review.Before(today) ||
			!reviewPolicyScope(net, row[1], row[2], scope, verified, key == "verified-ip-layer") {
			return errors.New("F-016 finding: invalid, expired or nonindependent unreachable review evidence")
		}
		seen[net] = true
		sets[key] = addPolicyPrefix(sets[key], net)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for key, set := range sets {
		sets[key] = normalizePolicySpace(set)
	}
	return sets, nil
}
