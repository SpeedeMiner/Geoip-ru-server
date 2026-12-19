package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"google.golang.org/protobuf/proto"
)

const holdMaxBytes = 16 << 20
const holdWindow = 48 * time.Hour

var holdInstant = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$`)
var holdRef = regexp.MustCompile(`^[0-9a-f]{40}$`)
var holdDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var holdTag = regexp.MustCompile(`^geoip-v41-snapshot-[0-9]+\.[0-9]+$`)

func policyUTC(value string) (time.Time, error) {
	if !holdInstant.MatchString(value) {
		return time.Time{}, errors.New("expected an explicit UTC instant")
	}
	return time.Parse(time.RFC3339Nano, value)
}

// JSON object keys must be unique throughout pinned policy evidence.
func policyUniqueJSON(data []byte, target any) error {
	reader := json.NewDecoder(bytes.NewReader(data))
	reader.UseNumber()
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 64 {
			return errors.New("excessive policy JSON nesting")
		}
		token, err := reader.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			keys := make(map[string]bool)
			for reader.More() {
				key, err := reader.Token()
				field, ok := key.(string)
				if err != nil || !ok || keys[field] {
					return errors.New("invalid or duplicate policy JSON key")
				}
				keys[field] = true
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = reader.Token()
		case json.Delim('['):
			for reader.More() {
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = reader.Token()
		}
		return err
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := reader.Token(); err != io.EOF {
		return errors.New("unexpected trailing policy evidence")
	}
	return json.Unmarshal(data, target)
}

type policyHoldRecovery struct {
	ScopeKind   string `json:"scope_kind"`
	Scope       string `json:"scope"`
	VerifiedAt  string `json:"verified_at"`
	ConfirmedAt string `json:"confirmed_at"`
	Basis       string `json:"basis"`
}

type policyHoldEntry struct {
	Prefix   string          `json:"prefix"`
	First    string          `json:"first_failed_at"`
	Checked  string          `json:"checked_at"`
	Decision string          `json:"decision"`
	Status   string          `json:"status"`
	Failure  *string         `json:"hold_failure_state"`
	Recovery json.RawMessage `json:"hold_recovery"`
}

func policyHoldEpoch(entry policyHoldEntry, scope string, first, now time.Time) bool {
	checked, err := policyUTC(entry.Checked)
	if err != nil || entry.Prefix != scope || first.Add(holdWindow).Before(now) ||
		now.Before(first) || !policyHoldTime(entry.First, first) || checked.Before(first) ||
		now.Before(checked) || (entry.Failure != nil && *entry.Failure != "FAILURE_WINDOW_OPEN") {
		return false
	}
	switch entry.Decision {
	case "EVIDENCE_INSUFFICIENT", "SOURCE_UNAVAILABLE", "UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE":
	default:
		return false
	}
	switch entry.Status {
	case "SOURCE_UNAVAILABLE", "INDEPENDENT_DIRECT_REQUIRED", "UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE":
	default:
		return false
	}
	if entry.Recovery == nil {
		return true
	}
	var marker policyHoldRecovery
	if err := strictHoldObject(entry.Recovery, &marker); err != nil || marker.ScopeKind != "PREFIX" ||
		marker.Scope != scope || marker.Basis != "FIXED_INPUT_WITHOUT_RETENTION" {
		return false
	}
	observed, err := policyUTC(marker.VerifiedAt)
	confirmed, cerr := policyUTC(marker.ConfirmedAt)
	return err == nil && cerr == nil && !confirmed.Before(observed) && !checked.Before(confirmed) &&
		confirmed.Sub(observed) <= holdWindow && observed.Before(first)
}

func policyHoldTime(value string, expected time.Time) bool {
	valueTime, err := policyUTC(value)
	return err == nil && valueTime.Equal(expected)
}

func strictHoldObject(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

type policyHoldApproval struct {
	Release  string                     `json:"previous_release"`
	Tag      string                     `json:"snapshot_tag"`
	Manifest string                     `json:"previous_manifest_sha256"`
	First    string                     `json:"first_failed_at"`
	Evidence map[string]json.RawMessage `json:"mandatory_evidence"`
}

func policyHoldEvidence(approval policyHoldApproval, scope string, first, now time.Time) bool {
	ttls := map[string]time.Duration{"prefix-overview": holdWindow, "rir-stats-country": 14 * 24 * time.Hour,
		"direct-purpose": 30 * 24 * time.Hour}
	if len(approval.Evidence) != len(ttls) {
		return false
	}
	for kind, ttl := range ttls {
		var claim struct {
			Scope     string `json:"scope"`
			Verified  string `json:"verified_at"`
			Expires   string `json:"valid_until"`
			Reference string `json:"reference"`
		}
		if err := strictHoldObject(approval.Evidence[kind], &claim); err != nil || claim.Scope != scope {
			return false
		}
		verified, verr := policyUTC(claim.Verified)
		expires, eerr := policyUTC(claim.Expires)
		reference, rerr := url.Parse(claim.Reference)
		if verr != nil || eerr != nil || rerr != nil || reference.Scheme != "https" ||
			reference.Hostname() == "" || reference.User != nil || strings.Trim(reference.Path, "/") == "" ||
			first.Before(verified) || now.Before(first) || expires.Before(now) || expires.Sub(verified) > ttl {
			return false
		}
	}
	return true
}

func loadPolicyHOLD(snapshot policySnapshot) (policySpace, error) {
	space, _, err := evaluatePolicyHOLD(snapshot)
	return space, err
}

func evaluatePolicyHOLD(snapshot policySnapshot) (policySpace, *HoldReport, error) {
	var hold policySpace
	retentions := make(map[string]string)
	err := snapshot.table("retention", '\t', []string{"prefix", "previous_release", "review_on"}, func(row []string) error {
		net, err := policyCIDR(row[0])
		_, dateErr := time.Parse(time.DateOnly, row[2])
		if err != nil || dateErr != nil || net.String() != row[0] || !net.Addr().Is4() ||
			!validPolicyServiceRoute(net) || net.Bits() != 24 || !holdRef.MatchString(row[1]) || retentions[row[0]] != "" {
			return errors.New("invalid exact release retention")
		}
		retentions[row[0]] = row[1]
		return nil
	})
	if err != nil {
		return hold, nil, err
	}
	file := snapshot.Files["hold-policy"]
	data, err := readSmallPolicyFile(file, holdMaxBytes)
	if err != nil {
		return hold, nil, err
	}
	var policy struct {
		Schema  int                        `json:"schema"`
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if policyUniqueJSON(data, &policy) != nil || strictHoldObject(data, &policy) != nil ||
		policy.Schema != 1 || policy.Entries == nil || len(policy.Entries) > 25 {
		return hold, nil, errors.New("invalid HOLD policy")
	}
	if len(policy.Entries) == 0 {
		return hold, nil, nil
	}
	report := &HoldReport{
		Schema:       1,
		PolicySHA256: sha256HexBytes(data),
		Authorized:   []string{},
		Denied:       map[string]string{},
	}
	denyAll := func(reason string) {
		for scope := range policy.Entries {
			report.Denied[scope] = reason
		}
	}
	context, ok := snapshot.Files["hold-context"]
	if !ok {
		denyAll("verified inputs unavailable")
		return hold, report, nil
	}
	var bindings HoldContext
	data, err = readSmallPolicyFile(context, holdMaxBytes)
	if err != nil || policyUniqueJSON(data, &bindings) != nil ||
		!holdRef.MatchString(bindings.PreviousRelease) || !holdRef.MatchString(bindings.StateCommit) ||
		len(bindings.ReleaseManifests) > 26 || len(bindings.PublishedAt) != len(bindings.ReleaseManifests) {
		denyAll("invalid verified context")
		return hold, report, nil
	}
	now, err := policyUTC(bindings.EffectiveAsOf)
	priorPublished, perr := policyUTC(bindings.PublishedAt[bindings.PreviousRelease])
	if err != nil || perr != nil || now.Format(time.DateOnly) != snapshot.AsOf || priorPublished.After(now) {
		denyAll("invalid verified context")
		return hold, report, nil
	}
	for ref := range bindings.ReleaseManifests {
		if _, ok := bindings.PublishedAt[ref]; !ok {
			denyAll("invalid verified context")
			return hold, report, nil
		}
	}
	stateInput := snapshot.Files["hold-state"]
	if stateInput.SHA256 != bindings.StateSHA256 {
		denyAll("invalid verified context")
		return hold, report, nil
	}
	data, err = readSmallPolicyFile(stateInput, holdMaxBytes)
	var state struct {
		Schema  string                     `json:"schema"`
		Entries map[string]policyHoldEntry `json:"entries"`
	}
	if err != nil || policyUniqueJSON(data, &state) != nil || state.Schema != "v42-review-state-v1" || state.Entries == nil {
		denyAll("invalid verified context")
		return hold, report, nil
	}
	previous, err := readPolicyHoldRU(snapshot, bindings.PreviousRelease, bindings.ReleaseManifests[bindings.PreviousRelease])
	if err != nil {
		denyAll("invalid verified context")
		return hold, report, nil
	}
	report.Context = &bindings
	cache := map[string]policySpace{bindings.PreviousRelease: previous}
	for scope, raw := range policy.Entries {
		approvedRelease := retentions[scope]
		if approvedRelease == "" {
			report.Denied[scope] = "malformed or unverified approval"
			continue
		}
		var approval policyHoldApproval
		if strictHoldObject(raw, &approval) != nil || approval.Release != approvedRelease ||
			!holdTag.MatchString(approval.Tag) || bindings.ReleaseManifests[approval.Release] != approval.Manifest {
			report.Denied[scope] = "malformed or unverified approval"
			continue
		}
		first, err := policyUTC(approval.First)
		published, perr := policyUTC(bindings.PublishedAt[approval.Release])
		if err != nil || perr != nil || published.After(first) {
			report.Denied[scope] = "malformed or unverified approval"
			continue
		}
		entry := state.Entries["v41-temporary-release-retention.tsv:"+scope]
		if !policyHoldEpoch(entry, scope, first, now) {
			report.Denied[scope] = "first failure missing, changed, or not a transient failure"
			continue
		}
		if !policyHoldEvidence(approval, scope, first, now) {
			report.Denied[scope] = "mandatory evidence missing, stale, or out of scope"
			continue
		}
		original, ok := cache[approval.Release]
		if !ok {
			original, err = readPolicyHoldRU(snapshot, approval.Release, approval.Manifest)
			if err != nil {
				report.Denied[scope] = "previous confirmed DIRECT does not contain the entire scope"
				continue
			}
			cache[approval.Release] = original
		}
		net, _ := netip.ParsePrefix(scope)
		target := addPolicyPrefix(policySpace{}, net)
		if target.subtract(previous).empty() && target.subtract(original).empty() {
			hold = addPolicyPrefix(hold, net)
			report.Authorized = append(report.Authorized, scope)
		} else {
			report.Denied[scope] = "previous confirmed DIRECT does not contain the entire scope"
		}
	}
	sort.Strings(report.Authorized)
	return normalizePolicySpace(hold), report, nil
}

func readPolicyHoldRU(snapshot policySnapshot, ref, sha string) (policySpace, error) {
	var ru policySpace
	manifest := snapshot.Files["hold-manifest-"+ref]
	if !holdRef.MatchString(ref) || !holdDigest.MatchString(sha) || manifest.SHA256 != sha {
		return ru, errors.New("invalid previous HOLD release pin")
	}
	data, err := readSmallPolicyFile(manifest, holdMaxBytes)
	if err != nil {
		return ru, err
	}
	var release struct {
		Assets map[string]json.RawMessage `json:"assets"`
	}
	var asset struct {
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	if policyUniqueJSON(data, &release) != nil || strictHoldObject(release.Assets["geoip_RU.dat"], &asset) != nil ||
		asset.Bytes < 1 || asset.Bytes > holdMaxBytes || !holdDigest.MatchString(asset.SHA256) {
		return ru, errors.New("invalid previous HOLD DAT binding")
	}
	dat := snapshot.Files["hold-dat-"+ref]
	if dat.SHA256 != asset.SHA256 {
		return ru, errors.New("invalid previous HOLD DAT pin")
	}
	data, err = readSmallPolicyFile(dat, holdMaxBytes)
	if err != nil || len(data) != asset.Bytes {
		return ru, errors.New("invalid previous HOLD DAT size")
	}
	var document router.GeoIPList
	if err := proto.Unmarshal(data, &document); err != nil {
		return ru, err
	}
	categories := map[string]policySpace{}
	for _, entry := range document.Entry {
		if entry.InverseMatch || (entry.CountryCode != "RU" && entry.CountryCode != "PRIVATE") {
			return ru, errors.New("invalid previous HOLD DAT category")
		}
		for _, cidr := range entry.Cidr {
			prefix, ok := cidrPrefix(cidr)
			if !ok {
				return ru, errors.New("invalid previous HOLD DAT prefix")
			}
			categories[entry.CountryCode] = addPolicyPrefix(categories[entry.CountryCode], prefix)
		}
	}
	ru, private := normalizePolicySpace(categories["RU"]), normalizePolicySpace(categories["PRIVATE"])
	if len(categories) != 2 || !ru.intersect(private).empty() {
		return policySpace{}, errors.New("invalid previous HOLD DAT coverage")
	}
	return ru, nil
}
