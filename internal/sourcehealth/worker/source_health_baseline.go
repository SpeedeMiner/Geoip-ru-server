package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

type healthBaselineSpec struct {
	PreviousPolicy      map[string]json.RawMessage `json:"previous_policy"`
	PreviousObservedSHA string                     `json:"previous_observed_sha256"`
	PreviousTag         string                     `json:"previous_snapshot"`
	HealthyArchive      string                     `json:"healthy_archive"`
	CandidateHosts      string                     `json:"candidate_hosts"`
}

type healthyComparisonRow struct {
	healthCIDRRow
	Baseline string `json:"baseline"`
}

type healthBaselineComparison struct {
	Recovered []int                  `json:"recovered"`
	Rows      []healthyComparisonRow `json:"rows"`
}

func previousHealthBaseline(spec healthBaselineSpec) (item healthAdvisoryBaseline, degraded bool, err error) {
	priorRaw, hadHealth := spec.PreviousPolicy["source_health"]
	refRaw, hadRef := spec.PreviousPolicy["predecessor_release_sha"]
	if !hadHealth && !hadRef {
		return healthAdvisoryBaseline{spec.PreviousObservedSHA, spec.PreviousObservedSHA, spec.PreviousTag}, false, nil
	}
	var record map[string]json.RawMessage
	if !decodeExactHealthFields(priorRaw, &record, "contract", "pipeline_profile", "predecessor_release_sha",
		"publication_allowed", "integrity_status", "routing_critical_status", "advisory_status",
		"source_policies", "degraded_sources", "advisory_baselines") {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous health field names")
	}
	var baselines map[string]json.RawMessage
	if json.Unmarshal(record["advisory_baselines"], &baselines) != nil ||
		!decodeExactHealthFields(baselines[healthHostSource], nil, "last_observed_sha256", "last_healthy_sha256", "last_healthy_snapshot") {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous advisory baseline fields")
	}
	var ref string
	var prior struct {
		Contract           string                       `json:"contract"`
		Profile            string                       `json:"pipeline_profile"`
		Predecessor        string                       `json:"predecessor_release_sha"`
		PublicationAllowed bool                         `json:"publication_allowed"`
		Integrity          string                       `json:"integrity_status"`
		RoutingCritical    string                       `json:"routing_critical_status"`
		Advisory           string                       `json:"advisory_status"`
		Policies           map[string]map[string]string `json:"source_policies"`
		Losses             []struct {
			Source                  string `json:"source"`
			Class                   string `json:"class"`
			Family                  int    `json:"family"`
			Reason                  string `json:"reason"`
			Status                  string `json:"status"`
			NegativeEvidenceAllowed *bool  `json:"negative_evidence_allowed"`
			Blocking                *bool  `json:"blocking"`
		} `json:"degraded_sources"`
		Baselines map[string]healthAdvisoryBaseline `json:"advisory_baselines"`
	}
	if json.Unmarshal(refRaw, &ref) != nil || json.Unmarshal(priorRaw, &prior) != nil {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous health evidence")
	}
	item = prior.Baselines[healthHostSource]
	rawRecovery, hasRecovery := record["reviewed_recovery"]
	routingValid := prior.RoutingCritical == "PASS" && !hasRecovery ||
		prior.RoutingCritical == "REVIEWED_RECOVERY" && validPreviousHealthRecovery(rawRecovery, ref, spec.PreviousPolicy)
	if prior.Contract != "F-043-v2" || !prior.PublicationAllowed || prior.Predecessor != ref ||
		!healthReleaseRef.MatchString(ref) || prior.Integrity != "PASS" || !routingValid ||
		item.ObservedSHA != spec.PreviousObservedSHA || !healthSnapshotTag.MatchString(item.HealthyTag) ||
		!priorHealthPoliciesMatch(prior.Profile, prior.Policies) {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous health evidence")
	}
	if prior.Advisory == "PASS" {
		if item.HealthySHA != spec.PreviousObservedSHA || item.HealthyTag != spec.PreviousTag || prior.Losses == nil || len(prior.Losses) != 0 {
			return healthAdvisoryBaseline{}, false, errors.New("invalid healthy baseline")
		}
		return item, false, nil
	}
	if prior.Advisory != "DEGRADED" || prior.Profile != "v42" || len(prior.Losses) != 1 || spec.HealthyArchive == "" {
		return healthAdvisoryBaseline{}, false, errors.New("missing last healthy snapshot")
	}
	var losses []json.RawMessage
	if json.Unmarshal(record["degraded_sources"], &losses) != nil || len(losses) != 1 ||
		!decodeExactHealthFields(losses[0], nil, "source", "class", "family", "reason", "status", "negative_evidence_allowed", "blocking") {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous degradation fields")
	}
	loss := prior.Losses[0]
	if loss.Source != healthHostSource || loss.Class != "ADVISORY" || loss.Family != 4 ||
		loss.Reason != "EXCESSIVE_LOSS" || loss.Status != "ADVISORY_SEMANTIC_DRIFT" ||
		loss.NegativeEvidenceAllowed == nil || *loss.NegativeEvidenceAllowed || loss.Blocking == nil || *loss.Blocking {
		return healthAdvisoryBaseline{}, false, errors.New("invalid previous degradation evidence")
	}
	return item, true, nil
}

func validPreviousHealthRecovery(raw json.RawMessage, ref string, policy map[string]json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if !decodeExactHealthFields(raw, &fields, "status", "review_digest", "predecessor_release_sha",
		"input_provenance_sha256", "candidate_sha256", "blocking_rows_digest", "blocking_sources", "blocking_row_count") || len(fields) != 8 {
		return false
	}
	var rec healthReviewedRecovery
	var provenance, candidate string
	if json.Unmarshal(raw, &rec) != nil ||
		json.Unmarshal(policy["input_provenance_sha256"], &provenance) != nil ||
		json.Unmarshal(policy["output_sha256"], &candidate) != nil {
		return false
	}
	return rec.Status == "REVIEWED_SEMANTIC_DRIFT" && rec.Predecessor == ref &&
		healthSHA256.MatchString(provenance) && rec.ProvenanceSHA == provenance &&
		healthSHA256.MatchString(candidate) && rec.CandidateSHA == candidate &&
		healthSHA256.MatchString(rec.RowsDigest) && rec.ReviewDigest == healthReviewDigest(ref, rec.RowsDigest) &&
		rec.BlockingCount > 0 && len(rec.BlockingSources) != 0 &&
		!slices.Contains(rec.BlockingSources, "")
}

func decodeExactHealthFields(raw json.RawMessage, out *map[string]json.RawMessage, known ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for _, name := range known {
		if _, found := fields[name]; !found {
			return false
		}
		for key := range fields {
			// encoding/json matches struct tags case-insensitively. A differently
			// cased field cannot substitute for or override the bound evidence.
			if key != name && strings.EqualFold(key, name) {
				return false
			}
		}
	}
	if out != nil {
		*out = fields
	}
	return true
}

func priorHealthPoliciesMatch(profile string, policies map[string]map[string]string) bool {
	expectedCount := len(healthPublicationPolicies)
	switch profile {
	case "legacy":
		// Validate the policy recorded by a predecessor. The current
		// publication decision always uses the v42 classifications.
		expectedCount++
		if !maps.Equal(policies["antifilter-ipresolve.lst"], map[string]string{"routing_role": "ROUTING_CRITICAL", "integrity_policy": "FAIL_CLOSED"}) {
			return false
		}
	case "v42":
	default:
		return false
	}
	if len(policies) != expectedCount {
		return false
	}
	for name, expected := range healthPublicationPolicies {
		if profile == "legacy" {
			expected.RoutingRole = "ROUTING_CRITICAL"
		}
		if !maps.Equal(policies[name], map[string]string{"routing_role": expected.RoutingRole, "integrity_policy": expected.IntegrityPolicy}) {
			return false
		}
	}
	return true
}

func healthArchiveHosts(filename, digest string) (healthPrefixSet, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stream, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	bundle := tar.NewReader(stream)
	var raw []byte
	for {
		member, err := bundle.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if member.Name != healthHostSource {
			continue
		}
		// The predecessor contract selects the last matching archive member.
		raw = nil
		if (member.Typeflag == tar.TypeReg || member.Typeflag == tar.TypeCont) && member.Size > 0 && member.Size <= 32<<20 {
			raw, err = io.ReadAll(bundle)
			if err != nil {
				return nil, err
			}
		}
	}
	if len(raw) == 0 || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return nil, errors.New("last healthy snapshot member is missing or differs from its digest")
	}
	return parseHealthHostFeed(bytes.NewReader(raw))
}

func parseHealthHostFeed(input io.Reader) (healthPrefixSet, error) {
	prefixes, err := parseHealthBlock(input, healthHostSource)
	if err != nil {
		return nil, err
	}
	if len(prefixes) < 1000 {
		return nil, &healthWorkerError{"INVALID_HOST_FEED", healthHostSource}
	}
	for prefix := range prefixes {
		if prefix.Bits() != 32 {
			return nil, &healthWorkerError{"INVALID_HOST_FEED", healthHostSource}
		}
	}
	return prefixes, nil
}

func applyHealthBaseline(req *healthPublicationRequest, spec healthBaselineSpec) (healthBaselineComparison, error) {
	comparison := healthBaselineComparison{Recovered: []int{}, Rows: []healthyComparisonRow{}}
	baseline, degraded, err := previousHealthBaseline(spec)
	if err != nil {
		return comparison, err
	}
	req.HealthySHA, req.HealthyTag = baseline.HealthySHA, baseline.HealthyTag
	// PASS and pre-F-043-v2 predecessors already identify the immediate
	// predecessor as healthy. Only DEGRADED predecessors use a second archive.
	if !degraded {
		return comparison, nil
	}
	healthy, err := healthArchiveHosts(spec.HealthyArchive, baseline.HealthySHA)
	if err != nil {
		return comparison, err
	}
	candidate, err := os.ReadFile(spec.CandidateHosts)
	if err != nil {
		return comparison, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(candidate)) != req.ObservedSHA {
		return comparison, &healthWorkerError{"INPUT_BINDING_MISMATCH", healthHostSource}
	}
	current, err := parseHealthHostFeed(bytes.NewReader(candidate))
	if err != nil {
		return comparison, err
	}
	clean := true
	for _, family := range []int{4, 6} {
		delta, _, _, err := compareHealthPrefixes(healthy, current, family == 4, 0)
		if err != nil {
			return comparison, err
		}
		row := assessHealthCIDR(healthSourceDelta{Source: healthHostSource, Family: family, healthDelta: delta}, false)
		comparison.Rows = append(comparison.Rows, healthyComparisonRow{row, "last_healthy"})
		clean = clean && !row.NeedsReview
	}
	if clean {
		for i := range req.Rows {
			row := &req.Rows[i]
			if row.Source == healthHostSource && string(row.Family) == "4" && slices.Equal(row.Reasons, []string{"EXCESSIVE_LOSS"}) {
				row.NeedsReview = false
				comparison.Recovered = append(comparison.Recovered, i)
			}
		}
	}
	for _, row := range comparison.Rows {
		req.Rows = append(req.Rows, healthPublicationRow{
			Source: row.Source, Family: json.RawMessage(fmt.Sprint(row.Family)),
			PreviousAddresses: row.PreviousAddresses, Removed: row.Removed, Reasons: row.Reasons, NeedsReview: row.NeedsReview,
		})
	}
	return comparison, nil
}
