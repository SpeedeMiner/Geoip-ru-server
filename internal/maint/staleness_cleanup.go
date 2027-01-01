package maint

import (
	"fmt"
	"os"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/cleanup"
)

// EvaluateMaintenanceStaleness runs all offline staleness detectors across local
// registries, findings state, optional RKN freshness report, and explicit
// candidates, producing confirmed safe cleanup actions plus the owner review
// queue for mandatory hard exclusions and escalated items.
func EvaluateMaintenanceStaleness(
	dataDir string,
	findingsState map[string]any,
	policyRows map[string]map[string]any,
	reviewDatesPath string,
	extraCandidates []cleanup.Candidate,
	coverage *cleanup.CoverageSnapshot,
	now time.Time,
) (cleanup.CleanupPlan, error) {
	candidates := make([]cleanup.Candidate, 0, len(extraCandidates))

	if dataDir != "" {
		dupCands, err := cleanup.ScanRegistryDuplicates(dataDir, now)
		if err != nil {
			return cleanup.CleanupPlan{}, fmt.Errorf("scan registry duplicates: %w", err)
		}
		candidates = append(candidates, dupCands...)
	}

	if len(findingsState) > 0 {
		candidates = append(candidates, cleanup.CandidatesFromFindingsState(findingsState, policyRows, now)...)
	}

	if reviewDatesPath != "" {
		if doc, err := readJSONMap(reviewDatesPath); err == nil {
			if rkn, ok := doc["rkn_freshness"].(map[string]any); ok {
				candidates = append(candidates, cleanup.CandidatesFromRKNFreshness(rkn, now)...)
			}
		} else if !os.IsNotExist(err) {
			return cleanup.CleanupPlan{}, fmt.Errorf("read review-dates report: %w", err)
		}
	}

	candidates = append(candidates, extraCandidates...)
	return cleanup.BuildCleanupPlan(candidates, coverage, now), nil
}

func recordOwnerReviewQueue(mState map[string]any, reviews []cleanup.OwnerReviewPacket) {
	if mState == nil || len(reviews) == 0 {
		return
	}
	queue, ok := mState["owner_review_queue"].(map[string]any)
	if !ok || queue == nil {
		queue = map[string]any{}
		mState["owner_review_queue"] = queue
	}
	for _, rev := range reviews {
		if rev.ReviewID == "" {
			continue
		}
		item := map[string]any{
			"review_id":                rev.ReviewID,
			"class":                    string(rev.Class),
			"target_file":              rev.TargetFile,
			"entry_key":                rev.EntryKey,
			"mandatory_hard_exclusion": rev.MandatoryHard,
			"protection_reason":        rev.ProtectionReason,
			"recommended_action":       rev.RecommendedAction,
			"summary":                  rev.Summary,
			"evidence":                 rev.Evidence,
			"evidence_fingerprint":     rev.EvidenceFingerprint,
			"collected_at":             rev.CollectedAt,
		}
		if rev.ASN > 0 {
			item["asn"] = rev.ASN
		}
		if rev.Prefix != "" {
			item["prefix"] = rev.Prefix
		}
		if rev.SplitAdvisory != nil {
			item["split_advisory"] = rev.SplitAdvisory
		}
		queue[rev.ReviewID] = item
	}
}
