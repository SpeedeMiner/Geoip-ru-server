package cleanup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

const (
	RulesVersion              = "v42-staleness-cleanup-v1"
	PlanSchema                = "v42-staleness-cleanup-plan-v1"
	MinBGPUnannouncedDays     = 90
	MinBGPUnannouncedChecks   = 3
	MinIndependentFamilies    = 2
	MinOriginMigrationConfirm = 2
)

// StalenessClass identifies one of the 8 v42 staleness detection classes.
type StalenessClass string

const (
	ClassRangeOwnerChanged        StalenessClass = "RANGE_OWNER_CHANGED"
	ClassPrefixOriginMigrated     StalenessClass = "PREFIX_ORIGIN_MIGRATED"
	ClassBGPAnnouncementsCeased   StalenessClass = "BGP_ANNOUNCEMENTS_CEASED"
	ClassDedicatedToSharedHosting StalenessClass = "DEDICATED_TO_SHARED_HOSTING"
	ClassStaleOperatorExclusion   StalenessClass = "STALE_OPERATOR_EXCLUSION"
	ClassObsoleteStaticOverride   StalenessClass = "OBSOLETE_STATIC_OVERRIDE"
	ClassErroneousOrStaleBlock    StalenessClass = "ERRONEOUS_OR_STALE_BLOCK"
	ClassDuplicateRule            StalenessClass = "DUPLICATE_RULE"
)

// AllStalenessClasses enumerates all 8 supported staleness detection classes.
var AllStalenessClasses = []StalenessClass{
	ClassRangeOwnerChanged,
	ClassPrefixOriginMigrated,
	ClassBGPAnnouncementsCeased,
	ClassDedicatedToSharedHosting,
	ClassStaleOperatorExclusion,
	ClassObsoleteStaticOverride,
	ClassErroneousOrStaleBlock,
	ClassDuplicateRule,
}

// Disposition classifies the safe action outcome for an evaluated candidate.
type Disposition string

const (
	DispositionAutoCleanup       Disposition = "AUTO_CLEANUP"
	DispositionSplitPrefix       Disposition = "SPLIT_PREFIX"
	DispositionOwnerReview       Disposition = "OWNER_REVIEW_REQUIRED"
	DispositionRetainUnconfirmed Disposition = "RETAIN_UNCONFIRMED"
	DispositionUnknown           Disposition = "UNKNOWN"
	DispositionFresh             Disposition = "FRESH"
)

// OverlapKind describes the set relationship between a prefix and disallowed subranges.
type OverlapKind string

const (
	OverlapNone    OverlapKind = "NO_OVERLAP"
	OverlapPartial OverlapKind = "PARTIAL_OVERLAP"
	OverlapFull    OverlapKind = "FULL_OVERLAP"
)

// SplitResult records exact IPv4/IPv6 CIDR subtraction preserving allowed space.
type SplitResult struct {
	OriginalCIDRs   []string    `json:"original_cidrs"`
	DisallowedCIDRs []string    `json:"disallowed_cidrs"`
	OverlapKind     OverlapKind `json:"overlap_kind"`
	RetainedCIDRs   []string    `json:"retained_cidrs"`
	RemovedCIDRs    []string    `json:"removed_cidrs"`
	RetainedV4IPs   string      `json:"retained_v4_ips"`
	RetainedV6IPs   string      `json:"retained_v6_ips"`
	RemovedV4IPs    string      `json:"removed_v4_ips"`
	RemovedV6IPs    string      `json:"removed_v6_ips"`
	PartitionExact  bool        `json:"partition_exact"`
	DisallowedLeak  bool        `json:"disallowed_leak"`
}

// OwnerReviewPacket captures mandatory hard exclusion or escalated cleanup
// evidence routed to owner review instead of automatic deletion.
type OwnerReviewPacket struct {
	ReviewID            string         `json:"review_id"`
	Class               StalenessClass `json:"class"`
	TargetFile          string         `json:"target_file"`
	EntryKey            string         `json:"entry_key"`
	ASN                 uint32         `json:"asn,omitempty"`
	Prefix              string         `json:"prefix,omitempty"`
	MandatoryHard       bool           `json:"mandatory_hard_exclusion"`
	ProtectionReason    string         `json:"protection_reason"`
	RecommendedAction   string         `json:"recommended_action"`
	Summary             string         `json:"summary"`
	SplitAdvisory       *SplitResult   `json:"split_advisory,omitempty"`
	Evidence            map[string]any `json:"evidence"`
	EvidenceFingerprint string         `json:"evidence_fingerprint"`
	CollectedAt         string         `json:"collected_at"`
}

// DuplicateRuleEvidence describes a candidate rule's relationship to an existing
// covering rule in the same registry.
type DuplicateRuleEvidence struct {
	CoveringEntryKey  string `json:"covering_entry_key"`
	CoveringPrefix    string `json:"covering_prefix"`
	CoveringASN       uint32 `json:"covering_asn,omitempty"`
	SameSemantics     bool   `json:"same_semantics"`
	ExactDuplicate    bool   `json:"exact_duplicate"`
	StrictSubsumption bool   `json:"strict_subsumption"`
}

// Candidate supplies offline/fixture-backed observations for one registry entry.
// No live network calls are ever performed during evaluation.
type Candidate struct {
	Class                  StalenessClass                     `json:"class"`
	TargetFile             string                             `json:"target_file"`
	EntryKey               string                             `json:"entry_key"`
	Category               string                             `json:"category,omitempty"`
	MandatoryHardExclusion bool                               `json:"mandatory_hard_exclusion,omitempty"`
	ASN                    uint32                             `json:"asn,omitempty"`
	Prefix                 string                             `json:"prefix,omitempty"`
	OriginalRecord         map[string]any                     `json:"original_record,omitempty"`
	PolicyClass            string                             `json:"policy_class,omitempty"`
	CompanyGroup           string                             `json:"company_group,omitempty"`
	ExpectedOwner          string                             `json:"expected_owner,omitempty"`
	ObservedOwner          string                             `json:"observed_owner,omitempty"`
	ExpectedCountry        string                             `json:"expected_country,omitempty"`
	ObservedCountry        string                             `json:"observed_country,omitempty"`
	SourceStatus           string                             `json:"source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR, UNKNOWN
	IndependentFamilies    []string                           `json:"independent_families,omitempty"`
	ObservedOrigins        []uint32                           `json:"observed_origins,omitempty"`
	SameCorporateGroupASNs map[uint32]bool                    `json:"same_corporate_group_asns,omitempty"`
	GlobalGuardASNs        map[uint32]bool                    `json:"global_guard_asns,omitempty"`
	ConsecutiveChecks      int                                `json:"consecutive_checks,omitempty"`
	UnannouncedDays        int                                `json:"unannounced_days,omitempty"`
	IndependentRouting     *maintasn.IndependentRoutingStatus `json:"independent_routing,omitempty"`
	MixedHosting           *maintasn.MixedHostingInput        `json:"mixed_hosting,omitempty"`
	InCompanyRegistry      bool                               `json:"in_company_registry,omitempty"`
	FixedInputCovered      *bool                              `json:"fixed_input_without_override_covered,omitempty"`
	BGPLossResilient       *bool                              `json:"bgp_loss_resilient,omitempty"`
	ZeroProtectedLoss      *bool                              `json:"zero_protected_loss,omitempty"`
	AbsentFromRKNSnapshot  bool                               `json:"absent_from_rkn_snapshot,omitempty"`
	RKNSnapshotVerified    bool                               `json:"rkn_snapshot_verified,omitempty"`
	Reachability           *reachability.TargetAssessment     `json:"reachability,omitempty"`
	DisallowedSubprefixes  []string                           `json:"disallowed_subprefixes,omitempty"`
	Duplicate              *DuplicateRuleEvidence             `json:"duplicate,omitempty"`
	GeofeedCountry         string                             `json:"geofeed_country,omitempty"`
	RDAPCountry            string                             `json:"rdap_country,omitempty"`
	EvidenceSources        []string                           `json:"evidence_sources,omitempty"`
	EvidenceFetchedAt      string                             `json:"evidence_fetched_at,omitempty"`
	Note                   string                             `json:"note,omitempty"`
}

// Finding is the deterministic staleness evaluation result for one Candidate.
type Finding struct {
	Class               StalenessClass     `json:"class"`
	TargetFile          string             `json:"target_file"`
	EntryKey            string             `json:"entry_key"`
	ASN                 uint32             `json:"asn,omitempty"`
	Prefix              string             `json:"prefix,omitempty"`
	ConfirmedStale      bool               `json:"confirmed_stale"`
	Disposition         Disposition        `json:"disposition"`
	AutoDelete          bool               `json:"auto_delete"`
	MandatoryHard       bool               `json:"mandatory_hard_exclusion"`
	Reason              string             `json:"reason"`
	MigratedToASNs      []uint32           `json:"migrated_to_asns,omitempty"`
	Split               *SplitResult       `json:"split,omitempty"`
	ProposedAction      map[string]any     `json:"proposed_action,omitempty"`
	OwnerReview         *OwnerReviewPacket `json:"owner_review,omitempty"`
	Evidence            map[string]any     `json:"evidence,omitempty"`
	EvidenceFingerprint string             `json:"evidence_fingerprint"`
	EvaluatedAt         string             `json:"evaluated_at"`
}

// InformationalMetrics holds IP/CIDR/ASN volume counters explicitly separated
// from quality/precision/recall evaluation.
type InformationalMetrics struct {
	InformationalOnly bool   `json:"informational_only"`
	RetainedV4IPs     string `json:"retained_v4_ips"`
	RetainedV6IPs     string `json:"retained_v6_ips"`
	RemovedV4IPs      string `json:"removed_v4_ips"`
	RemovedV6IPs      string `json:"removed_v6_ips"`
	AffectedCIDRs     int    `json:"affected_cidrs"`
	AffectedASNs      int    `json:"affected_asns"`
}

// CleanupMetrics reports sample size and UNKNOWN observations explicitly alongside
// classification counts so unavailable observations never inflate metrics.
type CleanupMetrics struct {
	SampleSize          int                    `json:"sample_size"`
	KnownObservations   int                    `json:"known_observations"`
	UnknownCount        int                    `json:"unknown_count"`
	ObservationComplete bool                   `json:"observation_complete"`
	ConfirmedStaleCount int                    `json:"confirmed_stale_count"`
	AutoCleanupCount    int                    `json:"auto_cleanup_count"`
	PrefixSplitCount    int                    `json:"prefix_split_count"`
	OwnerReviewCount    int                    `json:"owner_review_count"`
	RetainedCount       int                    `json:"retained_unconfirmed_count"`
	FreshCount          int                    `json:"fresh_count"`
	ByClass             map[StalenessClass]int `json:"by_class"`
	Informational       InformationalMetrics   `json:"informational"`
}

// CoverageSnapshot captures address-space sets for invariant verification.
type CoverageSnapshot struct {
	BeforeRU             ipset.Space
	AfterRU              ipset.Space
	BeforeProtected      ipset.Space
	AfterProtected       ipset.Space
	PrivateSpace         ipset.Space
	MandatoryHardSpace   ipset.Space
	ExplainedRemovals    ipset.Space
	ExpectedRestorations ipset.Space
}

// InvariantCheckResult records post-cleanup coverage invariant verification.
type InvariantCheckResult struct {
	Passed                      bool     `json:"passed"`
	RUPrivateOverlapEmpty       bool     `json:"ru_private_overlap_empty"`
	RUMandatoryHardOverlapEmpty bool     `json:"ru_mandatory_hard_overlap_empty"`
	UnexplainedProtectedLostV4  string   `json:"unexplained_protected_lost_v4"`
	UnexplainedProtectedLostV6  string   `json:"unexplained_protected_lost_v6"`
	UnexpectedDirectExpansionV4 string   `json:"unexpected_direct_expansion_v4"`
	UnexpectedDirectExpansionV6 string   `json:"unexpected_direct_expansion_v6"`
	Violations                  []string `json:"violations,omitempty"`
}

// CleanupPlan aggregates deterministic staleness findings, safe auto-cleanup
// actions, owner review packets, metrics, and invariant checks.
type CleanupPlan struct {
	Schema          string                `json:"schema"`
	RulesVersion    string                `json:"rules_version"`
	GeneratedAt     string                `json:"generated_at"`
	Approved        bool                  `json:"approved"`
	BlockedReason   string                `json:"blocked_reason,omitempty"`
	Findings        []Finding             `json:"findings"`
	ProposedActions []map[string]any      `json:"proposed_actions"`
	OwnerReviews    []OwnerReviewPacket   `json:"owner_review_queue"`
	Metrics         CleanupMetrics        `json:"metrics"`
	Invariants      *InvariantCheckResult `json:"invariants,omitempty"`
}

var mandatoryHardExclusionFiles = map[string]bool{
	"v41-reviewed-rkn-ip-records.tsv":    true,
	"v41-telegram-official-cidrs.txt":    true,
	"v41-global-infrastructure-asns.tsv": true,
}

var mandatoryHardCategories = map[string]bool{
	"PRIVATE":        true,
	"MANDATORY_HARD": true,
	"TELEGRAM":       true,
	"GLOBAL_GUARD":   true,
	"RKN_HARD":       true,
}

// IsMandatoryHardExclusionFile reports whether a filename belongs to the
// mandatory hard exclusion layer that must never be auto-deleted.
func IsMandatoryHardExclusionFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(path), "\\", "/"))
	return mandatoryHardExclusionFiles[base]
}

// IsMandatoryHardExclusion reports whether a candidate is protected by the
// mandatory hard exclusion invariant and must never be auto-deleted.
func IsMandatoryHardExclusion(c Candidate) bool {
	if c.MandatoryHardExclusion {
		return true
	}
	if IsMandatoryHardExclusionFile(c.TargetFile) {
		return true
	}
	if mandatoryHardCategories[strings.ToUpper(strings.TrimSpace(c.Category))] {
		return true
	}
	return false
}

func isUnavailableStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "AVAILABLE", "OK":
		return false
	default:
		return true
	}
}

func isRegionalCountry(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "RU", "BY", "KZ":
		return true
	default:
		return false
	}
}

func stableFingerprint(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

func formatUTC(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return now.UTC().Format(time.RFC3339)
}
