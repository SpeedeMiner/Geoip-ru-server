package reachability

import (
	"context"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability/vpntunnel"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

const (
	// SchemaVersion identifies the advisory RU reachability assessment report format.
	SchemaVersion = "v42-ru-reachability-v1"
	// RulesVersion identifies the decision and consensus rules applied.
	RulesVersion = "v42-ru-reachability-rules-v1"

	// MinIndependentRUASNs is the minimum number of independent Russian ASNs
	// required to confirm reachability or IP-layer unreachability, matching
	// internal/policy/policy_review.go.
	MinIndependentRUASNs = 2

	// MaxEvidenceAge is the maximum age of a probe observation accepted for
	// consensus decisions (14 days, matching internal/policy/policy_review.go).
	MaxEvidenceAge = 14 * 24 * time.Hour

	// HoldWindow is the strict non-renewable 48-hour HOLD window.
	HoldWindow = maintstate.HoldWindow

	// DefaultProbeBudget bounds the number of prioritized targets probed per run.
	DefaultProbeBudget = 10
)

// SourceTier distinguishes primary Russian public vantage sources from
// auxiliary corroboration-only sources.
type SourceTier string

const (
	// TierPrimary denotes public Russian vantage infrastructure whose verified
	// observations participate in independent RU ASN consensus.
	TierPrimary SourceTier = "PRIMARY_RU"
	// TierAuxiliary denotes corroborating sources (Cheburcheck, RKN Test) that
	// can annotate diagnostics but can NEVER decide inclusion or exclusion
	// without primary RU probes.
	TierAuxiliary SourceTier = "AUXILIARY_ONLY"
)

// Source name constants for public infrastructure probe adapters.
const (
	SourceGlobalping      = "globalping"
	SourceVPNGate         = "vpngate"
	SourceObratno         = "obratno"
	SourcePublicRUVantage = "public_ru_vantage"
	SourceCheburcheck     = "cheburcheck"
	SourceRKNTest         = "rkntest"
)

// PriorityReason classifies why a target entered the RU reachability probe queue.
type PriorityReason string

const (
	ReasonDisputedRoute PriorityReason = "DISPUTED_ROUTE"
	ReasonRegression    PriorityReason = "REGRESSION"
	ReasonBGPChange     PriorityReason = "BGP_CHANGE"
	ReasonNewCandidate  PriorityReason = "NEW_CANDIDATE"
)

// PriorityRank returns the deterministic queue priority (lower is higher priority).
func PriorityRank(reason PriorityReason) int {
	switch reason {
	case ReasonDisputedRoute:
		return 1
	case ReasonRegression:
		return 2
	case ReasonBGPChange:
		return 3
	case ReasonNewCandidate:
		return 4
	default:
		return 99
	}
}

// ObservationStatus classifies the outcome of a single vantage observation.
type ObservationStatus string

const (
	ObsReachable   ObservationStatus = "REACHABLE"
	ObsUnreachable ObservationStatus = "UNREACHABLE"
	ObsUnknown     ObservationStatus = "UNKNOWN"
)

// FailureLayer pinpoints which network layer failed during a probe.
type FailureLayer string

const (
	FailureNone          FailureLayer = ""
	FailureDNSBlocked    FailureLayer = "DNS_BLOCKED"
	FailureDNSTampered   FailureLayer = "DNS_TAMPERED"
	FailureIPLayerDenied FailureLayer = "IP_LAYER_DENIED"
	FailureTCP443        FailureLayer = "TCP_443_FAILED"
	FailureTLSSNI        FailureLayer = "TLS_SNI_BLOCKED"
	FailureHTTPBlocked   FailureLayer = "HTTP_BLOCKED"
	FailureNetworkError  FailureLayer = "NETWORK_ERROR"
)

// ConsensusVerdict is the aggregated decision for one target across all probes.
type ConsensusVerdict string

const (
	VerdictReachable          ConsensusVerdict = "REACHABLE_CONFIRMED"
	VerdictUnreachable        ConsensusVerdict = "UNREACHABLE_CONFIRMED"
	VerdictOperatorDivergence ConsensusVerdict = "OPERATOR_DIVERGENCE"
	VerdictHoldPending        ConsensusVerdict = "HOLD_PENDING"
	VerdictUnknown            ConsensusVerdict = "UNKNOWN"
)

// Target describes a disputed, regressing, BGP-changing, or candidate route to probe from RU.
type Target struct {
	ID                string         `json:"id"`
	Domain            string         `json:"domain,omitempty"`
	IP                string         `json:"ip,omitempty"`
	Prefix            string         `json:"prefix,omitempty"`
	SNI               string         `json:"sni,omitempty"`
	HTTPURL           string         `json:"http_url,omitempty"`
	Port              uint16         `json:"port,omitempty"`
	OriginASN         uint32         `json:"origin_asn,omitempty"`
	ExpectedPolicy    string         `json:"expected_policy,omitempty"` // DIRECT_REQUIRED, PROXY_REQUIRED, DOMAIN_POLICY, UNKNOWN
	Reason            PriorityReason `json:"reason"`
	ReasonDetail      string         `json:"reason_detail,omitempty"`
	EnqueuedAt        time.Time      `json:"enqueued_at,omitempty"`
	PreviousHoldState map[string]any `json:"previous_hold_state,omitempty"`
}

// EffectivePort returns the target TCP/TLS port (defaults to 443).
func (t Target) EffectivePort() uint16 {
	if t.Port == 0 {
		return 443
	}
	return t.Port
}

// EffectiveSNI returns the SNI hostname to send during the TLS handshake.
func (t Target) EffectiveSNI() string {
	if t.SNI != "" {
		return t.SNI
	}
	return t.Domain
}

// EffectiveHTTPURL returns the HTTPS URL checked for HTTP availability.
func (t Target) EffectiveHTTPURL() string {
	if t.HTTPURL != "" {
		return t.HTTPURL
	}
	if t.Domain != "" {
		return "https://" + t.Domain + "/"
	}
	if t.IP != "" {
		return "https://" + t.IP + "/"
	}
	return ""
}

// HoldScope returns the canonical scope identifier for HOLD clock tracking.
func (t Target) HoldScope() string {
	if t.Prefix != "" {
		return t.Prefix
	}
	if t.IP != "" {
		return t.IP
	}
	if t.Domain != "" {
		return t.Domain
	}
	return t.ID
}

// DNSCheckResult captures DNS A and AAAA resolution observed from a RU vantage point.
type DNSCheckResult struct {
	Performed  bool     `json:"performed"`
	A          []string `json:"a,omitempty"`
	AAAA       []string `json:"aaaa,omitempty"`
	StatusA    string   `json:"status_a,omitempty"`    // OK, NXDOMAIN, NODATA, SERVFAIL, TIMEOUT, TAMPERED, ERROR
	StatusAAAA string   `json:"status_aaaa,omitempty"` // OK, NO_AAAA, NXDOMAIN, SERVFAIL, TIMEOUT, TAMPERED, ERROR
	Tampered   bool     `json:"tampered,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// TCPCheckResult captures TCP/443 reachability from a RU vantage point.
type TCPCheckResult struct {
	Performed bool   `json:"performed"`
	Port      uint16 `json:"port"`
	Connected bool   `json:"connected"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	ErrorKind string `json:"error_kind,omitempty"` // OK, TIMEOUT, RESET, REFUSED, UNREACHABLE, ERROR
	Error     string `json:"error,omitempty"`
}

// TLSCheckResult captures a TLS handshake with explicit SNI from a RU vantage point.
type TLSCheckResult struct {
	Performed      bool   `json:"performed"`
	SNI            string `json:"sni,omitempty"`
	HandshakeOK    bool   `json:"handshake_ok"`
	CertValid      bool   `json:"cert_valid"`
	TLSVersion     string `json:"tls_version,omitempty"`
	CipherSuite    string `json:"cipher_suite,omitempty"`
	SNIInterrupted bool   `json:"sni_interrupted,omitempty"`
	ErrorKind      string `json:"error_kind,omitempty"` // OK, SNI_RESET, SNI_TIMEOUT, CERT_ERROR, HANDSHAKE_ERROR
	Error          string `json:"error,omitempty"`
}

// HTTPCheckResult captures HTTP/HTTPS reachability and ISP block-page detection.
type HTTPCheckResult struct {
	Performed         bool   `json:"performed"`
	URL               string `json:"url,omitempty"`
	StatusCode        int    `json:"status_code,omitempty"`
	Reachable         bool   `json:"reachable"`
	BlockPageDetected bool   `json:"block_page_detected,omitempty"`
	BlockIndicator    string `json:"block_indicator,omitempty"`
	RedirectLocation  string `json:"redirect_location,omitempty"`
	Error             string `json:"error,omitempty"`
}

// Observation is a single probe result from one source/vantage point.
type Observation struct {
	Source         string                 `json:"source"`
	Tier           SourceTier             `json:"tier"`
	AuxiliaryOnly  bool                   `json:"auxiliary_only,omitempty"`
	Collector      string                 `json:"collector"`
	RUASN          uint32                 `json:"ru_asn,omitempty"`
	OperatorName   string                 `json:"operator_name,omitempty"`
	EgressIP       string                 `json:"egress_ip,omitempty"`
	EgressCountry  string                 `json:"egress_country,omitempty"`
	EgressVerified bool                   `json:"egress_verified"`
	ControlOK      bool                   `json:"control_ok"`
	ObservedAt     time.Time              `json:"observed_at"`
	EvidenceURL    string                 `json:"evidence_url,omitempty"`
	ExitReceipt    *vpntunnel.ExitReceipt `json:"vpn_exit_receipt,omitempty"`
	EvidenceSHA256 string                 `json:"evidence_sha256,omitempty"`
	DNS            DNSCheckResult         `json:"dns"`
	TCP443         TCPCheckResult         `json:"tcp443"`
	TLSSNI         TLSCheckResult         `json:"tls_sni"`
	HTTP           HTTPCheckResult        `json:"http"`
	Status         ObservationStatus      `json:"status"`
	FailureLayer   FailureLayer           `json:"failure_layer,omitempty"`
	UnknownReason  string                 `json:"unknown_reason,omitempty"`
	Notes          string                 `json:"notes,omitempty"`
}

// ASNOperatorSummary aggregates valid primary observations for one Russian ASN.
type ASNOperatorSummary struct {
	RUASN           uint32            `json:"ru_asn"`
	OperatorName    string            `json:"operator_name,omitempty"`
	Sources         []string          `json:"sources"`
	Collectors      []string          `json:"collectors"`
	Status          ObservationStatus `json:"status"`
	FailureLayer    FailureLayer      `json:"failure_layer,omitempty"`
	DNSA            []string          `json:"dns_a,omitempty"`
	DNSAAAA         []string          `json:"dns_aaaa,omitempty"`
	TCP443Connected bool              `json:"tcp443_connected"`
	TLSSNIOK        bool              `json:"tls_sni_ok"`
	HTTPStatusCode  int               `json:"http_status_code,omitempty"`
	HTTPReachable   bool              `json:"http_reachable"`
}

// OperatorDivergence records disagreements between distinct Russian operators (ASNs).
type OperatorDivergence struct {
	Detected            bool                 `json:"detected"`
	Kind                string               `json:"kind,omitempty"` // REACHABILITY_SPLIT, FAILURE_LAYER_SPLIT, DNS_DIVERGENCE
	ReachableASNs       []uint32             `json:"reachable_asns,omitempty"`
	UnreachableASNs     []uint32             `json:"unreachable_asns,omitempty"`
	FailureLayersByASN  map[uint32]string    `json:"failure_layers_by_asn,omitempty"`
	DNSAnswersByASN     map[uint32][]string  `json:"dns_answers_by_asn,omitempty"`
	DisagreeingASNs     []uint32             `json:"disagreeing_asns,omitempty"`
	PerOperatorSummary  []ASNOperatorSummary `json:"per_operator_summary,omitempty"`
	DiagnosticStatement string               `json:"diagnostic_statement,omitempty"`
}

// AuxiliarySummary captures corroborating-only evidence from Cheburcheck and RKN Test.
type AuxiliarySummary struct {
	TotalObservations   int           `json:"total_observations"`
	BlockedSignals      int           `json:"blocked_signals"`
	ReachableSignals    int           `json:"reachable_signals"`
	UnknownSignals      int           `json:"unknown_signals"`
	CannotDecideAlone   bool          `json:"cannot_decide_alone"`
	BlockedAloneAttempt bool          `json:"blocked_alone_attempt,omitempty"`
	Observations        []Observation `json:"observations,omitempty"`
}

// TargetAssessment is the complete deterministic RU reachability evaluation for a target.
type TargetAssessment struct {
	Target                           Target             `json:"target"`
	Verdict                          ConsensusVerdict   `json:"verdict"`
	FailureLayer                     FailureLayer       `json:"failure_layer,omitempty"`
	SafeAction                       string             `json:"safe_action"`
	ExcludeAllowed                   bool               `json:"exclude_allowed"`
	IncludeAllowed                   bool               `json:"include_allowed"`
	ExactEndpointConfirmed           bool               `json:"exact_endpoint_confirmed"`
	IndependentIPLayerBlockConfirmed bool               `json:"independent_ip_layer_block_confirmed"`
	ManualReview                     bool               `json:"manual_review"`
	IndependentRUASNCount            int                `json:"independent_ru_asn_count"`
	IndependentRUASNs                []uint32           `json:"independent_ru_asns,omitempty"`
	ValidPrimaryObservations         int                `json:"valid_primary_observations"`
	UnknownObservations              int                `json:"unknown_observations"`
	UnknownReasons                   []string           `json:"unknown_reasons,omitempty"`
	OperatorDivergence               OperatorDivergence `json:"operator_divergence"`
	HoldActive                       bool               `json:"hold_active"`
	HoldExpired                      bool               `json:"hold_expired"`
	HoldDiagnostics                  map[string]any     `json:"hold_diagnostics,omitempty"`
	Auxiliary                        AuxiliarySummary   `json:"auxiliary"`
	Observations                     []Observation      `json:"observations"`
	EvaluatedAt                      string             `json:"evaluated_at"`
	RulesVersion                     string             `json:"rules_version"`
	AdvisoryOnly                     bool               `json:"advisory_only"`
	Note                             string             `json:"note"`
}

// ReachabilityMetrics reports Precision and Recall strictly alongside sample size and UNKNOWN counts.
// Unavailable observations (UNKNOWN) never count as TP/TN and never improve Precision/Recall.
type ReachabilityMetrics struct {
	SampleSize                 int      `json:"sample_size"`
	EvaluatedCount             int      `json:"evaluated_count"`
	UnknownCount               int      `json:"UNKNOWN"`
	UnknownVantageObservations int      `json:"unknown_vantage_observations"`
	HoldPendingCount           int      `json:"hold_pending_count"`
	OperatorDivergenceCount    int      `json:"operator_divergence_count"`
	DomainPolicyCount          int      `json:"domain_policy_count"`
	TP                         int      `json:"TP"`
	TN                         int      `json:"TN"`
	FP                         int      `json:"FP"`
	FN                         int      `json:"FN"`
	Precision                  *float64 `json:"precision"`
	Recall                     *float64 `json:"recall"`
}

// BatchReport summarizes a bounded prioritized RU reachability probing run.
type BatchReport struct {
	Schema       string              `json:"schema"`
	RulesVersion string              `json:"rules_version"`
	GeneratedAt  string              `json:"generated_at"`
	Status       string              `json:"status"` // COMPLETE, PARTIAL_UNKNOWN, SOURCE_UNAVAILABLE, NO_TARGETS
	AdvisoryOnly bool                `json:"advisory_only"`
	Budget       int                 `json:"budget"`
	QueuedCount  int                 `json:"queued_count"`
	ProbedCount  int                 `json:"probed_count"`
	Deferred     []Target            `json:"deferred,omitempty"`
	Assessments  []TargetAssessment  `json:"assessments"`
	Metrics      ReachabilityMetrics `json:"metrics"`
	Note         string              `json:"note"`
}

// ProbeSource executes a target reachability probe on public infrastructure.
type ProbeSource interface {
	Name() string
	Tier() SourceTier
	Probe(ctx context.Context, target Target, now time.Time) []Observation
}
