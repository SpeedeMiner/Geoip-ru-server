package audit

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const CoreShadowReportSchema = "v42-wave15b-core-shadow-v1"

var omittedDiscoveryFiles = []string{
	"hydra-geoip.dat",
	"loyalsoldier-by.dat",
	"loyalsoldier-ru.dat",
	"v2fly-geoip.dat",
	"v2fly-geoip.dat.sha256sum",
	"w1zardz-ru-ipv4.txt",
}

// CoreShadowOptions configures the read-only pinned Core shadow A/B diagnostic.
type CoreShadowOptions struct {
	SnapshotID            string
	InputsDir             string
	ReplayDir             string
	DataDir               string
	ArtifactsDir          string
	ReferenceDir          string
	ReleaseManifest       string
	ReleaseManifestSHA256 string
	AsOf                  string
	ToolPath              string
	SingBoxPath           string
	MihomoPath            string
	PinnedPreOverlaySHA   string
	PolicyGoldenDir       string
	PolicyLOOReport       string
}

// FamilyDelta records exact bidirectional added/removed/net interval deltas for one AF.
type FamilyDelta struct {
	AddedCIDRs       int    `json:"added_cidrs"`
	RemovedCIDRs     int    `json:"removed_cidrs"`
	NetCIDRs         int    `json:"net_cidrs"`
	AddedAddresses   string `json:"added_addresses"`
	RemovedAddresses string `json:"removed_addresses"`
	NetAddresses     string `json:"net_addresses"`
}

// StageDelta records exact bidirectional IPv4 and IPv6 deltas for one stage.
type StageDelta struct {
	IPv4 FamilyDelta `json:"ipv4"`
	IPv6 FamilyDelta `json:"ipv6"`
}

// ShadowPreOverlayComparison holds the pre-overlay hash and per-stage bidirectional diffs.
type ShadowPreOverlayComparison struct {
	Status                  string                `json:"status"`
	PinnedPreOverlaySHA256  string                `json:"pinned_pre_overlay_sha256"`
	HistoricalPreOverlaySHA string                `json:"historical_pre_overlay_sha256"`
	ShadowPreOverlaySHA     string                `json:"shadow_pre_overlay_sha256"`
	Deltas                  map[string]StageDelta `json:"deltas"`
	ZeroDiff                bool                  `json:"zero_diff"`
}

// ShadowGuardComparison records exact policy-stage and protected BYOIP deltas.
// It is diagnostic evidence, not acceptance of a published positive fixture.
type ShadowGuardComparison struct {
	Status              string                `json:"status"`
	Deltas              map[string]StageDelta `json:"deltas"`
	HistoricalP10       string                `json:"historical_p10_sha256"`
	ShadowP10           string                `json:"shadow_p10_sha256"`
	HistoricalP11       string                `json:"historical_p11_sha256"`
	ShadowP11           string                `json:"shadow_p11_sha256"`
	HistoricalP11Status string                `json:"historical_p11_status"`
	ShadowP11Status     string                `json:"shadow_p11_status"`
}

// CoreShadowReport is the compact diagnostic A/B report emitted for Wave 15B.
type CoreShadowReport struct {
	Schema                  string                   `json:"schema"`
	Status                  string                   `json:"status"`
	SnapshotID              string                   `json:"snapshot_id"`
	ReviewAsOf              string                   `json:"review_as_of"`
	ReleaseManifestSHA256   string                   `json:"release_manifest_sha256"`
	HistoricalClientParity  bool                     `json:"historical_client_parity"`
	PolicyClientVerified    bool                     `json:"policy_client_verified,omitempty"`
	RawInputs               map[string]string        `json:"raw_inputs"`
	OmittedAdvisoryFiles    []string                 `json:"omitted_advisory_files"`
	HistoricalManifestSHA   string                   `json:"historical_manifest_sha256"`
	ShadowManifestSHA       string                   `json:"shadow_manifest_sha256"`
	ToolSHA256              string                   `json:"tool_sha256,omitempty"`
	PinnedPreOverlaySHA256  string                   `json:"pinned_pre_overlay_sha256"`
	HistoricalPreOverlaySHA string                   `json:"historical_pre_overlay_sha256"`
	ShadowPreOverlaySHA     string                   `json:"shadow_pre_overlay_sha256"`
	HistoricalP10SHA256     string                   `json:"historical_p10_sha256"`
	HistoricalP11SHA256     string                   `json:"historical_p11_sha256"`
	Deltas                  map[string]StageDelta    `json:"deltas"`
	CoreReport              *CoreReport              `json:"core_report"`
	GuardComparison         *ShadowGuardComparison   `json:"guard_comparison"`
	ShadowCandidate         *ShadowCandidateEvidence `json:"shadow_candidate,omitempty"`
	ProductionCutover       string                   `json:"production_cutover"`
}

func computeSpaceDelta(hist, shadow ipset.Space) (StageDelta, bool) {
	added, removed := shadow.Diff(hist)
	v4AddCIDRs := len(added.V4.ToCIDRs())
	v4RemCIDRs := len(removed.V4.ToCIDRs())
	v6AddCIDRs := len(added.V6.ToCIDRs())
	v6RemCIDRs := len(removed.V6.ToCIDRs())

	v4AddStr, v4RemStr := added.V4.Count(), removed.V4.Count()
	v6AddStr, v6RemStr := added.V6.Count(), removed.V6.Count()

	v4Net := new(big.Int)
	v4A, _ := new(big.Int).SetString(v4AddStr, 10)
	v4R, _ := new(big.Int).SetString(v4RemStr, 10)
	v4Net.Sub(v4A, v4R)

	v6Net := new(big.Int)
	v6A, _ := new(big.Int).SetString(v6AddStr, 10)
	v6R, _ := new(big.Int).SetString(v6RemStr, 10)
	v6Net.Sub(v6A, v6R)

	zero := v4AddCIDRs == 0 && v4RemCIDRs == 0 && v6AddCIDRs == 0 && v6RemCIDRs == 0 &&
		v4AddStr == "0" && v4RemStr == "0" && v6AddStr == "0" && v6RemStr == "0"

	return StageDelta{
		IPv4: FamilyDelta{
			AddedCIDRs:       v4AddCIDRs,
			RemovedCIDRs:     v4RemCIDRs,
			NetCIDRs:         v4AddCIDRs - v4RemCIDRs,
			AddedAddresses:   v4AddStr,
			RemovedAddresses: v4RemStr,
			NetAddresses:     v4Net.String(),
		},
		IPv6: FamilyDelta{
			AddedCIDRs:       v6AddCIDRs,
			RemovedCIDRs:     v6RemCIDRs,
			NetCIDRs:         v6AddCIDRs - v6RemCIDRs,
			AddedAddresses:   v6AddStr,
			RemovedAddresses: v6RemStr,
			NetAddresses:     v6Net.String(),
		},
	}, zero
}

// CompareShadowPreOverlay compares historical and shadow Core stages (RU, PRIVATE,
// P01..P06) using exact bidirectional interval diffs across IPv4 and IPv6 and
// verifies both pre-overlay digests against pinnedPreOverlaySHA.
func CompareShadowPreOverlay(histStages, shadowStages map[string]ipset.Space, pinnedPreOverlaySHA string) (ShadowPreOverlayComparison, error) {
	histPreSHA := policy.PreOverlaySHA256(histStages["P01"], histStages["P06"])
	shadowPreSHA := policy.PreOverlaySHA256(shadowStages["P01"], shadowStages["P06"])

	checks := []struct {
		label string
		stage string
	}{
		{"RU", "P06"},
		{"PRIVATE", "P01"},
		{"P01", "P01"},
		{"P02", "P02"},
		{"P03", "P03"},
		{"P04", "P04"},
		{"P05", "P05"},
		{"P06", "P06"},
	}

	deltas := make(map[string]StageDelta, len(checks))
	allZero := true
	for _, c := range checks {
		d, zero := computeSpaceDelta(histStages[c.stage], shadowStages[c.stage])
		deltas[c.label] = d
		if !zero {
			allZero = false
		}
	}

	comp := ShadowPreOverlayComparison{
		Status:                  "MISMATCH",
		PinnedPreOverlaySHA256:  pinnedPreOverlaySHA,
		HistoricalPreOverlaySHA: histPreSHA,
		ShadowPreOverlaySHA:     shadowPreSHA,
		Deltas:                  deltas,
		ZeroDiff:                false,
	}

	if pinnedPreOverlaySHA != "" && (histPreSHA != pinnedPreOverlaySHA || shadowPreSHA != pinnedPreOverlaySHA) {
		return comp, &replay.ExitCodeError{
			Code: 2,
			Err: fmt.Errorf("pre-overlay SHA-256 mismatch: pinned=%s historical=%s shadow=%s",
				pinnedPreOverlaySHA, histPreSHA, shadowPreSHA),
		}
	}
	if histPreSHA != shadowPreSHA {
		return comp, &replay.ExitCodeError{
			Code: 3,
			Err:  fmt.Errorf("shadow pre-overlay SHA-256 differs from historical: historical=%s shadow=%s", histPreSHA, shadowPreSHA),
		}
	}
	if !allZero {
		return comp, &replay.ExitCodeError{
			Code: 3,
			Err:  fmt.Errorf("shadow pre-overlay bidirectional interval diff is non-zero"),
		}
	}
	comp.Status = "ZERO_DIFF_PRE_OVERLAY"
	comp.ZeroDiff = true
	return comp, nil
}

// compareShadowGuards compares the native masks separately from Hydra attribution.
func compareShadowGuards(hist, shadow policy.CoreGuardEvidence) (*ShadowGuardComparison, error) {
	out := &ShadowGuardComparison{
		Status:              "MISMATCH",
		Deltas:              make(map[string]StageDelta),
		HistoricalP10:       hist.Stages["P10"].BinaryDigest(),
		ShadowP10:           shadow.Stages["P10"].BinaryDigest(),
		HistoricalP11:       hist.Stages["P11"].BinaryDigest(),
		ShadowP11:           shadow.Stages["P11"].BinaryDigest(),
		HistoricalP11Status: hist.P11Status,
		ShadowP11Status:     shadow.P11Status,
	}
	zero := true
	for _, name := range []string{"P07", "P08", "P09", "P10", "P11", "P12", "mandatory"} {
		h, hOK := hist.Stages[name]
		s, sOK := shadow.Stages[name]
		if !hOK || !sOK {
			return out, integrityErr("missing Core shadow stage %s", name)
		}
		delta, equal := computeSpaceDelta(h, s)
		out.Deltas[name] = delta
		zero = zero && equal
	}
	delta, equal := computeSpaceDelta(hist.EligibleBYOIP, shadow.EligibleBYOIP)
	out.Deltas["eligible_byoip"] = delta
	zero = zero && equal
	for _, result := range []policy.CoreGuardEvidence{hist, shadow} {
		if !result.EligibleBYOIP.Subtract(result.Stages["P12"]).IsEmpty() {
			return out, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("protected BYOIP lost in Core guard comparison")}
		}
	}
	if !zero || hist.P11Status != shadow.P11Status {
		return out, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("Core shadow guard comparison mismatch")}
	}
	switch {
	case hist.P11Status != "APPLIED":
		out.Status = "BLOCKED_GUARD_NOT_APPLIED"
	case hist.EligibleBYOIP.IsEmpty() || hist.Stages["P10"].IsEmpty():
		out.Status = "BLOCKED_NO_VERIFIED_POSITIVE_FIXTURE"
	default:
		out.Status = "ZERO_DIFF_GUARDS_DIAGNOSTIC_ONLY"
	}
	return out, nil
}

func prepareIsolatedCoreRaw(inputsDir, replayDir, dstDir string) (map[string]string, error) {
	if err := os.Mkdir(dstDir, 0o755); err != nil {
		return nil, err
	}
	sources := map[string]string{
		"loyalsoldier-private.dat":              filepath.Join(inputsDir, "loyalsoldier-private.dat"),
		"geoip_RU_iana_non_global_prefixes.txt": filepath.Join(replayDir, "geoip_RU_iana_non_global_prefixes.txt"),
		"geoip_RU_iana_global_exceptions.txt":   filepath.Join(replayDir, "geoip_RU_iana_global_exceptions.txt"),
	}
	identities := make(map[string]string, 5)
	for name, src := range sources {
		origSHA, _, err := replay.SHA256File(src)
		if err != nil {
			return nil, integrityErr("hash Core raw source %s: %v", name, err)
		}
		dst := filepath.Join(dstDir, name)
		if err := copyFile(src, dst); err != nil {
			return nil, integrityErr("copy Core raw source %s: %v", name, err)
		}
		copySHA, _, err := replay.SHA256File(dst)
		if err != nil || copySHA != origSHA {
			return nil, integrityErr("Core raw copy identity mismatch for %s", name)
		}
		identities[name] = origSHA
	}
	for _, csvName := range []string{"iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv"} {
		sha, _, err := replay.SHA256File(filepath.Join(inputsDir, csvName))
		if err != nil {
			return nil, integrityErr("hash IANA registry %s: %v", csvName, err)
		}
		identities[csvName] = sha
	}
	entries, err := os.ReadDir(dstDir)
	if err != nil || len(entries) != 3 {
		return nil, integrityErr("unexpected isolated Core raw inventory")
	}
	return identities, nil
}

// ShadowCandidateEvidence describes isolated native diagnostic emission and
// pinned client parity, not a complete staging generation or C–E acceptance.
type ShadowCandidateEvidence struct {
	DAT                       emit.ArtifactDigest            `json:"dat"`
	DATByteParity             bool                           `json:"dat_byte_parity"`
	OverlayManifestSHA256     string                         `json:"overlay_manifest_sha256"`
	ReviewedAdmissionVerified bool                           `json:"reviewed_admission_verified"`
	GlobalGuardVerified       bool                           `json:"global_guard_verified"`
	ClientArtifacts           map[string]emit.ArtifactDigest `json:"client_artifacts"`
	ClientByteParity          bool                           `json:"client_byte_parity"`
	CompilerSHA256            map[string]string              `json:"compiler_sha256"`
}

// prepareCoreCompatInputs exposes only the inputs needed by compatibility
// reports. The large pinned archives are not copied, and advisory DATs and
// W1ZARDZ files are physically absent from this diagnostic directory.
func prepareCoreCompatInputs(src, dst string) error {
	if err := os.Mkdir(dst, 0o755); err != nil {
		return err
	}
	for _, name := range []string{
		"geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz",
		"telegram-official-cidrs.txt", "ris",
		"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
		"delegated-lacnic-latest", "delegated-ripencc-latest", "antifilter-ipsum.lst",
	} {
		path, err := filepath.Abs(filepath.Join(src, name))
		if err != nil {
			return err
		}
		if _, err := os.Stat(path); err != nil {
			if name == "antifilter-ipsum.lst" && os.IsNotExist(err) {
				continue
			}
			return err
		}
		if err := os.Symlink(path, filepath.Join(dst, name)); err != nil {
			return err
		}
	}
	return nil
}

func emitCoreShadowCandidate(opts CoreShadowOptions, shadow *policy.BuildResult, work, rawDir, normDir string) (*ShadowCandidateEvidence, error) {
	inputs := filepath.Join(work, "shadow-compat-inputs")
	if err := prepareCoreCompatInputs(opts.InputsDir, inputs); err != nil {
		return nil, fmt.Errorf("isolate Core compat inputs: %w", err)
	}
	out := filepath.Join(work, "shadow-candidate")
	compilers := map[string]string{"sing-box": opts.SingBoxPath, "mihomo": opts.MihomoPath}
	compilerSHA := make(map[string]string, len(compilers))
	for name, path := range compilers {
		sha, _, err := replay.SHA256File(path)
		if err != nil {
			return nil, integrityErr("hash Core shadow compiler %s: %v", name, err)
		}
		compilerSHA[name] = sha
	}
	build, err := emit.EmitAll(shadow, emit.EmitOptions{
		OutDir:               out,
		SingBoxPath:          opts.SingBoxPath,
		MihomoPath:           opts.MihomoPath,
		ExpectedMihomoSHA256: emit.PinnedMihomoLinuxSHA256,
	})
	if err != nil {
		return nil, fmt.Errorf("emit Core shadow clients: %w", err)
	}
	if opts.PolicyGoldenDir != "" {
		// Shadow must match the verified policy candidate byte for byte.
		for _, name := range emit.ClientArtifactFiles {
			a, sizeA, err := replay.SHA256File(filepath.Join(out, name))
			if err != nil {
				return nil, err
			}
			b, sizeB, err := replay.SHA256File(filepath.Join(opts.ArtifactsDir, name))
			if err != nil || a != b || sizeA != sizeB {
				return nil, integrityErr("Core shadow policy client differs: %s", name)
			}
		}
	} else if _, err := gate.Check(gate.Options{
		Candidate:      out,
		Reference:      opts.ReferenceDir,
		Manifest:       opts.ReleaseManifest,
		ManifestSHA256: opts.ReleaseManifestSHA256,
	}); err != nil {
		return nil, fmt.Errorf("Core shadow 8-file client parity failed: %w", err)
	}
	for name, path := range compilers {
		sha, _, err := replay.SHA256File(path)
		if err != nil || sha != compilerSHA[name] {
			return nil, integrityErr("Core shadow compiler changed during execution: %s", name)
		}
	}
	dat := build.Artifacts["geoip_RU.dat"]
	if err := policy.EmitCompatReports(shadow, policy.CompatReportOptions{
		OutDir:        out,
		InputsDir:     inputs,
		ReplayDir:     opts.ReplayDir,
		DataDir:       opts.DataDir,
		NormalizedDir: normDir,
		CoreRawDir:    rawDir,
		DatSHA256:     dat.SHA256,
		DatBytes:      dat.Bytes,
	}); err != nil {
		return nil, fmt.Errorf("emit Core compat reports: %w", err)
	}
	for _, name := range []string{"v41-hydra-direct-global-audit.tsv", "v41-hydra-direct-global-audit.json"} {
		if _, err := os.Lstat(filepath.Join(out, name)); !os.IsNotExist(err) {
			return nil, integrityErr("unexpected Hydra attribution in Core candidate: %s", name)
		}
	}
	manifest := filepath.Join(out, "geoip_RU_v41_manifest.json")
	if _, _, err := gate.VerifyReviewedIPv6Candidate(gate.ReviewedIPv6Options{
		TablePath:         filepath.Join(opts.DataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"),
		RegionalTablePath: filepath.Join(opts.DataDir, "v41-regional-admission-exclusions.tsv"),
		CorePath:          filepath.Join(out, "geoip_RU_company_asn_core_bgp_prefixes.txt"),
		ManifestPath:      manifest,
		GeoIPPath:         filepath.Join(out, dat.Name),
		NormalizedDir:     normDir,
	}); err != nil {
		return nil, fmt.Errorf("Core reviewed admission gate: %w", err)
	}
	if err := gate.VerifyCoreGlobalGuard(opts.InputsDir, opts.DataDir, filepath.Join(opts.ReplayDir, "loo-bgp-index"), normDir, manifest, filepath.Join(out, dat.Name)); err != nil {
		return nil, fmt.Errorf("Core independent global guard gate: %w", err)
	}
	digest, _, err := replay.SHA256File(manifest)
	if err != nil {
		return nil, err
	}
	return &ShadowCandidateEvidence{
		DAT:                       dat,
		DATByteParity:             true,
		OverlayManifestSHA256:     digest,
		ReviewedAdmissionVerified: true,
		GlobalGuardVerified:       true,
		ClientArtifacts:           build.Artifacts,
		ClientByteParity:          true,
		CompilerSHA256:            compilerSHA,
	}, nil
}

// RunCoreShadowAB executes the read-only pinned Core shadow A/B experiment:
//  1. Confirms 8/8 historical client/checksum byte parity via gate.Check.
//  2. Runs the strict historical Authoritative Core policy build.
//  3. Extracts v42-core-v1 from an isolated 3-file raw directory (no 6 advisory files).
//  4. Reconciles the Core manifest via BuildCoreReport.
//  5. Computes exact bidirectional IPv4/IPv6 interval diffs for RU, PRIVATE, P01..P06
//     and verifies pinned pre-overlay SHA-256. It also compares native P07..P12
//     and eligible BYOIP separately, without treating an empty or skipped guard
//     as a verified positive fixture.
//
// Never modifies production defaults, admission, HOLD, or client artifacts.
func RunCoreShadowAB(opts CoreShadowOptions) (*CoreShadowReport, error) {
	if opts.InputsDir == "" || opts.ReplayDir == "" || opts.DataDir == "" ||
		opts.ArtifactsDir == "" || opts.ReferenceDir == "" || opts.ReleaseManifest == "" ||
		opts.ReleaseManifestSHA256 == "" || opts.AsOf == "" {
		return nil, integrityErr("core-shadow requires inputs, replay, data, artifacts, reference, release-manifest, release-manifest-sha256, and as-of")
	}

	if opts.SingBoxPath == "" || opts.MihomoPath == "" {
		return nil, integrityErr("core-shadow requires pinned sing-box and mihomo compilers")
	}

	var toolSHA string
	if opts.ToolPath != "" {
		sha, _, err := replay.SHA256File(opts.ToolPath)
		if err != nil {
			return nil, integrityErr("hash tool binary: %v", err)
		}
		toolSHA = sha
	}

	// A versioned policy can intentionally change client coverage. Verify the
	// historical reference independently and bind the candidate to its golden.
	if (opts.PolicyGoldenDir == "") != (opts.PolicyLOOReport == "") {
		return nil, integrityErr("policy golden directory and LOO report are required together")
	}
	candidateDir := opts.ArtifactsDir
	if opts.PolicyGoldenDir != "" {
		candidateDir = opts.ReferenceDir
	}
	if _, err := gate.Check(gate.Options{
		Candidate:      candidateDir,
		Reference:      opts.ReferenceDir,
		Manifest:       opts.ReleaseManifest,
		ManifestSHA256: opts.ReleaseManifestSHA256,
	}); err != nil {
		return nil, fmt.Errorf("historical 8-file client parity failed: %w", err)
	}
	if opts.PolicyGoldenDir != "" {
		raw, err := os.ReadFile(filepath.Join(opts.PolicyGoldenDir, "manifest.v1.json"))
		if err != nil {
			return nil, err
		}
		var manifest golden.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil || manifest.SnapshotID != opts.SnapshotID ||
			manifest.ReleaseManifestSHA256 != opts.ReleaseManifestSHA256 {
			return nil, integrityErr("policy golden identity mismatch")
		}
		state := fixtureState{Fixture: Fixture{LOOReport: opts.PolicyLOOReport}, goldenDir: opts.PolicyGoldenDir, manifest: manifest}
		if err := checkPolicyBaseline(state, opts.ArtifactsDir, opts.ReleaseManifest); err != nil {
			return nil, fmt.Errorf("policy client baseline failed: %w", err)
		}
	}

	// 2. Bind historical normalized manifest and run strict historical policy build.
	histNormDir := filepath.Join(opts.ReplayDir, "normalized")
	histNormFiles, err := replay.ReadDiagnosticNormalized(histNormDir, "")
	if err != nil {
		return nil, fmt.Errorf("read historical normalized inputs: %w", err)
	}
	histRes, err := policy.RunBuild(policy.BuildOptions{
		InputsDir:     opts.InputsDir,
		ReplayDir:     opts.ReplayDir,
		DataDir:       opts.DataDir,
		RISDir:        filepath.Join(opts.InputsDir, "ris"),
		NormalizedDir: histNormDir,
		AsOf:          opts.AsOf,
		StrictSHA256:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("historical strict policy build failed: %w", err)
	}

	// 3. Stage isolated 3-file Core raw directory (all 6 advisory files physically absent).
	work, err := os.MkdirTemp("", "geoip-core-shadow-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	shadowRawDir := filepath.Join(work, "shadow-core-raw")
	rawIdentities, err := prepareIsolatedCoreRaw(opts.InputsDir, opts.ReplayDir, shadowRawDir)
	if err != nil {
		return nil, err
	}

	// 4. Extract v42-core-v1 and reconcile Core report.
	shadowNormDir := filepath.Join(work, "shadow-core-normalized")
	if err := bgpindex.ExtractCoreNormalized(shadowRawDir, shadowNormDir); err != nil {
		return nil, integrityErr("Core shadow extract failed: %v", err)
	}
	coreRep, err := BuildCoreReport(shadowNormDir, shadowRawDir)
	if err != nil {
		return nil, fmt.Errorf("Core shadow report reconciliation failed: %w", err)
	}
	shadowManifestSHA, _, err := replay.SHA256File(filepath.Join(shadowNormDir, "manifest.json"))
	if err != nil {
		return nil, integrityErr("hash shadow manifest: %v", err)
	}

	// 5. Load shadow PRIVATE and recompute all native policy stages.
	shadowPrivPrefixes, shadowPrivSHA, _, err := readGzipPrefixes(filepath.Join(shadowNormDir, "private.cidr.gz"))
	if err != nil {
		return nil, err
	}
	if shadowPrivSHA != coreRep.Private.NormalizedSHA256 {
		return nil, integrityErr("shadow PRIVATE gzip SHA-256 mismatch")
	}
	shadowPriv, err := ipset.FromPrefixes(shadowPrivPrefixes)
	if err != nil {
		return nil, integrityErr("build shadow PRIVATE space: %v", err)
	}
	shadow, err := histRes.RecomputeCoreShadowPolicy(filepath.Join(shadowRawDir, "loyalsoldier-private.dat"), shadowPriv)
	if err != nil {
		return nil, fmt.Errorf("Core shadow native policy: %w", err)
	}
	comp, compErr := CompareShadowPreOverlay(histRes.Stages, shadow.Stages, opts.PinnedPreOverlaySHA)
	guardComparison, guardErr := compareShadowGuards(histRes.GuardEvidence(), shadow.GuardEvidence())

	var candidate *ShadowCandidateEvidence
	var candidateErr error
	if compErr == nil && guardErr == nil {
		candidate, candidateErr = emitCoreShadowCandidate(opts, shadow, work, shadowRawDir, shadowNormDir)
	}

	// Re-verify inputs and tool did not mutate during execution.
	if opts.ToolPath != "" {
		afterSHA, _, err := replay.SHA256File(opts.ToolPath)
		if err != nil || afterSHA != toolSHA {
			return nil, integrityErr("tool binary changed during Core shadow execution")
		}
	}
	for _, name := range []string{"loyalsoldier-private.dat", "geoip_RU_iana_non_global_prefixes.txt", "geoip_RU_iana_global_exceptions.txt"} {
		afterSHA, _, err := replay.SHA256File(filepath.Join(shadowRawDir, name))
		if err != nil || afterSHA != rawIdentities[name] {
			return nil, integrityErr("Core shadow raw input changed during execution: %s", name)
		}
	}

	report := &CoreShadowReport{
		Schema:                  CoreShadowReportSchema,
		Status:                  comp.Status,
		SnapshotID:              opts.SnapshotID,
		ReviewAsOf:              opts.AsOf,
		ReleaseManifestSHA256:   opts.ReleaseManifestSHA256,
		HistoricalClientParity:  opts.PolicyGoldenDir == "",
		PolicyClientVerified:    opts.PolicyGoldenDir != "",
		RawInputs:               rawIdentities,
		OmittedAdvisoryFiles:    append([]string(nil), omittedDiscoveryFiles...),
		HistoricalManifestSHA:   histNormFiles["normalized/manifest.json"],
		ShadowManifestSHA:       shadowManifestSHA,
		ToolSHA256:              toolSHA,
		PinnedPreOverlaySHA256:  opts.PinnedPreOverlaySHA,
		HistoricalPreOverlaySHA: comp.HistoricalPreOverlaySHA,
		ShadowPreOverlaySHA:     comp.ShadowPreOverlaySHA,
		HistoricalP10SHA256:     histRes.Stages["P10"].BinaryDigest(),
		HistoricalP11SHA256:     histRes.Stages["P11"].BinaryDigest(),
		Deltas:                  comp.Deltas,
		CoreReport:              coreRep,
		GuardComparison:         guardComparison,
		ShadowCandidate:         candidate,
		ProductionCutover:       "NO_GO",
	}
	if compErr != nil {
		return report, compErr
	}
	if guardErr != nil {
		return report, guardErr
	}
	return report, candidateErr
}
