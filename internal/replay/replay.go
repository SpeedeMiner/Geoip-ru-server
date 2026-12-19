package replay

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// Options configures a full native Go replay run.
type Options struct {
	InputsDir      string
	OutDir         string
	DataDir        string
	LockFile       string
	AsOf           string
	StrictSHA256   bool
	BuildIndex     bool
	ExtractNorm    bool
	CoreBlocks     bool
	CoreUpstream   bool
	NativeUpstream bool
}

// DigestEntry records canonical interval digests for a single replay output set.
type DigestEntry struct {
	File               string `json:"file,omitempty"`
	FileSHA256         string `json:"file_sha256,omitempty"`
	IPv4Addresses      string `json:"ipv4_addresses"`
	IPv6Addresses      string `json:"ipv6_addresses"`
	IPv4IntervalSHA256 string `json:"ipv4_interval_sha256"`
	IPv6IntervalSHA256 string `json:"ipv6_interval_sha256"`
	BinaryDigestSHA256 string `json:"binary_digest_sha256"`
}

// DigestsManifest is emitted as replay-digests.json (LF, forward slashes).
type DigestsManifest struct {
	Schema         string                 `json:"schema"`
	AsOf           string                 `json:"as_of"`
	StrictSHA256   bool                   `json:"strict_sha256"`
	CoreBlocks     bool                   `json:"core_blocks,omitempty"`
	CoreUpstream   bool                   `json:"core_upstream,omitempty"`
	NativeUpstream bool                   `json:"native_upstream,omitempty"`
	VerifiedInputs int                    `json:"verified_inputs"`
	Sets           map[string]DigestEntry `json:"sets"`
	BGPIndexFiles  map[string]string      `json:"bgp_index_files,omitempty"`
	BuildInputs    map[string]string      `json:"build_inputs,omitempty"`
	BuildFiles     map[string]string      `json:"build_files,omitempty"`
}

func spaceDigestEntry(relPath, absPath string, sp ipset.Space) (DigestEntry, error) {
	var fileSHA string
	if absPath != "" {
		var err error
		fileSHA, _, err = SHA256File(absPath)
		if err != nil {
			return DigestEntry{}, err
		}
	}
	return DigestEntry{
		File:               filepath.ToSlash(relPath),
		FileSHA256:         fileSHA,
		IPv4Addresses:      sp.V4.Count(),
		IPv6Addresses:      sp.V6.Count(),
		IPv4IntervalSHA256: sp.V4.CanonicalHexDigest(),
		IPv6IntervalSHA256: sp.V6.CanonicalHexDigest(),
		BinaryDigestSHA256: sp.BinaryDigest(),
	}, nil
}

func copyFile(src, dst string) error {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	if err := ensureParentDir(dst); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

// Run executes the complete native Go replay pipeline into opts.OutDir and writes
// replay-digests.json (strictly LF, filepath.ToSlash paths).
func Run(opts Options) (*DigestsManifest, error) {
	if opts.InputsDir == "" || opts.OutDir == "" {
		return nil, errSyntax("inputs-dir and out-dir are required")
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(opts.InputsDir, ".github", "data")
	}
	if err := os.MkdirAll(opts.OutDir, 0755); err != nil {
		return nil, err
	}
	asOf := opts.AsOf
	if asOf == "" {
		// Try reading review_as_of from geoip_RU_v41_manifest.json if present.
		mp := filepath.Join(opts.InputsDir, "geoip_RU_v41_manifest.json")
		if raw, err := os.ReadFile(mp); err == nil {
			var doc struct {
				ReviewAsOf string `json:"review_as_of"`
			}
			if json.Unmarshal(raw, &doc) == nil && doc.ReviewAsOf != "" {
				asOf = doc.ReviewAsOf
			}
		}
	}
	if asOf == "" {
		asOf = time.Now().UTC().Format(time.DateOnly)
	}
	asOfDate, err := time.Parse(time.DateOnly, asOf)
	if err != nil {
		return nil, errSyntax("invalid as-of date %q: %v", asOf, err)
	}

	if opts.CoreBlocks && (!opts.StrictSHA256 || !opts.ExtractNorm) {
		return nil, errIntegrity("Core blocked prep requires strict input verification and normalized extraction")
	}
	if (opts.CoreUpstream || opts.NativeUpstream) && !opts.CoreBlocks {
		return nil, errIntegrity("Core upstream requires Core blocked-source preparation")
	}
	verifiedCount, err := verifyReplayInventory(opts.InputsDir, opts.LockFile, opts.StrictSHA256, opts.ExtractNorm, opts.CoreBlocks, opts.CoreUpstream, opts.NativeUpstream)
	if err != nil {
		return nil, err
	}

	var buildInputs map[string]string
	if opts.StrictSHA256 && opts.ExtractNorm {
		buildInputs, err = buildInputBindingsInventory(opts.InputsDir, dataDir, opts.LockFile, opts.CoreBlocks, opts.CoreUpstream, opts.NativeUpstream)
		if err != nil {
			return nil, err
		}
	}

	// Copy company registries into outDir for downstream parity.
	companyReg := filepath.Join(opts.OutDir, "geoip_RU_company_asns.txt")
	companyPol := filepath.Join(opts.OutDir, "geoip_RU_company_asn_policy.tsv")
	if err := copyFile(filepath.Join(dataDir, "geoip_RU_company_asns.tsv"), companyReg); err != nil {
		return nil, err
	}
	if err := copyFile(filepath.Join(dataDir, "geoip_RU_company_asn_policy.tsv"), companyPol); err != nil {
		return nil, err
	}

	// 1. RIR inventories
	rirPaths := make(map[string]string, len(rirNames))
	for _, r := range rirNames {
		rirPaths[r] = filepath.Join(opts.InputsDir, rirFileNames[r])
	}
	ruASNsOut := filepath.Join(opts.OutDir, "geoip_RU_registered_asns.txt")
	byKzASNsOut := filepath.Join(opts.OutDir, "geoip_BY_KZ_registered_asns.txt")
	ruRIRPrefixOut := filepath.Join(opts.OutDir, "geoip_RU_rir_registered_prefixes.txt")
	ruRIRStatsOut := filepath.Join(opts.OutDir, "geoip_RU_rir_stats.txt")
	rukzbyOut := filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_rir_registered_prefixes.tsv")
	rukzbyStatsOut := filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_rir_stats.txt")

	_, _, ruRIRSpace, err := BuildRIRInventories(
		rirPaths, asOfDate,
		ruASNsOut, byKzASNsOut, ruRIRPrefixOut, ruRIRStatsOut,
		rukzbyOut, rukzbyStatsOut,
	)
	if err != nil {
		return nil, err
	}

	// 2. IANA special registries
	ianaPrivOut := filepath.Join(opts.OutDir, "geoip_RU_iana_non_global_prefixes.txt")
	ianaPubOut := filepath.Join(opts.OutDir, "geoip_RU_iana_global_exceptions.txt")
	ianaPrivSpace, ianaPubSpace, err := BuildIANASpecialPrefixes(
		filepath.Join(opts.InputsDir, "iana-ipv4-special-registry.csv"),
		filepath.Join(opts.InputsDir, "iana-ipv6-special-registry.csv"),
		ianaPrivOut, ianaPubOut,
	)
	if err != nil {
		return nil, err
	}

	// 3. Build immutable BGP index inside outDir/loo-bgp-index (single pass!)
	indexDir := filepath.Join(opts.OutDir, "loo-bgp-index")
	if opts.StrictSHA256 || opts.BuildIndex || !fileExists(filepath.Join(indexDir, "index-manifest.json")) {
		if err := os.RemoveAll(indexDir); err != nil {
			return nil, err
		}
		risV4 := filepath.Join(opts.InputsDir, "ris", "riswhoisdump.IPv4.gz")
		risV6 := filepath.Join(opts.InputsDir, "ris", "riswhoisdump.IPv6.gz")
		if !fileExists(risV4) {
			risV4 = ""
		}
		if !fileExists(risV6) {
			risV6 = ""
		}
		_, err = bgpindex.Build(bgpindex.Config{
			IPverseArchive:      filepath.Join(opts.InputsDir, "as-ip-blocks.tar.gz"),
			RISIPv4:             risV4,
			RISIPv6:             risV6,
			RIRRUASNs:           ruASNsOut,
			RIRBYKZASNs:         byKzASNsOut,
			CompanyASNs:         companyReg,
			TargetASNs:          filepath.Join(dataDir, "v42-verified-service-overlay.tsv"),
			GlobalASNs:          filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"),
			OutDir:              indexDir,
			MinPeers:            5,
			MinRISIPv6PrefixLen: 12,
		})
		if err != nil {
			return nil, errIntegrity("bgp index build failed: %v", err)
		}
	}

	// 4. ASN extraction & corporate prefix classes from the immutable index
	ruPrefixOut := filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_asn_bgp_prefixes.txt")
	globalOut := filepath.Join(opts.OutDir, "geoip_RU_global_bgp_prefixes.txt")
	asnManifestOut := filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_asn_manifest.txt")
	compManifestOut := filepath.Join(opts.OutDir, "geoip_RU_company_asn_manifest.tsv")
	asnStatsOut := filepath.Join(opts.OutDir, "geoip_RU_BY_KZ_asn_stats.txt")
	compOut := filepath.Join(opts.OutDir, "geoip_RU_company_asn_bgp_prefixes.txt")
	coreOut := filepath.Join(opts.OutDir, "geoip_RU_company_asn_core_bgp_prefixes.txt")
	sharedOut := filepath.Join(opts.OutDir, "geoip_RU_shared_infrastructure_bgp_prefixes.txt")
	regionalOut := filepath.Join(opts.OutDir, "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt")

	asnRes, err := RunASNExtractionFromIndex(
		indexDir,
		ruASNsOut, byKzASNsOut, companyReg, companyPol,
		filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"),
		filepath.Join(dataDir, "v41-static-overrides.tsv"),
		ruPrefixOut, globalOut, asnManifestOut, compManifestOut, asnStatsOut,
		compOut, coreOut, sharedOut, regionalOut,
		asOfDate, 25, 10, 25, 5, 10000,
	)
	if err != nil {
		return nil, err
	}

	// 5. Blocked sources
	approvedOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_exclusions.txt")
	exactOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt")
	resolvedOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ipresolve_resolver_only.txt")
	reviewOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_review_candidates.tsv")
	blockedStatsOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_stats.txt")
	blockedSumOut := filepath.Join(opts.OutDir, "geoip_RU_blocked_ip_checksums.sha256sum")

	histIP := filepath.Join(opts.InputsDir, "geoip_RU_v38_pinned_antifilter-ip.lst")
	histRes := filepath.Join(opts.InputsDir, "geoip_RU_v38_pinned_antifilter-ipresolve.lst")
	histSub := filepath.Join(opts.InputsDir, "geoip_RU_v38_pinned_antifilter-subnet.lst")
	if opts.CoreBlocks || !fileExists(histIP) || !fileExists(histRes) || !fileExists(histSub) {
		histIP, histRes, histSub = "", "", ""
	}
	confirmedPath := filepath.Join(dataDir, "v41-reviewed-rkn-ip-records.tsv")
	if !fileExists(confirmedPath) {
		if opts.StrictSHA256 {
			return nil, errIntegrity("missing reviewed direct IP registry: %s", confirmedPath)
		}
		confirmedPath = ""
	}

	blockedRes, err := PrepareBlockedSources(BlockedConfig{
		CoreOnly:               opts.CoreBlocks,
		IPListPath:             filepath.Join(opts.InputsDir, "antifilter-ip.lst"),
		ConfirmedIPRecordsPath: confirmedPath,
		IPResolvePath:          filepath.Join(opts.InputsDir, "antifilter-ipresolve.lst"),
		BaselinePath:           filepath.Join(opts.InputsDir, "geoip_RU_v38_approved_blocked_baseline.txt"),
		HistoricalIPListPath:   histIP,
		HistoricalIPResPath:    histRes,
		HistoricalSubnetPath:   histSub,
		SubnetPath:             filepath.Join(opts.InputsDir, "antifilter-subnet.lst"),
		CommunityPath:          filepath.Join(opts.InputsDir, "antifilter-community.lst"),
		RefilterPath:           filepath.Join(opts.InputsDir, "refilter-ipsum.lst"),
		ApprovedOut:            approvedOut,
		ExactApprovedOut:       exactOut,
		ResolvedApprovedOut:    resolvedOut,
		ReviewOut:              reviewOut,
		StatsOut:               blockedStatsOut,
		ChecksumsOut:           blockedSumOut,
	})
	if err != nil {
		return nil, err
	}

	// 6. Optional normalized extraction (for downstream parity)
	if opts.ExtractNorm {
		normOut := filepath.Join(opts.OutDir, "normalized")
		if err := os.RemoveAll(normOut); err != nil {
			return nil, err
		}
		if opts.CoreUpstream || opts.NativeUpstream {
			if err := stageCoreNormalizedRaw(opts.InputsDir, opts.OutDir); err != nil {
				return nil, err
			}
			if err := bgpindex.ExtractCoreNormalized(filepath.Join(opts.OutDir, CoreNormalizedRawDir), normOut); err != nil {
				return nil, fmt.Errorf("extract Core normalized: %w", err)
			}
		} else {
			// Stage loyalsoldier-private.dat alongside generated IANA files if needed
			if filepath.Clean(opts.InputsDir) != filepath.Clean(opts.OutDir) {
				if err := copyFile(filepath.Join(opts.InputsDir, "loyalsoldier-private.dat"), filepath.Join(opts.OutDir, "loyalsoldier-private.dat")); err != nil {
					return nil, err
				}
				for _, optName := range []string{"v2fly-geoip.dat", "loyalsoldier-ru.dat", "loyalsoldier-by.dat", "hydra-geoip.dat", "w1zardz-ru-ipv4.txt", "antifilter-ipsum.lst"} {
					if opts.CoreBlocks && blockAdvisoryInput(optName) {
						continue
					}
					src := filepath.Join(opts.InputsDir, optName)
					if fileExists(src) {
						if err := copyFile(src, filepath.Join(opts.OutDir, optName)); err != nil {
							return nil, err
						}
					}
				}
			}
			if err := bgpindex.ExtractNormalized(opts.OutDir, normOut, "v42"); err != nil {
				return nil, fmt.Errorf("extract normalized: %w", err)
			}
		}
	}

	// 7. Build replay-digests.json (strictly LF, filepath.ToSlash)
	sets := make(map[string]DigestEntry)
	addDigest := func(key, path string, sp ipset.Space) error {
		rel, _ := filepath.Rel(opts.OutDir, path)
		entry, e := spaceDigestEntry(rel, path, sp)
		if e != nil {
			return e
		}
		sets[key] = entry
		return nil
	}
	for _, item := range []struct {
		key, path string
		sp        ipset.Space
	}{
		{"rir_ru", ruRIRPrefixOut, ruRIRSpace},
		{"iana_non_global", ianaPrivOut, ianaPrivSpace},
		{"iana_global_exceptions", ianaPubOut, ianaPubSpace},
		{"selected_asn_bgp", ruPrefixOut, asnRes.SelectedSpace},
		{"global_bgp", globalOut, asnRes.GlobalSpace},
		{"company_asn", compOut, asnRes.CompanySpace},
		{"core_company", coreOut, asnRes.CoreSpace},
		{"shared_infra", sharedOut, asnRes.SharedSpace},
		{"regional_origin", regionalOut, asnRes.RegionalSpace},
		{"blocked_approved", approvedOut, blockedRes.ApprovedSpace},
		{"blocked_exact_hard", exactOut, blockedRes.ExactSpace},
		{"blocked_resolved_advisory", resolvedOut, blockedRes.ResolvedSpace},
	} {
		if err := addDigest(item.key, item.path, item.sp); err != nil {
			return nil, err
		}
	}

	indexHashes := make(map[string]string)
	if entries, err := os.ReadDir(indexDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.Type().IsRegular() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			h, _, herr := SHA256File(filepath.Join(indexDir, name))
			if herr != nil {
				return nil, herr
			}
			indexHashes[filepath.ToSlash(filepath.Join("loo-bgp-index", name))] = h
		}
	}

	manifest := &DigestsManifest{
		Schema:         "v42-replay-digests-v1",
		AsOf:           asOf,
		StrictSHA256:   opts.StrictSHA256,
		CoreBlocks:     opts.CoreBlocks,
		CoreUpstream:   opts.CoreUpstream,
		NativeUpstream: opts.NativeUpstream,
		VerifiedInputs: verifiedCount,
		Sets:           sets,
		BGPIndexFiles:  indexHashes,
	}
	if opts.StrictSHA256 && opts.ExtractNorm {
		manifest.BuildInputs = buildInputs
		manifest.BuildFiles, err = buildReplayFilesInventory(opts.OutDir, buildInputs, opts.CoreUpstream || opts.NativeUpstream)
		if err != nil {
			return nil, err
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if err := writeFileLF(filepath.Join(opts.OutDir, "replay-digests.json"), raw); err != nil {
		return nil, err
	}
	return manifest, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// WriteSHA256Sidecar writes `<64-hex>  <filename>\n` (strictly LF) for target in outDir.
func WriteSHA256Sidecar(outDir, filename string) error {
	target := filepath.Join(outDir, filename)
	sum, _, err := SHA256File(target)
	if err != nil {
		return err
	}
	return writeFileLF(target+".sha256sum", []byte(fmt.Sprintf("%s  %s\n", sum, filename)))
}

// EmitProductionAliases copies/writes the legacy sidecar filenames expected by
// validate_v41_base_artifacts.py from a completed replay output directory into outDir.
func EmitProductionAliases(replayDir, inputsDir, outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	pairs := [][2]string{
		{"geoip_RU_blocked_ip_review_candidates.tsv", "geoip_RU_blocked_review_candidates.tsv"},
		{"geoip_RU_blocked_ip_stats.txt", "geoip_RU_blocked_source_stats.txt"},
		{"geoip_RU_blocked_ip_checksums.sha256sum", "geoip_RU_blocked_sources.sha256"},
	}
	for _, p := range pairs {
		src := filepath.Join(replayDir, p[0])
		if fileExists(src) {
			if err := copyFile(src, filepath.Join(outDir, p[1])); err != nil {
				return err
			}
		}
	}
	// Copy core replay artifacts if outDir != replayDir.
	if filepath.Clean(replayDir) != filepath.Clean(outDir) {
		for _, name := range []string{
			"geoip_RU_registered_asns.txt",
			"geoip_BY_KZ_registered_asns.txt",
			"geoip_RU_company_asns.txt",
			"geoip_RU_company_asn_policy.tsv",
			"geoip_RU_rir_registered_prefixes.txt",
			"geoip_RU_rir_stats.txt",
			"geoip_RU_BY_KZ_rir_registered_prefixes.tsv",
			"geoip_RU_BY_KZ_rir_stats.txt",
			"geoip_RU_iana_non_global_prefixes.txt",
			"geoip_RU_iana_global_exceptions.txt",
			"geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
			"geoip_RU_global_bgp_prefixes.txt",
			"geoip_RU_BY_KZ_asn_manifest.txt",
			"geoip_RU_company_asn_manifest.tsv",
			"geoip_RU_BY_KZ_asn_stats.txt",
			"geoip_RU_company_asn_bgp_prefixes.txt",
			"geoip_RU_company_asn_core_bgp_prefixes.txt",
			"geoip_RU_shared_infrastructure_bgp_prefixes.txt",
			"geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt",
			"geoip_RU_blocked_ip_exclusions.txt",
			"geoip_RU_blocked_ip_exact_and_legacy_hard.txt",
			"geoip_RU_blocked_ipresolve_resolver_only.txt",
		} {
			src := filepath.Join(replayDir, name)
			if fileExists(src) {
				if err := copyFile(src, filepath.Join(outDir, name)); err != nil {
					return err
				}
			}
		}
	}
	// Write checksum sidecars required by validate_v41_base_artifacts.py and geoip-v41.yml.
	for _, name := range []string{"geoip_RU_blocked_ip_exclusions.txt"} {
		if fileExists(filepath.Join(outDir, name)) {
			if err := WriteSHA256Sidecar(outDir, name); err != nil {
				return err
			}
		}
	}
	compReg := filepath.Join(outDir, "geoip_RU_company_asns.txt")
	compPol := filepath.Join(outDir, "geoip_RU_company_asn_policy.tsv")
	if fileExists(compReg) && fileExists(compPol) {
		h1, _, err := SHA256File(compReg)
		if err != nil {
			return err
		}
		h2, _, err := SHA256File(compPol)
		if err != nil {
			return err
		}
		body := fmt.Sprintf("%s  geoip_RU_company_asns.txt\n%s  geoip_RU_company_asn_policy.tsv\n", h1, h2)
		if err := writeFileLF(filepath.Join(outDir, "geoip_RU_company_asn_registry.sha256sum"), []byte(body)); err != nil {
			return err
		}
	}
	if inputsDir != "" && fileExists(filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv")) {
		provDst := filepath.Join(outDir, "geoip_RU_input_provenance.tsv")
		if err := copyFile(filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv"), provDst); err != nil {
			return err
		}
		if err := WriteSHA256Sidecar(outDir, "geoip_RU_input_provenance.tsv"); err != nil {
			return err
		}
	}
	return nil
}
