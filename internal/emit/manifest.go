package emit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

// ClientArtifactFiles is the exact sorted 14-file client byte-parity contract.
var ClientArtifactFiles = []string{
	"geoip_PRIVATE.srs",
	"geoip_PRIVATE.srs.sha256sum",
	"geoip_RU.dat",
	"geoip_RU.dat.sha256sum",
	"geoip_RU.mrs",
	"geoip_RU.mrs.sha256sum",
	"geoip_RU.srs",
	"geoip_RU.srs.sha256sum",
	"geoip_RU.txt",
	"geoip_RU.txt.sha256sum",
	"geoip_RU_v4.txt",
	"geoip_RU_v4.txt.sha256sum",
	"geoip_RU_v6.txt",
	"geoip_RU_v6.txt.sha256sum",
}

// EmitOptions configures deterministic emission of client artifacts and manifests.
type EmitOptions struct {
	OutDir               string
	SingBoxPath          string
	MihomoPath           string
	ExpectedMihomoSHA256 string
	SkipMRS              bool
	SizeMetricsPath      string
}

// StageManifestEntry records canonical counts and BinaryDigest for one policy stage.
type StageManifestEntry struct {
	IPv4Addresses  string `json:"ipv4_addresses"`
	IPv6Addresses  string `json:"ipv6_addresses"`
	IPv4CIDRs      int    `json:"ipv4_cidrs"`
	IPv6CIDRs      int    `json:"ipv6_cidrs"`
	IntervalSHA256 string `json:"interval_sha256"`
}

// BuildManifest is the deterministic LF JSON manifest emitted as build-manifest.json
// (zero floating timestamps, sorted keys, forward-slash relative names).
type BuildManifest struct {
	Schema          string                        `json:"schema"`
	Profile         string                        `json:"profile"`
	AsOf            string                        `json:"as_of"`
	SnapshotSHA256  string                        `json:"snapshot_sha256"`
	ArtifactsSHA256 string                        `json:"artifacts_sha256"`
	Artifacts       map[string]ArtifactDigest     `json:"artifacts"`
	Stages          map[string]StageManifestEntry `json:"stages"`
	SelfChecks      policy.BuildSelfChecks        `json:"self_checks"`
}

// EmitAll emits all 10 client artifacts (or 8 when SkipMRS is set for unit tests),
// artifacts.sha256 (strictly sorted LF), and build-manifest.json (strictly LF, no timestamps).
func EmitAll(res *policy.BuildResult, opts EmitOptions) (*BuildManifest, error) {
	if opts.OutDir == "" {
		return nil, fmt.Errorf("out-dir is required")
	}
	if err := os.MkdirAll(opts.OutDir, 0755); err != nil {
		return nil, err
	}
	if err := RejectPrivateMRS(opts.OutDir); err != nil {
		return nil, err
	}

	artifacts := make(map[string]ArtifactDigest, len(ClientArtifactFiles))
	datD, datSumD, err := WriteDAT(opts.OutDir, res.PRIVATE, res.RU)
	if err != nil {
		return nil, err
	}
	artifacts[datD.Name] = datD
	artifacts[datSumD.Name] = datSumD

	ruTxtD, ruTxtSumD, err := WriteRUPlaintextCIDRs(opts.OutDir, res.RU)
	if err != nil {
		return nil, err
	}
	artifacts[ruTxtD.Name] = ruTxtD
	artifacts[ruTxtSumD.Name] = ruTxtSumD

	ruSrsD, ruSrsSumD, err := WriteSRS(opts.OutDir, "geoip_RU.srs", res.RU, opts.SingBoxPath)
	if err != nil {
		return nil, err
	}
	artifacts[ruSrsD.Name] = ruSrsD
	artifacts[ruSrsSumD.Name] = ruSrsSumD

	privSrsD, privSrsSumD, err := WriteSRS(opts.OutDir, "geoip_PRIVATE.srs", res.PRIVATE, opts.SingBoxPath)
	if err != nil {
		return nil, err
	}
	artifacts[privSrsD.Name] = privSrsD
	artifacts[privSrsSumD.Name] = privSrsSumD

	var mrsBytes, mrsSumBytes int
	if !opts.SkipMRS {
		mrsD, mrsSumD, err := WriteMRS(opts.OutDir, res.RU, opts.MihomoPath, opts.ExpectedMihomoSHA256)
		if err != nil {
			return nil, err
		}
		artifacts[mrsD.Name] = mrsD
		artifacts[mrsSumD.Name] = mrsSumD
		mrsBytes = mrsD.Bytes
		mrsSumBytes = mrsSumD.Bytes
	}

	splitCIDRs, err := WriteRUSplitPlaintextCIDRs(opts.OutDir, res.RU)
	if err != nil {
		return nil, err
	}
	for _, digest := range splitCIDRs {
		artifacts[digest.Name] = digest
	}

	// Build sorted artifacts.sha256 (strictly LF, `<64-hex>  <filename>\n`).
	names := make([]string, 0, len(artifacts))
	for name := range artifacts {
		names = append(names, filepath.ToSlash(name))
	}
	sort.Strings(names)
	var shaBuf strings.Builder
	for _, name := range names {
		fmt.Fprintf(&shaBuf, "%s  %s\n", artifacts[name].SHA256, name)
	}
	shaContent := []byte(shaBuf.String())
	if err := writeAtomicLF(filepath.Join(opts.OutDir, "artifacts.sha256"), shaContent); err != nil {
		return nil, err
	}

	// Build deterministic 13-stage summary map.
	stages := make(map[string]StageManifestEntry, len(res.Stages))
	for _, sname := range policy.StageNames() {
		sp := res.Stages[sname]
		sum := res.StageSummaries[sname]
		stages[sname] = StageManifestEntry{
			IPv4Addresses:  sum.IPv4,
			IPv6Addresses:  sum.IPv6,
			IPv4CIDRs:      len(sp.V4.ToCIDRs()),
			IPv6CIDRs:      len(sp.V6.ToCIDRs()),
			IntervalSHA256: sum.SHA256,
		}
	}

	manifest := &BuildManifest{
		Schema:          "v42-build-manifest-v1",
		Profile:         res.Profile,
		AsOf:            res.AsOf,
		SnapshotSHA256:  res.SnapshotSHA256,
		ArtifactsSHA256: sha256Hex(shaContent),
		Artifacts:       artifacts,
		Stages:          stages,
		SelfChecks:      res.SelfChecks,
	}
	manBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manBytes = append(manBytes, '\n')
	if err := writeAtomicLF(filepath.Join(opts.OutDir, "build-manifest.json"), manBytes); err != nil {
		return nil, err
	}

	if opts.SizeMetricsPath != "" {
		ruCat := map[string]any{
			"srs_bytes":      ruSrsD.Bytes,
			"ipv4_cidrs":     len(res.RU.V4.ToCIDRs()),
			"ipv6_cidrs":     len(res.RU.V6.ToCIDRs()),
			"ipv4_addresses": res.RU.V4.Count(),
			"ipv6_addresses": res.RU.V6.Count(),
		}
		if !opts.SkipMRS {
			ruCat["mrs_bytes"] = mrsBytes
			ruCat["mrs_sha256sum_bytes"] = mrsSumBytes
		}
		sizeDoc := map[string]any{
			"dat_bytes": datD.Bytes,
			"categories": map[string]any{
				"RU": ruCat,
				"PRIVATE": map[string]any{
					"srs_bytes":      privSrsD.Bytes,
					"ipv4_cidrs":     len(res.PRIVATE.V4.ToCIDRs()),
					"ipv6_cidrs":     len(res.PRIVATE.V6.ToCIDRs()),
					"ipv4_addresses": res.PRIVATE.V4.Count(),
					"ipv6_addresses": res.PRIVATE.V6.Count(),
				},
			},
			"note": "Files contain both families; bytes cannot be attributed independently without separate encodings.",
		}
		szBytes, err := json.MarshalIndent(sizeDoc, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeAtomicLF(opts.SizeMetricsPath, append(szBytes, '\n')); err != nil {
			return nil, err
		}
	}
	return manifest, nil
}
