package replay

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const sourceProvenance = "geoip_RU_input_provenance.tsv"
const upstreamArchive = "as-ip-blocks.tar.gz"
const historicalResolver = "geoip_RU_v38_pinned_antifilter-ipresolve.lst"
const liveResolver = "antifilter-ipresolve.lst"
const resolverAliasSHA = "8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44"

var commitSHA = regexp.MustCompile("^[a-f0-9]{40}$")
var snapshotMembers = map[string][]string{
	"v41-registry-inputs.tar.gz": {
		"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest",
		"delegated-lacnic-latest", "delegated-ripencc-latest", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv",
	},
	"v41-upstream-inputs.tar.gz": {
		"hydra-geoip.dat", "loyalsoldier-by.dat", "loyalsoldier-private.dat", "loyalsoldier-ru.dat",
		"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum", "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt",
	},
	"v41-block-inputs.tar.gz": {
		"antifilter-ip.lst", liveResolver, "antifilter-subnet.lst", "antifilter-ipsum.lst",
		"antifilter-community.lst", "refilter-ipsum.lst", "geoip_RU_v38_approved_blocked_baseline.txt",
		"geoip_RU_v38_pinned_antifilter-ip.lst", historicalResolver, "geoip_RU_v38_pinned_antifilter-subnet.lst",
	},
}

var snapshotClientBinaries = []string{"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs"}

type snapshotReleaseAsset struct {
	Size int64  `json:"bytes"`
	SHA  string `json:"sha256"`
}

type snapshotInputAsset struct {
	Size   int64  `json:"size"`
	SHA    string `json:"sha256"`
	Status string `json:"status,omitempty"`
}

type SnapshotRestoreOptions struct {
	Inputs, Output, Manifest, ManifestSHA, Source string
	UpstreamCatalog                               string
}

// RestoreSnapshot verifies and restores a current v42 input fixture. The release
// SHA-256 binds archive contents without needing any archived executable code.
func RestoreSnapshot(opts SnapshotRestoreOptions) error {
	if opts.Inputs == "" || opts.Output == "" || opts.Manifest == "" ||
		!isValidSHA256Hex(opts.ManifestSHA) || !commitSHA.MatchString(opts.Source) {
		return errSyntax("inputs, output, manifest, pinned SHA-256 and source commit are required")
	}
	raw, err := readBounded(opts.Manifest, 16384)
	if err != nil {
		return err
	}
	if snapshotHash(raw) != opts.ManifestSHA {
		return errIntegrity("release manifest SHA-256 mismatch")
	}
	var release struct {
		Schema int                             `json:"schema"`
		Source string                          `json:"source_commit"`
		Assets map[string]snapshotReleaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &release); err != nil || release.Schema != 3 || release.Source != opts.Source {
		return errIntegrity("invalid v42 release manifest schema or source commit")
	}
	rootFiles := []string{sourceProvenance, upstreamArchive, risArchive}
	inputArchives := []string{"v41-registry-inputs.tar.gz", "v41-upstream-inputs.tar.gz", "v41-block-inputs.tar.gz"}
	expected := append(slices.Clone(rootFiles), inputArchives...)
	expected = append(expected, "geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt")
	for _, filename := range snapshotClientBinaries {
		expected = append(expected, filename, filename+".sha256sum")
		sidecar := filename + ".sha256sum"
		canonical := []byte(release.Assets[filename].SHA + "  " + filename + "\n")
		if release.Assets[sidecar] != (snapshotReleaseAsset{Size: int64(len(canonical)), SHA: snapshotHash(canonical)}) {
			return errIntegrity("invalid release sidecar %s", sidecar)
		}
	}
	if len(release.Assets) != len(expected) {
		return errIntegrity("invalid v42 release asset inventory")
	}
	for _, name := range expected {
		asset := release.Assets[name]
		if asset.Size <= 0 || asset.Size > 128<<20 || !isValidSHA256Hex(asset.SHA) {
			return errIntegrity("invalid release asset %s", name)
		}
	}
	stage, err := os.MkdirTemp(filepath.Dir(opts.Output), ".snapshot-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for _, name := range append(slices.Clone(rootFiles), inputArchives...) {
		in := filepath.Join(opts.Inputs, name)
		out := filepath.Join(stage, name)
		asset := release.Assets[name]
		if err := copyBounded(in, out, asset.Size, asset.SHA); err != nil {
			return errIntegrity("pinned snapshot asset %s: %v", name, err)
		}
	}
	provenance, err := readBounded(filepath.Join(stage, sourceProvenance), 1<<20)
	if err != nil {
		return err
	}
	blockScope := BundleScopeBlock
	upstreamScope := BundleScopeUpstream
	const policyName = "geoip_RU_v41_manifest.json"
	policyPath := filepath.Join(opts.Inputs, policyName)
	if _, err := os.Lstat(policyPath); !errors.Is(err, os.ErrNotExist) {
		spec := release.Assets[policyName]
		blockScope, err = BlockBundleScopeForPolicy(policyPath, ReleaseAsset{Bytes: spec.Size, SHA256: spec.SHA})
		if err != nil {
			return errIntegrity("snapshot block profile: %v", err)
		}
		upstreamScope, err = UpstreamBundleScopeForPolicy(policyPath, ReleaseAsset{Bytes: spec.Size, SHA256: spec.SHA})
		if err != nil {
			return errIntegrity("snapshot upstream profile: %v", err)
		}
		if upstreamScope == BundleScopeCoreUpstream {
			if _, _, err := ResolveBundleMembers(upstreamScope, opts.UpstreamCatalog); err != nil {
				return errIntegrity("snapshot Core source catalog: %v", err)
			}
			catalog, err := readFileBounded(opts.UpstreamCatalog, MaxProvenanceBytes)
			if err != nil {
				return errIntegrity("read historical Core catalog: %v", err)
			}
			if err := os.WriteFile(filepath.Join(stage, "v41-upstream-sources.json"), catalog, 0600); err != nil {
				return err
			}
		}
	}
	rows, alias, err := snapshotProvenance(provenance, blockScope, upstreamScope)
	if err != nil {
		return errIntegrity("%v", err)
	}
	ipverse := rows[upstreamArchive]
	if ipverse.SHA != release.Assets[upstreamArchive].SHA || ipverse.Size != release.Assets[upstreamArchive].Size ||
		ipverse.Size < 5000000 || ipverse.Size > 64<<20 {
		return errIntegrity("ipverse archive differs from provenance")
	}
	for _, name := range inputArchives {
		members := make(map[string]snapshotInputAsset)
		files := snapshotMemberNames(name, blockScope, upstreamScope)
		for _, file := range files {
			if alias && file == historicalResolver {
				continue
			}
			members[file] = rows[file]
		}
		if err := restoreInputBundle(filepath.Join(stage, name), stage, snapshotHash(provenance), members); err != nil {
			return errIntegrity("snapshot bundle %s: %v", name, err)
		}
		if err := os.Remove(filepath.Join(stage, name)); err != nil {
			return err
		}
	}
	if alias {
		if err := os.Link(filepath.Join(stage, liveResolver), filepath.Join(stage, historicalResolver)); err != nil {
			return err
		}
	}
	if err := RestoreRIS(filepath.Join(stage, risArchive), release.Assets[risArchive].SHA, filepath.Join(stage, "ris")); err != nil {
		return err
	}
	if err := os.Mkdir(opts.Output, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		return errors.Join(err, os.RemoveAll(opts.Output))
	}
	for _, entry := range entries {
		if err := os.Rename(filepath.Join(stage, entry.Name()), filepath.Join(opts.Output, entry.Name())); err != nil {
			return errors.Join(err, os.RemoveAll(opts.Output))
		}
	}
	return nil
}

func readBounded(path string, cap int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, cap+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > cap {
		return nil, fmt.Errorf("invalid size for %s", filepath.Base(path))
	}
	return raw, nil
}

func copyBounded(in, out string, size int64, want string) error {
	info, err := os.Lstat(in)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return fmt.Errorf("expected a regular file of %d bytes", size)
	}
	src, err := os.Open(in)
	if err != nil {
		return err
	}
	defer src.Close()
	return writeBounded(io.LimitReader(src, size+1), out, size, want)
}

func writeBounded(src io.Reader, out string, size int64, want string) error {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, src)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	digest, _, err := SHA256File(out)
	if err != nil {
		return err
	}
	if n != size || digest != want {
		return fmt.Errorf("file size or SHA-256 mismatch")
	}
	return nil
}

func snapshotMemberNames(archive string, blockScope, upstreamScope BundleScope) []string {
	if archive == "v41-block-inputs.tar.gz" && blockScope == BundleScopeCoreBlock {
		return []string{"antifilter-subnet.lst"}
	}
	if archive == "v41-upstream-inputs.tar.gz" {
		switch upstreamScope {
		case BundleScopeCoreUpstream:
			return coreUpstreamMembers()
		case BundleScopeNativeUpstream:
			return []string{"telegram-official-cidrs.txt"}
		}
	}
	return snapshotMembers[archive]
}

func snapshotProvenance(raw []byte, blockScope, upstreamScope BundleScope) (map[string]snapshotInputAsset, bool, error) {
	reader := csv.NewReader(strings.NewReader(string(raw)))
	reader.Comma, reader.FieldsPerRecord = '\t', 6
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}) {
		return nil, false, fmt.Errorf("invalid source provenance header")
	}
	allowed := map[string]bool{upstreamArchive: true}
	for archive := range snapshotMembers {
		for _, name := range snapshotMemberNames(archive, blockScope, upstreamScope) {
			allowed[name] = true
		}
	}
	result := make(map[string]snapshotInputAsset)
	alias := false
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		name := row[1]
		if !allowed[name] || result[name].Size != 0 {
			return nil, false, fmt.Errorf("unexpected or duplicate v42 input %q", name)
		}
		alias = alias || (name == historicalResolver && row[0] == "PINNED V38 RESOLVER SOURCE (alias)")
		u, err := url.Parse(row[2])
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(row[2], " \t\r\n") {
			return nil, false, fmt.Errorf("invalid provenance URL for %s", name)
		}
		switch {
		case row[5] == "downloaded":
			size, err := strconv.ParseInt(row[4], 10, 64)
			limit := int64(32 << 20)
			if name == upstreamArchive {
				limit = 64 << 20
			}
			if err != nil || size <= 0 || size > limit || !isValidSHA256Hex(row[3]) {
				return nil, false, fmt.Errorf("invalid downloaded input identity for %s", name)
			}
			result[name] = snapshotInputAsset{Size: size, SHA: row[3]}
		case row[5] == "unavailable" && slices.Contains([]string{liveResolver, "antifilter-community.lst", "refilter-ipsum.lst"}, name),
			row[5] == "diagnostic-unavailable" && name == "antifilter-ipsum.lst" &&
				row[0] == "ANTIFILTER IPSUM IPV4 /24 SUMMARY" && row[2] == "https://antifilter.download/list/ipsum.lst":
			if row[3] != "-" || row[4] != "0" {
				return nil, false, fmt.Errorf("invalid unavailable source identity for %s", name)
			}
			placeholder := []byte("# Optional source unavailable during this build: " + row[2] + "\n")
			spec := snapshotInputAsset{Size: int64(len(placeholder)), SHA: snapshotHash(placeholder)}
			if row[5] == "unavailable" {
				spec.Status = row[5]
			}
			result[name] = spec
		default:
			return nil, false, fmt.Errorf("invalid provenance status for %s", name)
		}
	}
	if len(result) != len(allowed) {
		return nil, false, fmt.Errorf("incomplete v42 source provenance")
	}
	if alias && (result[historicalResolver] != result[liveResolver] || result[liveResolver].SHA != resolverAliasSHA) {
		return nil, false, fmt.Errorf("unverified historical resolver alias")
	}
	return result, alias, nil
}

func restoreInputBundle(path, output, provenanceSHA string, wanted map[string]snapshotInputAsset) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	compressed := bufio.NewReader(f)
	z, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	defer z.Close()
	z.Multistream(false)
	tr := tar.NewReader(z)
	h, err := tr.Next()
	if err != nil || h.Name != "registry-inputs.json" || !canonicalBundleMember(h) || h.Size <= 0 || h.Size > 1<<16 {
		return fmt.Errorf("invalid input-bundle manifest")
	}
	raw, err := io.ReadAll(tr)
	if err != nil {
		return err
	}
	var manifest struct {
		Schema     int                           `json:"schema"`
		Provenance string                        `json:"provenance_sha256"`
		Files      map[string]snapshotInputAsset `json:"files"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil || manifest.Schema != 1 ||
		manifest.Provenance != provenanceSHA || len(manifest.Files) != len(wanted) {
		return fmt.Errorf("input bundle does not bind provenance")
	}
	seen := map[string]bool{}
	limit := int64(128 << 20)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		spec, ok := wanted[h.Name]
		if !ok || seen[h.Name] || !canonicalBundleMember(h) || spec.Size <= 0 ||
			h.Size != spec.Size || manifest.Files[h.Name] != spec || h.Size > limit {
			return fmt.Errorf("unexpected or mismatched archive member %q", h.Name)
		}
		limit -= h.Size
		seen[h.Name] = true
		if err := writeBounded(tr, filepath.Join(output, h.Name), spec.Size, spec.SHA); err != nil {
			return err
		}
	}
	if len(seen) != len(wanted) {
		return fmt.Errorf("missing archive inputs")
	}
	padding, err := io.ReadAll(io.LimitReader(z, 10241))
	if err != nil || len(padding) > 10240 || slices.ContainsFunc(padding, func(b byte) bool { return b != 0 }) {
		return fmt.Errorf("invalid input-bundle terminator")
	}
	if _, err := compressed.Peek(1); !errors.Is(err, io.EOF) {
		return fmt.Errorf("extra data after input gzip archive")
	}
	return nil
}

func canonicalBundleMember(h *tar.Header) bool {
	return (h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA) && h.Mode == 0o644 &&
		h.ModTime.Unix() == 0 && h.Uid == 0 && h.Gid == 0 && h.Uname == "" && h.Gname == "" &&
		len(h.PAXRecords) == 0
}

func snapshotHash(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
