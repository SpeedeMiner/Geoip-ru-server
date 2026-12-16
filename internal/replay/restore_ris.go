package replay

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const risArchive = "v41-riswhois-inputs.tar.gz"
const risManifest = "riswhois-manifest.json"

// Allow both maximum-size compressed dumps, the manifest and TAR overhead.
const risBundleMaxExpanded = 2*RISMaxBytes + (1 << 20)

// RestoreRIS verifies a locally pinned release bundle before exposing offline inputs.
func RestoreRIS(bundle, wantSHA, output string) error {
	return restoreRIS(bundle, wantSHA, output, nil, risBundleMaxExpanded)
}

// RestorePolicyRIS additionally binds the RIS source metadata to the build policy.
func RestorePolicyRIS(bundle, policy, output string) error {
	raw, err := os.ReadFile(policy)
	if err != nil {
		return err
	}
	var build, guard map[string]json.RawMessage
	var sha string
	if json.Unmarshal(raw, &build) != nil || json.Unmarshal(build["global_infrastructure_guard"], &guard) != nil ||
		json.Unmarshal(guard["ris_inputs_sha256"], &sha) != nil || len(guard["ris_sources"]) == 0 {
		return errIntegrity("missing RIS policy source metadata")
	}
	return restoreRIS(bundle, sha, output, guard["ris_sources"], risBundleMaxExpanded)
}

func restoreRIS(bundle, wantSHA, output string, wantSources json.RawMessage, maxExpanded int64) error {
	if !isValidSHA256Hex(wantSHA) || output == "" {
		return errSyntax("RIS bundle SHA-256 and output directory are required")
	}
	source, err := os.Open(bundle)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 512<<20 {
		return errIntegrity("invalid RIS bundle file")
	}
	stage, err := os.MkdirTemp(filepath.Dir(output), ".ris-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, risArchive)
	f, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(source, info.Size()+1))
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return err
	}
	digest, _, err := SHA256File(staged)
	if err != nil {
		return err
	}
	if n != info.Size() || digest != wantSHA {
		return errIntegrity("RIS bundle SHA-256 mismatch")
	}
	files, err := unpackRIS(staged, stage, wantSources, maxExpanded)
	if err != nil {
		return errIntegrity("invalid RIS bundle: %v", err)
	}
	if err := os.Mkdir(output, 0o700); err != nil {
		return err
	}
	for _, name := range append(files, risArchive) {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(output, name)); err != nil {
			return errors.Join(err, os.RemoveAll(output))
		}
	}
	return nil
}

func equalRISMetadata(left, right json.RawMessage) bool {
	var values [2]any
	for i, raw := range []json.RawMessage{left, right} {
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err := decoder.Decode(&values[i]); err != nil {
			return false
		}
	}
	return reflect.DeepEqual(values[0], values[1])
}

func unpackRIS(bundle, stage string, wantSources json.RawMessage, maxExpanded int64) ([]string, error) {
	source, err := os.Open(bundle)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	z, err := gzip.NewReader(source)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: maxExpanded + 1}
	tr := tar.NewReader(limited)
	limits := map[string]int64{risManifest: 65536, "riswhoisdump.IPv4.gz": 256 << 20, "riswhoisdump.IPv6.gz": 256 << 20}
	found := map[string]int64{}
	files := []string{}
	for {
		h, err := tr.Next()
		if limited.N == 0 {
			return nil, errors.New("RIS bundle expanded size exceeds limit")
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Size <= 0 ||
			h.Size > limits[h.Name] || found[h.Name] != 0 {
			return nil, fmt.Errorf("unexpected RIS archive member %q", h.Name)
		}
		f, err := os.OpenFile(filepath.Join(stage, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		n, err := io.Copy(f, tr)
		err = errors.Join(err, f.Close())
		if limited.N == 0 {
			return nil, errors.New("RIS bundle expanded size exceeds limit")
		}
		if err != nil {
			return nil, err
		}
		if n != h.Size {
			return nil, fmt.Errorf("wrong size for %s", h.Name)
		}
		found[h.Name] = n
		files = append(files, h.Name)
	}
	_, err = io.Copy(io.Discard, limited)
	if limited.N == 0 {
		return nil, errors.New("RIS bundle expanded size exceeds limit")
	}
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(stage, risManifest))
	if err != nil {
		return nil, err
	}
	var meta struct {
		Schema       int `json:"schema"`
		MinimumPeers int `json:"min_peers_seeing"`
		Sources      map[string]struct {
			Status string `json:"status"`
			URL    string `json:"url"`
			Bytes  int64  `json:"bytes"`
			SHA    string `json:"sha256"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	if meta.Schema != 1 || meta.MinimumPeers != 5 || len(meta.Sources) != 2 {
		return nil, fmt.Errorf("invalid RIS manifest schema")
	}
	if len(wantSources) != 0 {
		var manifest map[string]json.RawMessage
		if json.Unmarshal(raw, &manifest) != nil || !equalRISMetadata(manifest["sources"], wantSources) {
			return nil, errors.New("RIS source metadata differs from policy")
		}
	}
	for _, family := range []string{"4", "6"} {
		row := meta.Sources[family]
		name := "riswhoisdump.IPv" + family + ".gz"
		if row.URL != "https://www.ris.ripe.net/dumps/"+name {
			return nil, fmt.Errorf("invalid RIS URL for IPv%s", family)
		}
		if row.Status == "unknown" && found[name] == 0 {
			continue
		}
		if row.Status != "available" || found[name] == 0 || row.Bytes != found[name] || !isValidSHA256Hex(row.SHA) {
			return nil, fmt.Errorf("invalid RIS family binding for IPv%s", family)
		}
		digest, size, err := SHA256File(filepath.Join(stage, name))
		if err != nil || digest != row.SHA || size != row.Bytes {
			return nil, fmt.Errorf("RIS family bytes differ for IPv%s", family)
		}
	}
	return files, nil
}
