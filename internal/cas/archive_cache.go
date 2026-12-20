package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	ArchiveCap      = int64(128) << 20
	UpstreamArchive = "v41-upstream-inputs.tar.gz"
	BlockArchive    = "v41-block-inputs.tar.gz"
	RegistryArchive = "v41-registry-inputs.tar.gz"
)

// RestoreArchivesOptions configures predecessor archive acquisition and unpacking.
type RestoreArchivesOptions struct {
	StoreDir                string
	UseCAS                  bool
	Reduced                 bool
	PreviousCoreBlocks      bool
	CandidateCoreBlocks     bool
	PreviousCoreUpstream    bool
	CandidateCoreUpstream   bool
	PreviousNativeUpstream  bool
	CandidateNativeUpstream bool
	PreviousCatalogPath     string
	CatalogPath             string
	BaseURL                 string
	ManifestPath            string
	OutputDir               string
	PreviousProvenance      string
	CandidateProvenance     string
	CandidateUpstream       string
	CandidateBlock          string
	CandidateRegistry       string
	Transport               Transport
	Stdout                  io.Writer
}

func copyVerifiedFile(src, dst string, wantSize int64, wantSHA string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("invalid cache file type")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, wantSize+1))
	if cerr != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return cerr
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	if n != wantSize || hex.EncodeToString(h.Sum(nil)) != wantSHA {
		_ = os.Remove(dst)
		return errors.New("SHA-256 or size mismatch")
	}
	return nil
}

// AcquireArchive verifies an immutable archive from local store, optional public CAS, or pinned source URL.
// A corrupt local cache object fails closed immediately without network fallback.
func AcquireArchive(name string, spec replay.ReleaseAsset, rawURL, dest, storeDir string, useCAS bool, tr Transport, stdout io.Writer) error {
	if stdout == nil {
		stdout = io.Discard
	}
	if spec.Bytes <= 0 || spec.Bytes > ArchiveCap || !HashRe.MatchString(spec.SHA256) {
		return errors.New("invalid previous archive identity")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".archive-acquire-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	verified := filepath.Join(stage, "verified")
	var objPath string
	if storeDir != "" {
		objPath = filepath.Join(storeDir, spec.SHA256)
	}
	hitLocal := false
	if objPath != "" {
		err = copyVerifiedFile(objPath, verified, spec.Bytes, spec.SHA256)
		if err == nil {
			hitLocal = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("invalid immutable archive cache object for %s: %w", name, err)
		}
	}
	if !hitLocal {
		payload := filepath.Join(stage, "download")
		gotCAS := false
		if useCAS {
			found, cerr := tr.PublicFetch(PublicBase+"/"+Tag+"/"+ObjectName(spec), payload, spec.Bytes, true)
			if cerr != nil {
				fmt.Fprintf(stdout, "CAS archive UNAVAILABLE_OR_INVALID: %s; using pinned snapshot\n", name)
			} else if !found {
				fmt.Fprintf(stdout, "CAS archive MISS: %s\n", name)
			} else if verr := copyVerifiedFile(payload, verified, spec.Bytes, spec.SHA256); verr != nil {
				_ = os.Remove(verified)
				fmt.Fprintf(stdout, "CAS archive UNAVAILABLE_OR_INVALID: %s; using pinned snapshot\n", name)
			} else {
				gotCAS = true
				fmt.Fprintf(stdout, "CAS archive HIT: %s\n", name)
			}
		}
		if !gotCAS {
			_ = os.Remove(payload)
			if derr := tr.DirectFetch(rawURL, payload, spec.Bytes); derr != nil {
				return derr
			}
			if verr := copyVerifiedFile(payload, verified, spec.Bytes, spec.SHA256); verr != nil {
				return fmt.Errorf("invalid immutable archive cache object for %s: %w", name, verr)
			}
		}
		if objPath != "" {
			storeStage, serr := os.MkdirTemp(storeDir, ".blob-*")
			if serr != nil {
				return serr
			}
			blob := filepath.Join(storeStage, "blob")
			if cerr := copyVerifiedFile(verified, blob, spec.Bytes, spec.SHA256); cerr != nil {
				_ = os.RemoveAll(storeStage)
				return fmt.Errorf("invalid immutable archive cache object for %s: %w", name, cerr)
			}
			if lerr := os.Link(blob, objPath); lerr != nil {
				if errors.Is(lerr, os.ErrExist) {
					if verr := copyVerifiedFile(objPath, filepath.Join(stage, "concurrent"), spec.Bytes, spec.SHA256); verr != nil {
						_ = os.RemoveAll(storeStage)
						return fmt.Errorf("invalid immutable archive cache object for %s: %w", name, verr)
					}
				} else {
					_ = os.RemoveAll(storeStage)
					return lerr
				}
			}
			_ = os.RemoveAll(storeStage)
		}
	}
	if _, lerr := os.Lstat(dest); lerr == nil {
		_ = os.Remove(dest)
	}
	return os.Rename(verified, dest)
}

// RestoreSnapshotArchives fetches and unpacks predecessor/candidate bundles concurrently (max 4 workers).
func RestoreSnapshotArchives(opts RestoreArchivesOptions) error {
	if (opts.PreviousNativeUpstream && (opts.PreviousCoreUpstream || !opts.Reduced || !opts.PreviousCoreBlocks)) ||
		(opts.CandidateNativeUpstream && (opts.CandidateCoreUpstream || !opts.Reduced || !opts.CandidateCoreBlocks)) ||
		(opts.PreviousCoreUpstream && (!opts.Reduced || !opts.PreviousCoreBlocks || opts.PreviousCatalogPath == "")) ||
		(opts.CandidateCoreUpstream && (!opts.Reduced || !opts.CandidateCoreBlocks)) {
		return fmt.Errorf("Core upstream restore requires Core blocks, reduced archives and the predecessor catalog")
	}
	tr := opts.Transport
	if tr == nil {
		tr = NewDefaultTransport()
	}
	manRaw, err := os.ReadFile(opts.ManifestPath)
	if err != nil {
		return err
	}
	var man struct {
		Assets map[string]replay.ReleaseAsset `json:"assets"`
	}
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return err
	}
	names := []string{UpstreamArchive, BlockArchive}
	if opts.Reduced {
		names = []string{UpstreamArchive, BlockArchive, RegistryArchive, replay.IPverseArchiveName, replay.RISInputsName}
	}
	if opts.StoreDir != "" {
		if err := os.MkdirAll(opts.StoreDir, 0o700); err != nil {
			return err
		}
		info, serr := os.Lstat(opts.StoreDir)
		if serr != nil || !info.IsDir() {
			return errors.New("invalid immutable archive cache directory")
		}
	}
	if err := os.MkdirAll(opts.OutputDir, 0o755); err != nil {
		return err
	}
	if !opts.PreviousCoreBlocks || !opts.CandidateCoreBlocks || !opts.PreviousNativeUpstream || !opts.CandidateNativeUpstream {
		return errors.New("native Core archive restoration requires Core block and native upstream profiles")
	}
	paths := make(map[string]string, len(names))
	for _, n := range names {
		paths[n] = filepath.Join(opts.OutputDir, n)
	}

	// Fetch phase (bounded concurrency = 4)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for _, name := range names {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			spec, ok := man.Assets[n]
			if !ok {
				mu.Lock()
				if firstErr == nil {
					label := "mandatory source archive"
					if n == UpstreamArchive {
						label = "upstream archive"
					}
					firstErr = fmt.Errorf("previous %s does not match release manifest: %s (missing asset)", label, n)
				}
				mu.Unlock()
				return
			}
			if aerr := AcquireArchive(n, spec, opts.BaseURL+"/"+n, paths[n], opts.StoreDir, opts.UseCAS, tr, opts.Stdout); aerr != nil {
				mu.Lock()
				if firstErr == nil {
					label := "mandatory source archive"
					if n == UpstreamArchive {
						label = "upstream archive"
					}
					firstErr = fmt.Errorf("previous %s does not match release manifest: %s (%v)", label, n, aerr)
				}
				mu.Unlock()
			}
		}(name)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}

	// Restore phase (bounded concurrency = 4)
	type restoreJob struct {
		scope      replay.BundleScope
		side       string
		provenance string
		archive    string
	}
	jobs := []restoreJob{
		{replay.BundleScopeNativeUpstream, "previous", opts.PreviousProvenance, paths[UpstreamArchive]},
		{replay.BundleScopeNativeUpstream, "candidate", opts.CandidateProvenance, opts.CandidateUpstream},
		{replay.BundleScopeCoreBlock, "previous", opts.PreviousProvenance, paths[BlockArchive]},
		{replay.BundleScopeCoreBlock, "candidate", opts.CandidateProvenance, opts.CandidateBlock},
	}
	if opts.Reduced {
		jobs = append(jobs,
			restoreJob{replay.BundleScopeRegistry, "previous", opts.PreviousProvenance, paths[RegistryArchive]},
			restoreJob{replay.BundleScopeRegistry, "candidate", opts.CandidateProvenance, opts.CandidateRegistry},
		)
	}
	for _, job := range jobs {
		wg.Add(1)
		go func(j restoreJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			scopeDir := string(j.scope)
			switch j.scope {
			case replay.BundleScopeCoreBlock:
				scopeDir = "block"
			case replay.BundleScopeNativeUpstream:
				scopeDir = "upstream"
			}
			outSub := filepath.Join(opts.OutputDir, j.side+"-"+scopeDir)
			_, rerr := replay.RestoreBundle(j.provenance, j.archive, outSub, j.scope, "")
			if rerr != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("restore %s %s bundle: %w", j.side, j.scope, rerr)
				}
				mu.Unlock()
			}
		}(job)
	}
	wg.Wait()
	return firstErr
}
