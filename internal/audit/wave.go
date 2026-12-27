package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var snapshotIDs = []string{"52122407982.1"}
var cases = []string{"client-parity", "client-corruption", "golden-loo", "input-integrity", "missing-input", "input-corruption", "manifest-corruption", "srs-parity"}

type Fixture struct {
	Reference      string `json:"reference"`
	Candidate      string `json:"candidate"`
	Inputs         string `json:"inputs"`
	LOOReport      string `json:"loo_report"`
	Index          string `json:"index"`
	PolicyBaseline bool   `json:"policy_baseline,omitempty"`
}

type Options struct {
	Fixtures   map[string]Fixture
	GoldenRoot string
	Plan       [][]string
	Shard      int
	Workers    int
}

type Result struct {
	Case   string `json:"case"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type Timing struct {
	Case        string `json:"case"`
	Nanoseconds int64  `json:"nanoseconds"`
}

func ExpectedCases() []string {
	var result []string
	for _, snapshot := range snapshotIDs {
		for _, name := range cases {
			result = append(result, snapshot+"/"+name)
		}
	}
	return result
}

func ValidatePlan(plan [][]string) error {
	if len(plan) != 4 {
		return fmt.Errorf("expected four Wave 15A shards, got %d", len(plan))
	}
	remaining := map[string]bool{}
	for _, name := range ExpectedCases() {
		remaining[name] = true
	}
	for index, shard := range plan {
		if len(shard) == 0 {
			return fmt.Errorf("empty shard %d", index+1)
		}
		for _, name := range shard {
			if !remaining[name] {
				return fmt.Errorf("unknown or duplicate case %s", name)
			}
			delete(remaining, name)
		}
	}
	if len(remaining) > 0 {
		return fmt.Errorf("shard plan is missing %d cases", len(remaining))
	}
	return nil
}

type fixtureState struct {
	Fixture
	goldenDir    string
	manifestPath string
	manifest     golden.Manifest
	identity     map[string]string
}

func inventory(state fixtureState) (map[string]string, error) {
	paths := []string{state.LOOReport, state.manifestPath, filepath.Join(state.goldenDir, "manifest.v1.json"),
		filepath.Join(state.goldenDir, "expected_loo.tsv")}
	var release struct {
		Assets map[string]json.RawMessage `json:"assets"`
	}
	releaseRaw, err := os.ReadFile(state.manifestPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(releaseRaw, &release); err != nil {
		return nil, fmt.Errorf("parse release manifest inventory: %w", err)
	}
	legacyTextReference := release.Assets[emit.RUPlaintextCIDRFile] == nil && release.Assets[emit.RUPlaintextCIDRFile+".sha256sum"] == nil
	legacySplitTextReference := release.Assets[emit.RUPlaintextV4CIDRFile] == nil &&
		release.Assets[emit.RUPlaintextV4CIDRFile+".sha256sum"] == nil &&
		release.Assets[emit.RUPlaintextV6CIDRFile] == nil &&
		release.Assets[emit.RUPlaintextV6CIDRFile+".sha256sum"] == nil
	for _, name := range emit.ClientArtifactFiles {
		legacyTextName := name == emit.RUPlaintextCIDRFile || name == emit.RUPlaintextCIDRFile+".sha256sum"
		legacySplitTextName := name == emit.RUPlaintextV4CIDRFile || name == emit.RUPlaintextV4CIDRFile+".sha256sum" ||
			name == emit.RUPlaintextV6CIDRFile || name == emit.RUPlaintextV6CIDRFile+".sha256sum"
		if !(legacyTextReference && legacyTextName) && !(legacySplitTextReference && legacySplitTextName) {
			paths = append(paths, filepath.Join(state.Reference, name))
		}
		paths = append(paths, filepath.Join(state.Candidate, name))
	}
	if state.PolicyBaseline {
		paths = append(paths, filepath.Join(state.Candidate, "artifacts.sha256"))
	}
	for _, dir := range []string{state.Index} {
		if dir == "" {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("nonregular shared index member %s", path)
			}
			paths = append(paths, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	result := make(map[string]string, len(paths))
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("nonregular shared input %s", path)
		}
		digest, _, err := replay.SHA256File(path)
		if err != nil {
			return nil, err
		}
		result[path] = digest
	}
	return result, nil
}

func Run(ctx context.Context, opts Options) ([]Result, []Timing, error) {
	if err := ValidatePlan(opts.Plan); err != nil {
		return nil, nil, err
	}
	if opts.Workers < 1 || opts.Shard < 0 || opts.Shard > 4 {
		return nil, nil, fmt.Errorf("invalid worker count or shard")
	}
	selected := ExpectedCases()
	if opts.Shard != 0 {
		selected = slices.Clone(opts.Plan[opts.Shard-1])
	}
	states := map[string]fixtureState{}
	for _, name := range selected {
		id, _, _ := strings.Cut(name, "/")
		if _, ok := states[id]; ok {
			continue
		}
		f, ok := opts.Fixtures[id]
		if !ok || f.Reference == "" || f.Candidate == "" || f.Inputs == "" || f.LOOReport == "" {
			return nil, nil, fmt.Errorf("missing fixture paths for %s", id)
		}
		state := fixtureState{Fixture: f, goldenDir: filepath.Join(opts.GoldenRoot, id),
			manifestPath: filepath.Join(f.Reference, "geoip_RU_v41_release_manifest.json")}
		raw, err := os.ReadFile(filepath.Join(state.goldenDir, "manifest.v1.json"))
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(raw, &state.manifest); err != nil {
			return nil, nil, err
		}
		if state.manifest.SnapshotID != id {
			return nil, nil, fmt.Errorf("wrong golden identity for %s", id)
		}
		state.identity, err = inventory(state)
		if err != nil {
			return nil, nil, err
		}
		states[id] = state
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int, len(selected))
	results, timings := make([]Result, len(selected)), make([]Timing, len(selected))
	errs := make([]error, len(selected))
	for i, name := range selected {
		results[i] = Result{Case: name, Status: "NOT_RUN"}
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(opts.Workers, len(selected)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				name := selected[i]
				id, test, _ := strings.Cut(name, "/")
				start := time.Now()
				err := runIsolated(test, states[id])
				timings[i] = Timing{Case: name, Nanoseconds: time.Since(start).Nanoseconds()}
				if err == nil {
					results[i].Status = "PASS"
					continue
				}
				results[i].Status, results[i].Error = "FAIL", err.Error()
				errs[i] = err
				var exit *replay.ExitCodeError
				if errors.As(err, &exit) && exit.Code == 2 {
					cancel()
				}
			}
		})
	}
	workers.Wait()
	return results, timings, errors.Join(append(errs, ctx.Err())...)
}

func runIsolated(name string, state fixtureState) (err error) {
	if err := checkIdentity(state); err != nil {
		return err
	}
	defer func() {
		if mutation := checkIdentity(state); mutation != nil {
			err = mutation
		}
	}()
	work, err := os.MkdirTemp("", "geoip-wave-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	return runCase(name, state, work)
}

func checkIdentity(state fixtureState) error {
	current, err := inventory(state)
	if err == nil && len(current) == len(state.identity) {
		same := true
		for path, expected := range state.identity {
			same = same && current[path] == expected
		}
		if same {
			return nil
		}
	}
	return &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("shared replay files or BGP index changed")}
}

func expectIntegrity(err error) error {
	var exit *replay.ExitCodeError
	if errors.As(err, &exit) && exit.Code == 2 {
		return nil
	}
	return &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("expected integrity refusal, got %v", err)}
}

func runCase(name string, state fixtureState, work string) error {
	if state.PolicyBaseline && (name == "client-parity" || name == "client-corruption" || name == "manifest-corruption") {
		if err := checkPolicyBaseline(state, state.Candidate, state.manifestPath); err != nil {
			return err
		}
		switch name {
		case "client-parity":
			return nil
		case "client-corruption":
			if err := copyClientArtifacts(state.Candidate, work); err != nil {
				return err
			}
			if err := copyFile(filepath.Join(state.Candidate, "artifacts.sha256"), filepath.Join(work, "artifacts.sha256")); err != nil {
				return err
			}
			if err := alterFirstByte(filepath.Join(work, "geoip_RU.dat.sha256sum")); err != nil {
				return err
			}
			return expectIntegrity(checkPolicyBaseline(state, work, state.manifestPath))
		case "manifest-corruption":
			manifest := filepath.Join(work, "release.json")
			if err := copyFile(state.manifestPath, manifest); err != nil {
				return err
			}
			if err := alterFirstByte(manifest); err != nil {
				return err
			}
			return expectIntegrity(checkPolicyBaseline(state, state.Candidate, manifest))
		}
	}
	opts := gate.Options{Candidate: state.Candidate, Reference: state.Reference, Manifest: state.manifestPath,
		ManifestSHA256: state.manifest.ReleaseManifestSHA256}
	switch name {
	case "client-parity":
		_, err := gate.Check(opts)
		return err
	case "client-corruption":
		if err := copyClientArtifacts(state.Candidate, work); err != nil {
			return err
		}
		file := filepath.Join(work, "geoip_RU.dat.sha256sum")
		if err := alterFirstByte(file); err != nil {
			return err
		}
		opts.Candidate = work
		_, err := gate.Check(opts)
		return expectIntegrity(err)
	case "manifest-corruption":
		opts.Manifest = filepath.Join(work, "manifest.json")
		if err := copyFile(state.manifestPath, opts.Manifest); err != nil {
			return err
		}
		if err := alterFirstByte(opts.Manifest); err != nil {
			return err
		}
		_, err := gate.Check(opts)
		return expectIntegrity(err)
	case "golden-loo":
		result, err := golden.Verify(golden.VerifyOptions{GoldenDir: state.goldenDir,
			ReportPath: state.LOOReport, ReleaseManifest: state.manifestPath})
		if err == nil && (result.Status != "PASS" || result.CheckedRows <= 1) {
			return fmt.Errorf("golden verification failed: %s", result.Reason)
		}
		return err
	case "input-integrity":
		_, err := replay.VerifyLockedInputs(state.Inputs, "", true, "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv")
		return err
	case "missing-input", "input-corruption":
		return checkInputControl(name, state.Inputs, work)
	case "srs-parity":
		return gate.VerifySRS(state.Candidate)
	default:
		return fmt.Errorf("unimplemented case %s", name)
	}
}

// Policy baselines bind the changed DAT to the versioned golden and verify
// client checksums and exact SRS coverage. MRS is round-tripped by the build.
func checkPolicyBaseline(state fixtureState, dir, manifest string) error {
	digest, err := hex.DecodeString(state.manifest.DatSHA256)
	if err != nil || len(digest) != 32 {
		return &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("invalid policy DAT digest")}
	}
	_, err = golden.Verify(golden.VerifyOptions{GoldenDir: state.goldenDir,
		ReportPath: state.LOOReport, ReleaseManifest: manifest})
	if err == nil {
		_, err = golden.VerifyArtifactsSHA256(filepath.Join(dir, "artifacts.sha256"), dir, state.manifest.DatSHA256)
	}
	if err == nil {
		err = gate.VerifySRS(dir)
	}
	if err != nil {
		return &replay.ExitCodeError{Code: 2, Err: err}
	}
	return nil
}

func checkInputControl(name, inputs, work string) error {
	const file = "iana-ipv4-special-registry.csv"
	src := filepath.Join(inputs, file)
	digest, _, err := replay.SHA256File(src)
	if err != nil {
		return err
	}
	lock := filepath.Join(work, "inputs.lock.json")
	raw, err := json.Marshal(map[string]any{"files": map[string]string{file: digest}})
	if err != nil {
		return err
	}
	if err := os.WriteFile(lock, raw, 0o600); err != nil {
		return err
	}
	target := filepath.Join(work, file)
	if err := copyFile(src, target); err != nil {
		return err
	}
	if _, err := replay.VerifyLockedInputs(work, lock, true, file); err != nil {
		return err
	}
	if name == "missing-input" {
		err = os.Remove(target)
	} else {
		err = alterFirstByte(target)
	}
	if err != nil {
		return err
	}
	_, err = replay.VerifyLockedInputs(work, lock, true, file)
	return expectIntegrity(err)
}

func copyClientArtifacts(src, dst string) error {
	for _, filename := range emit.ClientArtifactFiles {
		if err := copyFile(filepath.Join(src, filename), filepath.Join(dst, filename)); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	return fileutil.CopyFileExclusive(src, dst)
}

func alterFirstByte(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var first [1]byte
	if _, err := f.ReadAt(first[:], 0); err != nil {
		return err
	}
	first[0] ^= 1
	_, err = f.WriteAt(first[:], 0)
	return err
}
