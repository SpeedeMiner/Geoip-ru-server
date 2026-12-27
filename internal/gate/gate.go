package gate

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type Options struct {
	SourceInventory string
	Candidate       string
	Reference       string
	Manifest        string
	ManifestSHA256  string
	Inputs          string
	InputLock       string
	HardExclusions  string
	Protected       string
}

type Difference struct {
	AddedIPv4     string         `json:"added_ipv4"`
	RemovedIPv4   string         `json:"removed_ipv4"`
	AddedIPv6     string         `json:"added_ipv6"`
	RemovedIPv6   string         `json:"removed_ipv6"`
	AddedSample   []netip.Prefix `json:"added_sample"`
	RemovedSample []netip.Prefix `json:"removed_sample"`
}

type Report struct {
	Semantic        *SemanticReport `json:"semantic,omitempty"`
	CheckedInputs   int             `json:"checked_inputs"`
	ComparedFiles   int             `json:"compared_files"`
	MatchedFiles    int             `json:"matched_files"`
	MismatchedFiles []string        `json:"mismatched_files,omitempty"`
	RU              *Difference     `json:"ru,omitempty"`
	Private         *Difference     `json:"private,omitempty"`
	Guards          map[string]bool `json:"guards"`
}

type fileIdentity struct {
	Size int64  `json:"bytes"`
	SHA  string `json:"sha256"`
}

func failure(code int, format string, args ...any) error {
	return &replay.ExitCodeError{Code: code, Err: fmt.Errorf(format, args...)}
}

func validSHA(s string) bool {
	bytes, err := hex.DecodeString(s)
	return err == nil && len(bytes) == sha256.Size && strings.ToLower(s) == s
}

// Check compares client representations only when a same-input reference is
// supplied. Semantic coverage constraints also apply to independent builds.
func Check(opts Options) (*Report, error) {
	r := &Report{Guards: map[string]bool{}}
	if opts.Candidate == "" || (opts.Reference == "") != (opts.Manifest == "") ||
		(opts.Manifest == "") != (opts.ManifestSHA256 == "") ||
		(opts.InputLock != "" && opts.Inputs == "") {
		return r, fmt.Errorf("candidate is required; a same-input reference requires a pinned release manifest")
	}
	if opts.Reference == "" && opts.Inputs == "" && opts.HardExclusions == "" && opts.Protected == "" && opts.SourceInventory == "" {
		return r, fmt.Errorf("at least one integrity or semantic check is required")
	}
	if opts.Inputs != "" {
		var err error
		r.CheckedInputs, err = replay.VerifyLockedInputs(opts.Inputs, opts.InputLock, true)
		if err != nil {
			return r, err
		}
	}
	if opts.Reference != "" {
		if err := compareFiles(r, opts); err != nil {
			return r, err
		}
	}
	got, err := readDAT(opts.Candidate)
	if err != nil {
		if len(r.MismatchedFiles) > 0 {
			return r, failure(2, "candidate differs from pinned release and DAT cannot be decoded: %v", err)
		}
		return r, err
	}
	if opts.Reference != "" {
		want, err := readDAT(opts.Reference)
		if err != nil {
			return r, err
		}
		r.RU = diff(got["RU"], want["RU"])
		r.Private = diff(got["PRIVATE"], want["PRIVATE"])
		if r.MatchedFiles != r.ComparedFiles || !got["RU"].Equal(want["RU"]) ||
			!got["PRIVATE"].Equal(want["PRIVATE"]) {
			return r, failure(2, "same-input byte parity or exact interval coverage mismatch")
		}
	}
	if err := verifyRUPlaintext(opts.Candidate, got["RU"]); err != nil {
		return r, failure(2, "candidate plaintext CIDR parity failed: %v", err)
	}
	r.Guards["ru_disjoint_from_private"] = got["RU"].Intersect(got["PRIVATE"]).IsEmpty()
	for _, guard := range []struct {
		name, path string
		disjoint   bool
	}{
		{"ru_disjoint_from_hard_exclusions", opts.HardExclusions, true},
		{"protected_coverage_preserved", opts.Protected, false},
	} {
		if guard.path == "" {
			continue
		}
		prefixes, err := readCIDRs(guard.path)
		if err != nil {
			return r, err
		}
		if guard.disjoint {
			r.Guards[guard.name] = got["RU"].Intersect(prefixes).IsEmpty()
		} else {
			r.Guards[guard.name] = prefixes.Subtract(got["RU"]).IsEmpty()
		}
	}
	for _, pass := range r.Guards {
		if !pass {
			return r, failure(3, "blocking coverage guard failed")
		}
	}
	if opts.SourceInventory != "" {
		var err error
		r.Semantic, err = compareInventory(opts.SourceInventory)
		return r, err
	}
	return r, nil
}

func compareFiles(r *Report, opts Options) error {
	if !validSHA(opts.ManifestSHA256) {
		return fmt.Errorf("invalid release manifest SHA-256")
	}
	raw, err := os.ReadFile(opts.Manifest)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != opts.ManifestSHA256 {
		return failure(2, "release manifest SHA-256 mismatch")
	}
	var manifest struct {
		Assets map[string]fileIdentity `json:"assets"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	_, textBound := manifest.Assets[emit.RUPlaintextCIDRFile]
	_, sidecarBound := manifest.Assets[emit.RUPlaintextCIDRFile+".sha256sum"]
	if textBound != sidecarBound {
		return failure(2, "release manifest has an incomplete plaintext CIDR asset pair")
	}
	_, splitV4Bound := manifest.Assets[emit.RUPlaintextV4CIDRFile]
	_, splitV4SidecarBound := manifest.Assets[emit.RUPlaintextV4CIDRFile+".sha256sum"]
	_, splitV6Bound := manifest.Assets[emit.RUPlaintextV6CIDRFile]
	_, splitV6SidecarBound := manifest.Assets[emit.RUPlaintextV6CIDRFile+".sha256sum"]
	if splitV4Bound != splitV4SidecarBound || splitV6Bound != splitV6SidecarBound || splitV4Bound != splitV6Bound {
		return failure(2, "release manifest has an incomplete split plaintext CIDR asset inventory")
	}
	for _, name := range emit.ClientArtifactFiles {
		want, bound := manifest.Assets[name]
		if !bound && !textBound && (name == emit.RUPlaintextCIDRFile || name == emit.RUPlaintextCIDRFile+".sha256sum") {
			continue
		}
		if !bound && !splitV4Bound && (name == emit.RUPlaintextV4CIDRFile || name == emit.RUPlaintextV4CIDRFile+".sha256sum" || name == emit.RUPlaintextV6CIDRFile || name == emit.RUPlaintextV6CIDRFile+".sha256sum") {
			continue
		}
		if want.Size <= 0 || !validSHA(want.SHA) {
			return fmt.Errorf("invalid release asset binding for %s", name)
		}
		for i, dir := range []string{opts.Reference, opts.Candidate} {
			digest, size, err := replay.SHA256File(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			if digest == want.SHA && size == want.Size {
				if i == 1 {
					r.MatchedFiles++
				}
			} else if i == 0 {
				return failure(2, "reference asset %s differs from the pinned release manifest", name)
			} else {
				r.MismatchedFiles = append(r.MismatchedFiles, name)
			}
		}
		r.ComparedFiles++
	}
	return nil
}

func verifyRUPlaintext(dir string, want ipset.Space) error {
	path := filepath.Join(dir, emit.RUPlaintextCIDRFile)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	got, err := emit.ParseRUPlaintextCIDRs(path)
	if err != nil {
		return err
	}
	if !got.Equal(want) {
		return fmt.Errorf("SymDiff with geoip_RU.dat:RU is non-zero")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	wantSidecar := fmt.Sprintf("%x  %s\n", sum, emit.RUPlaintextCIDRFile)
	sidecar, err := os.ReadFile(path + ".sha256sum")
	if err != nil || string(sidecar) != wantSidecar {
		return fmt.Errorf("invalid plaintext CIDR checksum sidecar")
	}
	v4Path := filepath.Join(dir, emit.RUPlaintextV4CIDRFile)
	v6Path := filepath.Join(dir, emit.RUPlaintextV6CIDRFile)
	_, v4Err := os.Stat(v4Path)
	_, v6Err := os.Stat(v6Path)
	if os.IsNotExist(v4Err) && os.IsNotExist(v6Err) {
		return nil
	}
	if v4Err != nil || v6Err != nil {
		return fmt.Errorf("split plaintext CIDR files must both exist")
	}
	v4, err := emit.ParseRUPlaintextCIDRsForFamily(v4Path, true)
	if err != nil {
		return err
	}
	v6, err := emit.ParseRUPlaintextCIDRsForFamily(v6Path, false)
	if err != nil {
		return err
	}
	for _, path := range []string{v4Path, v6Path} {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		sidecar, err := os.ReadFile(path + ".sha256sum")
		wantSidecar := fmt.Sprintf("%x  %s\n", sum, filepath.Base(path))
		if err != nil || string(sidecar) != wantSidecar {
			return fmt.Errorf("invalid split plaintext CIDR checksum sidecar for %s", filepath.Base(path))
		}
	}
	if !v4.Union(v6).Equal(want) {
		return fmt.Errorf("split plaintext CIDR files have non-zero SymDiff with geoip_RU.dat:RU")
	}
	return nil
}

func readDAT(dir string) (map[string]ipset.Space, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "geoip_RU.dat"))
	if err != nil {
		return nil, err
	}
	sets, err := emit.DecodeDAT(raw)
	if err != nil {
		return nil, err
	}
	if _, ok := sets["PRIVATE"]; !ok || len(sets) != 2 || sets["RU"].IsEmpty() || sets["PRIVATE"].IsEmpty() {
		return nil, fmt.Errorf("DAT must contain nonempty RU and PRIVATE categories")
	}
	return sets, nil
}

func readCIDRs(path string) (ipset.Space, error) {
	f, err := os.Open(path)
	if err != nil {
		return ipset.Space{}, err
	}
	defer f.Close()
	return parseCIDRs(f)
}

func parseCIDRs(r io.Reader) (ipset.Space, error) {
	var prefixes []netip.Prefix
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil || prefix != prefix.Masked() {
			return ipset.Space{}, fmt.Errorf("invalid canonical CIDR %q", line)
		}
		prefixes = append(prefixes, prefix)
	}
	if err := scanner.Err(); err != nil {
		return ipset.Space{}, err
	}
	if len(prefixes) == 0 {
		return ipset.Space{}, fmt.Errorf("empty coverage constraint")
	}
	return ipset.FromPrefixes(prefixes)
}

func diff(got, want ipset.Space) *Difference {
	added, removed := got.Diff(want)
	return &Difference{AddedIPv4: added.V4.Count(), RemovedIPv4: removed.V4.Count(),
		AddedIPv6: added.V6.Count(), RemovedIPv6: removed.V6.Count(),
		AddedSample: sample(added), RemovedSample: sample(removed)}
}

func sample(space ipset.Space) []netip.Prefix {
	cidrs := space.ToCIDRs()
	return cidrs[:min(len(cidrs), 20)]
}

// VerifySRS checks client set equality without invoking a network-capable process.
func VerifySRS(dir string) error {
	if err := emit.RejectPrivateMRS(dir); err != nil {
		return err
	}
	sets, err := readDAT(dir)
	if err != nil {
		return err
	}
	for _, code := range []string{"RU", "PRIVATE"} {
		raw, err := os.ReadFile(filepath.Join(dir, "geoip_"+code+".srs"))
		if err != nil {
			return err
		}
		decoded, err := emit.DecodeSRSv1(raw)
		if err != nil {
			return failure(2, "invalid %s SRS: %v", code, err)
		}
		if !decoded.Equal(sets[code]) {
			return failure(2, "DAT and SRS %s coverage differs", code)
		}
	}
	return nil
}
