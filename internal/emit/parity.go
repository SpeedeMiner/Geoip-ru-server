package emit

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// FileParityResult records the byte-level comparison of one client artifact file.
type FileParityResult struct {
	File      string `json:"file"`
	GoSHA256  string `json:"go_sha256,omitempty"`
	RefSHA256 string `json:"ref_sha256,omitempty"`
	GoBytes   int    `json:"go_bytes,omitempty"`
	RefBytes  int    `json:"ref_bytes,omitempty"`
	Match     bool   `json:"match"`
	Error     string `json:"error,omitempty"`
}

// SpaceParityResult records bidirectional SymDiff for one named policy or output set.
type SpaceParityResult struct {
	Set                string   `json:"set"`
	IPv4RangesCompared int      `json:"ipv4_ranges_compared"`
	IPv6RangesCompared int      `json:"ipv6_ranges_compared"`
	SymDiffIPv4        int      `json:"symdiff_ipv4"`
	SymDiffIPv6        int      `json:"symdiff_ipv6"`
	GoDigest           string   `json:"go_digest,omitempty"`
	RefDigest          string   `json:"ref_digest,omitempty"`
	ExtraV4            []string `json:"extra_v4,omitempty"`
	MissingV4          []string `json:"missing_v4,omitempty"`
	ExtraV6            []string `json:"extra_v6,omitempty"`
	MissingV6          []string `json:"missing_v6,omitempty"`
	Match              bool     `json:"match"`
}

// ParityReport summarizes the full client byte parity and bidirectional SymDiff check.
type ParityReport struct {
	Status             string              `json:"status"`
	ComparedFiles      int                 `json:"compared_files"`
	MatchedFiles       int                 `json:"matched_files"`
	IPv4RangesCompared int                 `json:"ipv4_ranges_compared"`
	IPv6RangesCompared int                 `json:"ipv6_ranges_compared"`
	SymDiffIPv4        int                 `json:"symdiff_ipv4"`
	SymDiffIPv6        int                 `json:"symdiff_ipv6"`
	Files              []FileParityResult  `json:"files"`
	Sets               []SpaceParityResult `json:"sets"`
	Reason             string              `json:"reason,omitempty"`
}

func sampleCIDRs(list []netip.Prefix, limit int) []string {
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]string, len(list))
	for i, p := range list {
		out[i] = p.String()
	}
	return out
}

func compareSpaces(name string, got, ref ipset.Space) SpaceParityResult {
	ev4Ranges := max(got.V4.Len(), ref.V4.Len())
	ev6Ranges := max(got.V6.Len(), ref.V6.Len())
	extra, missing := got.Diff(ref)
	ev4, mv4 := extra.V4.ToCIDRs(), missing.V4.ToCIDRs()
	ev6, mv6 := extra.V6.ToCIDRs(), missing.V6.ToCIDRs()
	sd4 := len(ev4) + len(mv4)
	sd6 := len(ev6) + len(mv6)
	gd := got.BinaryDigest()
	rd := ref.BinaryDigest()
	return SpaceParityResult{
		Set:                name,
		IPv4RangesCompared: ev4Ranges,
		IPv6RangesCompared: ev6Ranges,
		SymDiffIPv4:        sd4,
		SymDiffIPv6:        sd6,
		GoDigest:           gd,
		RefDigest:          rd,
		ExtraV4:            sampleCIDRs(ev4, 20),
		MissingV4:          sampleCIDRs(mv4, 20),
		ExtraV6:            sampleCIDRs(ev6, 20),
		MissingV6:          sampleCIDRs(mv6, 20),
		Match:              sd4 == 0 && sd6 == 0 && gd == rd,
	}
}

func loadCIDRFileToSpace(path string) (ipset.Space, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ipset.Space{}, err
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		if strings.Contains(tok, "/") {
			p, err := netip.ParsePrefix(tok)
			if err != nil {
				return ipset.Space{}, fmt.Errorf("invalid CIDR %q in %s: %w", tok, path, err)
			}
			prefixes = append(prefixes, p)
		} else {
			a, err := netip.ParseAddr(tok)
			if err != nil {
				return ipset.Space{}, fmt.Errorf("invalid addr %q in %s: %w", tok, path, err)
			}
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return ipset.FromPrefixes(prefixes)
}

// VerifyParityAgainst checks client-file byte parity and bidirectional IPv4/IPv6 SymDiff
// between goDir (candidate) and refDir (Python reference output directory).
// It fails closed with exit code 2 on any missing file, SHA-256 mismatch, zero
// comparison counter, or non-zero SymDiff.
func VerifyParityAgainst(goDir, refDir string, res *policy.BuildResult) (*ParityReport, error) {
	report := &ParityReport{Status: "FAIL"}
	goInfo, goErr := os.Stat(goDir)
	refInfo, refErr := os.Stat(refDir)
	if goErr != nil || refErr != nil || !goInfo.IsDir() || !refInfo.IsDir() || os.SameFile(goInfo, refInfo) || res == nil {
		report.Reason = "parity requires distinct existing directories and a policy result"
		return report, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("%s", report.Reason)}
	}
	var failReasons []string

	// 1. Exact client-file byte parity
	for _, name := range ClientArtifactFiles {
		fp := FileParityResult{File: name}
		goPath := filepath.Join(goDir, name)
		refPath := filepath.Join(refDir, name)
		goBytes, goErr := os.ReadFile(goPath)
		refBytes, refErr := os.ReadFile(refPath)
		if goErr != nil {
			fp.Error = fmt.Sprintf("missing in go dir: %v", goErr)
			failReasons = append(failReasons, fp.File+": "+fp.Error)
			report.Files = append(report.Files, fp)
			continue
		}
		if refErr != nil {
			fp.Error = fmt.Sprintf("missing in ref dir: %v", refErr)
			failReasons = append(failReasons, fp.File+": "+fp.Error)
			report.Files = append(report.Files, fp)
			continue
		}
		fp.GoBytes = len(goBytes)
		fp.RefBytes = len(refBytes)
		fp.GoSHA256 = sha256Hex(goBytes)
		fp.RefSHA256 = sha256Hex(refBytes)
		fp.Match = fp.GoSHA256 == fp.RefSHA256 && fp.GoBytes == fp.RefBytes && fp.GoBytes > 0
		report.ComparedFiles++
		if fp.Match {
			report.MatchedFiles++
		} else {
			fp.Error = fmt.Sprintf("sha256 mismatch (go=%s ref=%s)", fp.GoSHA256, fp.RefSHA256)
			failReasons = append(failReasons, fp.File+": "+fp.Error)
		}
		report.Files = append(report.Files, fp)
	}

	// 2. Bidirectional SymDiff on decoded geoip_RU.dat (RU / P12 and PRIVATE / P01)
	goDatRaw, goDatErr := os.ReadFile(filepath.Join(goDir, "geoip_RU.dat"))
	refDatRaw, refDatErr := os.ReadFile(filepath.Join(refDir, "geoip_RU.dat"))
	if goDatErr == nil && refDatErr == nil {
		goCats, err1 := DecodeDAT(goDatRaw)
		refCats, err2 := DecodeDAT(refDatRaw)
		if err1 != nil || err2 != nil {
			failReasons = append(failReasons, fmt.Sprintf("DAT decode error: go=%v ref=%v", err1, err2))
		} else {
			for _, cat := range []string{"PRIVATE", "RU"} {
				goSpace, goOK := goCats[cat]
				refSpace, refOK := refCats[cat]
				if !goOK || !refOK || goSpace.V4.IsEmpty() || goSpace.V6.IsEmpty() || refSpace.V4.IsEmpty() || refSpace.V6.IsEmpty() {
					failReasons = append(failReasons, "missing or empty DAT category/family: "+cat)
					continue
				}
				sr := compareSpaces("dat:"+cat, goSpace, refSpace)
				report.IPv4RangesCompared += sr.IPv4RangesCompared
				report.IPv6RangesCompared += sr.IPv6RangesCompared
				report.SymDiffIPv4 += sr.SymDiffIPv4
				report.SymDiffIPv6 += sr.SymDiffIPv6
				report.Sets = append(report.Sets, sr)
				if !sr.Match {
					failReasons = append(failReasons, fmt.Sprintf("SymDiff non-zero on %s (v4=%d v6=%d)", sr.Set, sr.SymDiffIPv4, sr.SymDiffIPv6))
				}
				if cat == "RU" {
					txtSpace, txtErr := ParseRUPlaintextCIDRs(filepath.Join(goDir, RUPlaintextCIDRFile))
					if txtErr != nil {
						failReasons = append(failReasons, "invalid geoip_RU.txt: "+txtErr.Error())
					} else {
						for _, target := range []struct {
							name  string
							space ipset.Space
						}{{"txt:RU", res.RU}, {"txt:dat:RU", goSpace}} {
							txtParity := compareSpaces(target.name, txtSpace, target.space)
							report.IPv4RangesCompared += txtParity.IPv4RangesCompared
							report.IPv6RangesCompared += txtParity.IPv6RangesCompared
							report.SymDiffIPv4 += txtParity.SymDiffIPv4
							report.SymDiffIPv6 += txtParity.SymDiffIPv6
							report.Sets = append(report.Sets, txtParity)
							if !txtParity.Match {
								failReasons = append(failReasons, fmt.Sprintf("SymDiff non-zero on %s (v4=%d v6=%d)", txtParity.Set, txtParity.SymDiffIPv4, txtParity.SymDiffIPv6))
							}
						}
					}
					v4Space, v4Err := ParseRUPlaintextCIDRsForFamily(filepath.Join(goDir, RUPlaintextV4CIDRFile), true)
					v6Space, v6Err := ParseRUPlaintextCIDRsForFamily(filepath.Join(goDir, RUPlaintextV6CIDRFile), false)
					if v4Err != nil || v6Err != nil {
						failReasons = append(failReasons, fmt.Sprintf("invalid split RU plaintext: v4=%v v6=%v", v4Err, v6Err))
					} else {
						splitSpace := v4Space.Union(v6Space)
						for _, target := range []struct {
							name  string
							space ipset.Space
						}{{"split-txt:RU", txtSpace}, {"split-txt:dat:RU", goSpace}, {"split-txt:policy:RU", res.RU}} {
							splitParity := compareSpaces(target.name, splitSpace, target.space)
							report.IPv4RangesCompared += splitParity.IPv4RangesCompared
							report.IPv6RangesCompared += splitParity.IPv6RangesCompared
							report.SymDiffIPv4 += splitParity.SymDiffIPv4
							report.SymDiffIPv6 += splitParity.SymDiffIPv6
							report.Sets = append(report.Sets, splitParity)
							if !splitParity.Match {
								failReasons = append(failReasons, fmt.Sprintf("SymDiff non-zero on %s (v4=%d v6=%d)", splitParity.Set, splitParity.SymDiffIPv4, splitParity.SymDiffIPv6))
							}
						}
					}
				}
			}
		}
	}

	// 3. Optional intermediate sets from refDir (effective blocks P08, global guard P10)
	if res != nil {
		for _, item := range []struct {
			name string
			file string
			sp   ipset.Space
		}{
			{"P08:effective_blocked", "geoip_RU_v41_blocked_ip_exclusions.txt", res.EffectiveBlocked},
			{"P10:global_guard", "v41-global-geoip-exclusions.txt", res.GlobalGuardMask},
		} {
			p := filepath.Join(refDir, item.file)
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				refSp, err := loadCIDRFileToSpace(p)
				if err != nil {
					failReasons = append(failReasons, fmt.Sprintf("failed reading %s: %v", item.file, err))
					continue
				}
				sr := compareSpaces(item.name, item.sp, refSp)
				report.IPv4RangesCompared += sr.IPv4RangesCompared
				report.IPv6RangesCompared += sr.IPv6RangesCompared
				report.SymDiffIPv4 += sr.SymDiffIPv4
				report.SymDiffIPv6 += sr.SymDiffIPv6
				report.Sets = append(report.Sets, sr)
				if !sr.Match {
					failReasons = append(failReasons, fmt.Sprintf("SymDiff non-zero on %s (v4=%d v6=%d)", sr.Set, sr.SymDiffIPv4, sr.SymDiffIPv6))
				}
			}
		}

		// 4. Require the complete independent Python policy-stage inventory.
		stagesPath := filepath.Join(refDir, "stages.json")
		if raw, err := os.ReadFile(stagesPath); err != nil {
			failReasons = append(failReasons, fmt.Sprintf("missing ref stages.json: %v", err))
		} else {
			var doc map[string][]string
			if err := json.Unmarshal(raw, &doc); err != nil {
				failReasons = append(failReasons, fmt.Sprintf("invalid ref stages.json: %v", err))
			} else {
				keys := policy.StageNames()
				if len(doc) != len(keys) || len(res.Stages) != len(keys) {
					failReasons = append(failReasons, "incomplete or unexpected policy stage inventory")
				}
				for _, k := range keys {
					goSp, ok := res.Stages[k]
					refPrefixes, refOK := doc[k]
					if !ok || !refOK || refPrefixes == nil {
						failReasons = append(failReasons, "missing or null policy stage: "+k)
						continue
					}
					prefixes := make([]netip.Prefix, 0, len(refPrefixes))
					var parseErr error
					for _, tok := range refPrefixes {
						p, err := netip.ParsePrefix(tok)
						if err != nil {
							parseErr = err
							break
						}
						prefixes = append(prefixes, p)
					}
					if parseErr != nil {
						failReasons = append(failReasons, fmt.Sprintf("invalid CIDR in ref stages.json[%s]: %v", k, parseErr))
						continue
					}
					refSp, err := ipset.FromPrefixes(prefixes)
					if err != nil {
						failReasons = append(failReasons, fmt.Sprintf("build space ref stages.json[%s]: %v", k, err))
						continue
					}
					sr := compareSpaces("stage:"+k, goSp, refSp)
					report.IPv4RangesCompared += sr.IPv4RangesCompared
					report.IPv6RangesCompared += sr.IPv6RangesCompared
					report.SymDiffIPv4 += sr.SymDiffIPv4
					report.SymDiffIPv6 += sr.SymDiffIPv6
					report.Sets = append(report.Sets, sr)
					if !sr.Match {
						failReasons = append(failReasons, fmt.Sprintf("SymDiff non-zero on %s (v4=%d v6=%d)", sr.Set, sr.SymDiffIPv4, sr.SymDiffIPv6))
					}
				}
			}
		}
	}

	if report.ComparedFiles != len(ClientArtifactFiles) || report.MatchedFiles != len(ClientArtifactFiles) {
		if len(failReasons) == 0 {
			failReasons = append(failReasons, fmt.Sprintf("incomplete client-file parity: matched %d/%d", report.MatchedFiles, len(ClientArtifactFiles)))
		}
	}
	if report.IPv4RangesCompared == 0 || report.IPv6RangesCompared == 0 {
		failReasons = append(failReasons, "zero comparison counter: both IPv4 and IPv6 must have non-zero ranges compared")
	}
	if len(failReasons) > 0 {
		report.Reason = strings.Join(failReasons, "; ")
		return report, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("parity verification failed: %s", report.Reason)}
	}
	report.Status = "PASS"
	return report, nil
}
