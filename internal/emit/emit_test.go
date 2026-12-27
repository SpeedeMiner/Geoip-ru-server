package emit

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func makeTestSpace(t *testing.T, cidrs ...string) ipset.Space {
	t.Helper()
	var ps []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("parse %s: %v", c, err)
		}
		ps = append(ps, p)
	}
	sp, err := ipset.FromPrefixes(ps)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func makeTestBuildResult(t *testing.T) *policy.BuildResult {
	t.Helper()
	priv := makeTestSpace(t, "10.0.0.0/8", "192.168.0.0/16", "fc00::/7", "fe80::/10")
	ru := makeTestSpace(t, "5.144.0.0/16", "77.88.0.0/18", "2a02:6b8::/32")
	hard := makeTestSpace(t, "91.108.4.0/22", "2001:67c:4e8::/48")
	stages := map[string]ipset.Space{
		"P01":       priv,
		"P02":       {},
		"P03":       {},
		"P04":       ru,
		"P05":       ru,
		"P06":       ru,
		"P07":       ru,
		"P08":       hard,
		"P09":       {},
		"P10":       {},
		"P11":       {},
		"P12":       ru,
		"mandatory": hard,
	}
	return &policy.BuildResult{
		Profile:          "v42-authoritative-core",
		AsOf:             "2026-12-12",
		SnapshotSHA256:   strings.Repeat("a", 64),
		RU:               ru,
		PRIVATE:          priv,
		EffectiveBlocked: hard,
		PreGuardRU:       ru,
		Stages:           stages,
		StageSummaries:   policy.ComputeStageSummaries(stages),
		SelfChecks:       policy.BuildSelfChecks{AllPassed: true, MandatoryNonEmpty: true, CoreCorporateNonEmpty: true, PrivateNonEmptyBothFam: true, FinalRUNonEmptyBothFam: true, FinalDisjointPrivate: true, FinalDisjointHardBlocks: true, FinalDisjointMandatory: true, FinalDisjointAdmission: true, StageDigestsMatchSummary: true},
	}
}

func TestDATAndSRSRoundTripDeterminism(t *testing.T) {
	res := makeTestBuildResult(t)
	dat1, err := EncodeDAT(res.PRIVATE, res.RU)
	if err != nil {
		t.Fatal(err)
	}
	dat2, err := EncodeDAT(res.PRIVATE, res.RU)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dat1, dat2) {
		t.Fatal("EncodeDAT is not deterministic")
	}
	decoded, err := DecodeDAT(dat1)
	if err != nil {
		t.Fatal(err)
	}
	if extra, missing := decoded["RU"].Diff(res.RU); !extra.IsEmpty() || !missing.IsEmpty() {
		t.Fatal("DAT RU round-trip mismatch")
	}
	if extra, missing := decoded["PRIVATE"].Diff(res.PRIVATE); !extra.IsEmpty() || !missing.IsEmpty() {
		t.Fatal("DAT PRIVATE round-trip mismatch")
	}

	srs1, err := EncodeSRSv1(res.RU)
	if err != nil {
		t.Fatal(err)
	}
	srs2, err := EncodeSRSv1(res.RU)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srs1, srs2) {
		t.Fatal("EncodeSRSv1 is not deterministic")
	}
	decSRS, err := DecodeSRSv1(srs1)
	if err != nil {
		t.Fatal(err)
	}
	if extra, missing := decSRS.Diff(res.RU); !extra.IsEmpty() || !missing.IsEmpty() {
		t.Fatal("SRS v1 round-trip mismatch")
	}
}

func TestEmitAllDoubleRunAndRejectPrivateMRS(t *testing.T) {
	res := makeTestBuildResult(t)
	d1 := t.TempDir()
	d2 := t.TempDir()
	if _, err := EmitAll(res, EmitOptions{OutDir: d1, SkipMRS: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := EmitAll(res, EmitOptions{OutDir: d2, SkipMRS: true}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geoip_RU.dat", "geoip_RU.dat.sha256sum", "geoip_RU.srs", "geoip_RU.srs.sha256sum", "geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum", "artifacts.sha256", "build-manifest.json"} {
		b1, err := os.ReadFile(filepath.Join(d1, name))
		if err != nil {
			t.Fatal(err)
		}
		b2, err := os.ReadFile(filepath.Join(d2, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("double-run mismatch for %s", name)
		}
		if strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sha256sum") || strings.HasSuffix(name, ".json") {
			if bytes.Contains(b1, []byte("\r\n")) {
				t.Fatalf("CRLF detected in %s", name)
			}
		}
	}
	// Verify forbidden geoip_PRIVATE.mrs is rejected.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "geoip_PRIVATE.mrs"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := RejectPrivateMRS(badDir); err == nil {
		t.Fatal("expected RejectPrivateMRS to fail closed")
	}
}

func TestVerifyParityAgainst_PassAndOneBitFail(t *testing.T) {
	res := makeTestBuildResult(t)
	dGo := t.TempDir()
	dRef := t.TempDir()
	if _, err := EmitAll(res, EmitOptions{OutDir: dGo, SkipMRS: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := EmitAll(res, EmitOptions{OutDir: dRef, SkipMRS: true}); err != nil {
		t.Fatal(err)
	}
	// Stage synthetic matching geoip_RU.mrs + sidecar to exercise full client-file parity.
	fakeMRS := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01}
	for _, dir := range []string{dGo, dRef} {
		if err := os.WriteFile(filepath.Join(dir, "geoip_RU.mrs"), fakeMRS, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := writeChecksumSidecar(dir, "geoip_RU.mrs", fakeMRS); err != nil {
			t.Fatal(err)
		}
	}
	stages := make(map[string][]string)
	for name, sp := range res.Stages {
		stages[name] = []string{}
		for _, prefix := range append(sp.V4.ToCIDRs(), sp.V6.ToCIDRs()...) {
			stages[name] = append(stages[name], prefix.String())
		}
	}
	stagesPath := filepath.Join(dRef, "stages.json")
	stageBytes, err := json.Marshal(stages)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagesPath, stageBytes, 0644); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyParityAgainst(dGo, dRef, res)
	if err != nil {
		t.Fatalf("expected PASS, got %v", err)
	}
	if rep.MatchedFiles != len(ClientArtifactFiles) || rep.IPv4RangesCompared == 0 || rep.IPv6RangesCompared == 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	wrongText := []byte("10.0.0.0/8\n77.88.0.0/19\n2001:db8::/32\n2a02:6b8::/32\n")
	for _, dir := range []string{dGo, dRef} {
		if err := os.WriteFile(filepath.Join(dir, RUPlaintextCIDRFile), wrongText, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := writeChecksumSidecar(dir, RUPlaintextCIDRFile, wrongText); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyParityAgainst(dGo, dRef, res); err == nil {
		t.Fatal("accepted a plaintext CIDR list with a non-zero SymDiff from RU")
	}

	if _, err := VerifyParityAgainst(dGo, dGo, res); err == nil {
		t.Fatal("accepted self-comparison")
	}
	if err := os.Remove(stagesPath); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyParityAgainst(dGo, dRef, res); err == nil {
		t.Fatal("accepted absent stages.json")
	}
	delete(stages, "P02")
	stages["unexpected"] = []string{}
	badStages, err := json.Marshal(stages)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagesPath, badStages, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyParityAgainst(dGo, dRef, res); err == nil {
		t.Fatal("accepted missing stage replaced by unexpected key")
	}
	if err := os.WriteFile(stagesPath, stageBytes, 0644); err != nil {
		t.Fatal(err)
	}
	// Flip 1 IPv4 prefix in ref geoip_RU.dat -> must fail closed with exit code 2.
	tampered := makeTestBuildResult(t)
	tampered.RU = makeTestSpace(t, "5.144.0.0/16", "77.88.0.0/18", "1.1.1.1/32", "2a02:6b8::/32")
	if _, _, err := WriteDAT(dRef, tampered.PRIVATE, tampered.RU); err != nil {
		t.Fatal(err)
	}
	repBad, err := VerifyParityAgainst(dGo, dRef, res)
	if err == nil {
		t.Fatal("expected parity failure on 1-prefix difference")
	}
	var ec *replay.ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 2 {
		t.Fatalf("expected ExitCodeError(2), got %T: %v", err, err)
	}
	if repBad.SymDiffIPv4 == 0 {
		t.Fatalf("expected non-zero SymDiffIPv4, got %+v", repBad)
	}
}

func TestWriteRUPlaintextCIDRsCanonicalAndRoundTrips(t *testing.T) {
	ru := makeTestSpace(t, "10.0.0.0/8", "77.88.0.0/18", "2001:db8::/32", "2a02:6b8::/32")
	dir := t.TempDir()
	file, sidecar, err := WriteRUPlaintextCIDRs(dir, ru)
	if err != nil {
		t.Fatal(err)
	}
	if file.Name != "geoip_RU.txt" || sidecar.Name != "geoip_RU.txt.sha256sum" {
		t.Fatalf("unexpected artifact names: %+v %+v", file, sidecar)
	}
	raw, err := os.ReadFile(filepath.Join(dir, file.Name))
	if err != nil {
		t.Fatal(err)
	}
	want := "10.0.0.0/8\n77.88.0.0/18\n2001:db8::/32\n2a02:6b8::/32\n"
	if string(raw) != want {
		t.Fatalf("unexpected canonical CIDR list: %q", raw)
	}
	got, err := ParseRUPlaintextCIDRs(filepath.Join(dir, file.Name))
	if err != nil || !got.Equal(ru) {
		t.Fatalf("plaintext CIDR round trip mismatch: got=%v err=%v", got.BinaryDigest(), err)
	}
	for _, bad := range []string{"10.0.0.0/8\n\n", "77.88.0.0/18\n10.0.0.0/8\n", "10.0.0.0/8\r\n"} {
		path := filepath.Join(dir, "bad.txt")
		if err := os.WriteFile(path, []byte(bad), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRUPlaintextCIDRs(path); err == nil {
			t.Errorf("accepted noncanonical CIDR list %q", bad)
		}
	}
}

func TestWriteRUSplitPlaintextCIDRsAndUnion(t *testing.T) {
	ru := makeTestSpace(t, "10.0.0.0/8", "77.88.0.0/18", "2001:db8::/32", "2a02:6b8::/32")
	dir := t.TempDir()
	digests, err := WriteRUSplitPlaintextCIDRs(dir, ru)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"geoip_RU_v4.txt": "10.0.0.0/8\n77.88.0.0/18\n",
		"geoip_RU_v6.txt": "2001:db8::/32\n2a02:6b8::/32\n",
	}
	var combined ipset.Space
	for i, name := range []string{RUPlaintextV4CIDRFile, RUPlaintextV6CIDRFile} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != want[name] {
			t.Fatalf("%s contents = %q, err=%v", name, data, err)
		}
		space, err := ParseRUPlaintextCIDRsForFamily(filepath.Join(dir, name), i == 0)
		if err != nil {
			t.Fatal(err)
		}
		combined = combined.Union(space)
	}
	if !combined.Equal(ru) {
		t.Fatal("split files do not reconstruct the canonical RU space")
	}
	for _, d := range digests {
		if d.Bytes == 0 || d.SHA256 == "" {
			t.Fatalf("missing artifact digest: %+v", d)
		}
	}
	if _, err := ParseRUPlaintextCIDRsForFamily(filepath.Join(dir, RUPlaintextV6CIDRFile), true); err == nil {
		t.Fatal("accepted IPv6 prefixes in an IPv4-only file")
	}
}

func TestDecodeSRSv1RejectsInvalidRuleEnd(t *testing.T) {
	space := makeTestSpace(t, "192.0.2.0/24", "2001:db8::/48")
	encoded, err := EncodeSRSv1(space)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(encoded[len(srsMagic):]))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err := errors.Join(err, zr.Close()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain[len(plain)-2:], []byte{0xff, 0x00}) {
		t.Fatal("unexpected canonical rule end")
	}
	for _, tc := range []struct {
		name  string
		end   []byte
		valid bool
	}{
		{"canonical", []byte{0xff, 0x00}, true},
		{"inverted", []byte{0xff, 0x01}, false},
		{"missing terminator", nil, false},
		{"missing invert", []byte{0xff}, false},
		{"wrong terminator", []byte{0x06, 0x00}, false},
		{"extra rule data", []byte{0xff, 0x00, 0x01}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw bytes.Buffer
			raw.Write(srsMagic)
			zw := zlib.NewWriter(&raw)
			if _, err := zw.Write(append(bytes.Clone(plain[:len(plain)-2]), tc.end...)); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := DecodeSRSv1(raw.Bytes())
			if tc.valid {
				if err != nil || !got.Equal(space) {
					t.Fatalf("canonical rule: %v", err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid or inverted SRS rule")
			}
		})
	}
}
