package gate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func mustWrite(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustSpace(t *testing.T, values ...string) ipset.Space {
	t.Helper()
	var prefixes []netip.Prefix
	for _, s := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	sp, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func code(t *testing.T, err error, want int) {
	t.Helper()
	var failure *replay.ExitCodeError
	if !errors.As(err, &failure) || failure.Code != want {
		t.Fatalf("expected code %d, got %v", want, err)
	}
}

func TestSameInputParityRejectsEqualSizedPrefixSubstitution(t *testing.T) {
	reference, candidate := t.TempDir(), t.TempDir()
	private := mustSpace(t, "10.0.0.0/8", "fc00::/7")
	ru := mustSpace(t, "192.0.2.0/24", "2001:db8::/48")
	original, err := emit.EncodeDAT(private, ru)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := emit.EncodeDAT(private, mustSpace(t, "198.51.100.0/24", "2001:db9::/48"))
	if err != nil {
		t.Fatal(err)
	}
	inventory := map[string]fileIdentity{}
	text := []byte("192.0.2.0/24\n2001:db8::/48\n")
	textSum := fmt.Sprintf("%x  geoip_RU.txt\n", sha256.Sum256(text))
	splitDir := t.TempDir()
	if _, err := emit.WriteRUSplitPlaintextCIDRs(splitDir, ru); err != nil {
		t.Fatal(err)
	}
	splitPayloads := make(map[string][]byte)
	for _, name := range []string{emit.RUPlaintextV4CIDRFile, emit.RUPlaintextV4CIDRFile + ".sha256sum", emit.RUPlaintextV6CIDRFile, emit.RUPlaintextV6CIDRFile + ".sha256sum"} {
		payload, err := os.ReadFile(filepath.Join(splitDir, name))
		if err != nil {
			t.Fatal(err)
		}
		splitPayloads[name] = payload
	}
	for _, name := range emit.ClientArtifactFiles {
		payload := []byte(name)
		if name == "geoip_RU.dat" {
			payload = original
		} else if name == emit.RUPlaintextCIDRFile {
			payload = text
		} else if name == emit.RUPlaintextCIDRFile+".sha256sum" {
			payload = []byte(textSum)
		} else if split := splitPayloads[name]; split != nil {
			payload = split
		}
		inventory[name] = fileIdentity{Size: int64(len(payload)), SHA: fmt.Sprintf("%x", sha256.Sum256(payload))}
		mustWrite(t, reference, name, payload)
		mustWrite(t, candidate, name, payload)
	}
	raw, err := json.Marshal(map[string]any{"assets": inventory})
	if err != nil {
		t.Fatal(err)
	}
	path := mustWrite(t, reference, "manifest.json", raw)
	opts := Options{Reference: reference, Candidate: candidate, Manifest: path,
		ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	r, err := Check(opts)
	if err != nil || r.MatchedFiles != len(emit.ClientArtifactFiles) {
		t.Fatalf("expected exact parity: %v, %v", r, err)
	}
	mustWrite(t, candidate, "geoip_RU.dat", changed)
	r, err = Check(opts)
	code(t, err, 2)
	if r.RU == nil || r.RU.AddedIPv4 != "256" || r.RU.RemovedIPv4 != "256" ||
		r.RU.AddedIPv6 == "0" || r.RU.AddedIPv6 != r.RU.RemovedIPv6 {
		t.Fatalf("missing exact bidirectional delta: %+v", r.RU)
	}
	mustWrite(t, reference, "manifest.json", append(raw, '\n'))
	_, err = Check(opts)
	code(t, err, 2)
}

func TestLegacyReferenceWithoutPlaintextAssetChecksCandidateAgainstDAT(t *testing.T) {
	reference, candidate := t.TempDir(), t.TempDir()
	private := mustSpace(t, "10.0.0.0/8", "fc00::/7")
	ru := mustSpace(t, "192.0.2.0/24", "2001:db8::/48")
	dat, err := emit.EncodeDAT(private, ru)
	if err != nil {
		t.Fatal(err)
	}
	text := []byte("192.0.2.0/24\n2001:db8::/48\n")
	manifestAssets := map[string]fileIdentity{}
	for _, name := range emit.ClientArtifactFiles {
		if name == emit.RUPlaintextCIDRFile || name == emit.RUPlaintextCIDRFile+".sha256sum" || name == emit.RUPlaintextV4CIDRFile || name == emit.RUPlaintextV4CIDRFile+".sha256sum" || name == emit.RUPlaintextV6CIDRFile || name == emit.RUPlaintextV6CIDRFile+".sha256sum" {
			continue
		}
		payload := []byte(name)
		if name == "geoip_RU.dat" {
			payload = dat
		}
		identity := fileIdentity{Size: int64(len(payload)), SHA: fmt.Sprintf("%x", sha256.Sum256(payload))}
		manifestAssets[name] = identity
		mustWrite(t, reference, name, payload)
		mustWrite(t, candidate, name, payload)
	}
	mustWrite(t, candidate, emit.RUPlaintextCIDRFile, text)
	textSidecar := []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(text), emit.RUPlaintextCIDRFile))
	mustWrite(t, candidate, emit.RUPlaintextCIDRFile+".sha256sum", textSidecar)
	raw, err := json.Marshal(map[string]any{"assets": manifestAssets})
	if err != nil {
		t.Fatal(err)
	}
	manifest := mustWrite(t, reference, "manifest.json", raw)
	opts := Options{Reference: reference, Candidate: candidate, Manifest: manifest,
		ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	report, err := Check(opts)
	if err != nil || report.ComparedFiles != 8 || report.MatchedFiles != 8 {
		t.Fatalf("legacy reference should pass its pinned assets plus text/DAT parity: report=%+v err=%v", report, err)
	}
	mustWrite(t, candidate, emit.RUPlaintextCIDRFile, []byte("192.0.2.0/24\n2001:db9::/48\n"))
	if _, err := Check(opts); err == nil {
		t.Fatal("accepted candidate text with non-zero SymDiff from DAT RU")
	}
}

func TestMandatoryAndProtectedCoverage(t *testing.T) {
	dir := t.TempDir()
	raw, err := emit.EncodeDAT(mustSpace(t, "10.0.0.0/8"), mustSpace(t, "192.0.2.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "geoip_RU.dat", raw)
	protected := mustWrite(t, dir, "protected.txt", []byte("192.0.2.128/25\n"))
	opts := Options{Candidate: dir, Protected: protected}
	if _, err := Check(opts); err != nil {
		t.Fatal(err)
	}
	opts.HardExclusions = mustWrite(t, dir, "hard.txt", []byte("192.0.2.128/25\n"))
	_, err = Check(opts)
	code(t, err, 3)
	opts.HardExclusions = ""
	mustWrite(t, dir, "protected.txt", []byte("192.0.2.0/23\n"))
	_, err = Check(opts)
	code(t, err, 3)
}

func TestSemanticThresholdBoundaryAndRole(t *testing.T) {
	if scaledAbove("10", 10, "100") || !scaledAbove("11", 10, "100") ||
		scaledAbove("50", 2, "100") || !scaledAbove("51", 2, "100") {
		t.Fatal("strict threshold comparison failed")
	}
	dir := t.TempDir()
	mustWrite(t, dir, "before", []byte("192.0.2.0/24\n198.51.100.0/24\n"))
	mustWrite(t, dir, "after", []byte("192.0.2.0/24\n"))
	paths := sourcePair{Previous: "before", Candidate: "after"}
	inventory := map[string]sourcePair{advisoryIP: paths}
	save := func() string {
		t.Helper()
		raw, err := json.Marshal(inventory)
		if err != nil {
			t.Fatal(err)
		}
		return mustWrite(t, dir, "inventory.json", raw)
	}
	report, err := compareInventory(save())
	if err != nil || report.AdvisoryStatus != "DEGRADED" || report.Rows[0].NegativeEvidenceAllowed == nil ||
		*report.Rows[0].NegativeEvidenceAllowed {
		t.Fatalf("expected advisory no-negative-evidence behavior: %+v, %v", report, err)
	}
	inventory["Telegram"] = paths
	report, err = compareInventory(save())
	code(t, err, 3)
	if report.RoutingCriticalStatus != "FAIL" || report.AdvisoryStatus != "PASS" {
		t.Fatalf("expected blocking protected loss: %+v", report)
	}
}
