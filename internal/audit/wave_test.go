package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestCheckedInPlanCoversCurrentCasesExactlyOnce(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "wave15a-shards.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var plan [][]string
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePlan(plan); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePlan(plan[:3]); err == nil {
		t.Fatal("incomplete shard plan accepted")
	}
	plan[0][0] = plan[1][0]
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("duplicate case accepted")
	}
}

func TestSharedReplayAndIndexMutation(t *testing.T) {
	dir := t.TempDir()
	index := t.TempDir()
	state := fixtureState{Fixture: Fixture{Reference: dir, Candidate: dir, Index: index, LOOReport: filepath.Join(dir, "report.json")},
		goldenDir: dir, manifestPath: filepath.Join(dir, "release.json")}
	for _, name := range append(append([]string{}, emit.ClientArtifactFiles...), "report.json", "release.json", "manifest.v1.json", "expected_loo.tsv") {
		if name == "release.json" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), []byte(`{"assets":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	indexFile := filepath.Join(index, "index.tsv")
	if err := os.WriteFile(indexFile, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	state.identity, err = inventory(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkIdentity(state); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{indexFile, state.LOOReport} {
		if err := alterFirstByte(path); err != nil {
			t.Fatal(err)
		}
		var exit *replay.ExitCodeError
		if err := checkIdentity(state); !errors.As(err, &exit) || exit.Code != 2 {
			t.Fatalf("mutation was accepted: %v", err)
		}
		if err := alterFirstByte(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInventoryAcceptsLegacyReferenceWithoutSplitPlaintextAssets(t *testing.T) {
	reference := t.TempDir()
	candidate := t.TempDir()
	goldenDir := t.TempDir()
	looReport := filepath.Join(candidate, "loo-report.json")
	manifestPath := filepath.Join(reference, replay.ReleaseManifestName)

	if err := os.WriteFile(manifestPath, []byte(`{"assets":{"geoip_RU.dat":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{looReport, filepath.Join(goldenDir, "manifest.v1.json"), filepath.Join(goldenDir, "expected_loo.tsv")} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	legacyText := map[string]bool{
		emit.RUPlaintextCIDRFile: true, emit.RUPlaintextCIDRFile + ".sha256sum": true,
	}
	legacySplitText := map[string]bool{
		emit.RUPlaintextV4CIDRFile: true, emit.RUPlaintextV4CIDRFile + ".sha256sum": true,
		emit.RUPlaintextV6CIDRFile: true, emit.RUPlaintextV6CIDRFile + ".sha256sum": true,
	}
	for _, name := range emit.ClientArtifactFiles {
		if err := os.WriteFile(filepath.Join(candidate, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if legacyText[name] || legacySplitText[name] {
			continue
		}
		if err := os.WriteFile(filepath.Join(reference, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	state := fixtureState{Fixture: Fixture{Reference: reference, Candidate: candidate, LOOReport: looReport},
		goldenDir: goldenDir, manifestPath: manifestPath}
	got, err := inventory(state)
	if err != nil {
		t.Fatalf("legacy manifest without split text assets was rejected: %v", err)
	}
	for name := range legacySplitText {
		if _, ok := got[filepath.Join(candidate, name)]; !ok {
			t.Errorf("candidate split asset %s was omitted from inventory", name)
		}
		if _, ok := got[filepath.Join(reference, name)]; ok {
			t.Errorf("legacy reference split asset %s was unexpectedly inventoried", name)
		}
	}
}

func TestCorruptionControlsKeepSharedInputsIntact(t *testing.T) {
	inputs := t.TempDir()
	path := filepath.Join(inputs, "iana-ipv4-special-registry.csv")
	if err := os.WriteFile(path, []byte("locked source"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing-input", "input-corruption"} {
		if err := checkInputControl(name, inputs, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "locked source" {
		t.Fatalf("shared input modified: %q, %v", raw, err)
	}
}

func TestPolicyCorruptionControlsRequireValidBaseline(t *testing.T) {
	state := fixtureState{Fixture: Fixture{PolicyBaseline: true}, goldenDir: t.TempDir()}
	for _, name := range []string{"client-parity", "client-corruption", "manifest-corruption"} {
		if err := runCase(name, state, t.TempDir()); err == nil {
			t.Fatalf("%s accepted a missing baseline", name)
		}
	}
}
