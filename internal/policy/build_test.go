package policy

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func mustSpace(t *testing.T, cidrs ...string) policySpace {
	t.Helper()
	var s policySpace
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("parse %s: %v", c, err)
		}
		s = addPolicyPrefix(s, p)
	}
	return normalizePolicySpace(s)
}

func assertGuardExit3(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected guard ExitCodeError(3), got nil")
	}
	var ec *replay.ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 3 {
		t.Fatalf("expected ExitCodeError(3), got %T: %v", err, err)
	}
}

func baseSyntheticStages(t *testing.T) (policyInputs, map[string]policySpace) {
	t.Helper()
	inputs := policyInputs{
		"core-company": mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
	}
	stages := map[string]policySpace{
		"P01":       mustSpace(t, "10.0.0.0/8", "fc00::/7"),
		"P02":       {},
		"P03":       {},
		"P04":       mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
		"P05":       mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
		"P06":       mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
		"P07":       mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
		"P08":       mustSpace(t, "203.0.113.0/24", "2001:db8:ff::/48"),
		"P09":       mustSpace(t, "192.0.2.0/24"),
		"P10":       {},
		"P11":       {},
		"P12":       mustSpace(t, "198.51.100.0/24", "2001:db8:1::/48"),
		"mandatory": mustSpace(t, "203.0.113.0/24"),
	}
	return inputs, stages
}

func TestVerifyBuildSelfChecks_PassAndDigestParity(t *testing.T) {
	inputs, stages := baseSyntheticStages(t)
	checks, spStages, summaries, err := verifyBuildSelfChecks(inputs, stages)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !checks.AllPassed || !checks.FinalDisjointGlobalGuard {
		t.Fatalf("expected AllPassed=true, got %+v", checks)
	}
	for _, name := range StageNames() {
		got := spStages[name].BinaryDigest()
		want := summaries[name].SHA256
		if got != want {
			t.Fatalf("stage %s digest mismatch: %s != %s", name, got, want)
		}
	}
}

func TestVerifyBuildSelfChecks_FailClosedGuards(t *testing.T) {
	t.Run("empty_mandatory", func(t *testing.T) {
		inputs, stages := baseSyntheticStages(t)
		stages["mandatory"] = policySpace{}
		_, _, _, err := verifyBuildSelfChecks(inputs, stages)
		assertGuardExit3(t, err)
	})
	t.Run("empty_core_corporate", func(t *testing.T) {
		inputs, stages := baseSyntheticStages(t)
		inputs["core-company"] = policySpace{}
		_, _, _, err := verifyBuildSelfChecks(inputs, stages)
		assertGuardExit3(t, err)
	})
	t.Run("final_intersects_hard", func(t *testing.T) {
		inputs, stages := baseSyntheticStages(t)
		stages["P12"] = mustSpace(t, "198.51.100.0/24", "203.0.113.1/32", "2001:db8:1::/48")
		_, _, _, err := verifyBuildSelfChecks(inputs, stages)
		assertGuardExit3(t, err)
	})
	t.Run("final_intersects_global_guard", func(t *testing.T) {
		inputs, stages := baseSyntheticStages(t)
		stages["P10"] = mustSpace(t, "198.51.100.1/32")
		checks, _, _, err := verifyBuildSelfChecks(inputs, stages)
		assertGuardExit3(t, err)
		if checks.FinalDisjointGlobalGuard || checks.AllPassed {
			t.Fatal(checks)
		}
	})
	t.Run("final_intersects_private", func(t *testing.T) {
		inputs, stages := baseSyntheticStages(t)
		stages["P12"] = mustSpace(t, "198.51.100.0/24", "10.1.2.3/32", "2001:db8:1::/48")
		_, _, _, err := verifyBuildSelfChecks(inputs, stages)
		assertGuardExit3(t, err)
	})
}

func TestPreOverlaySHA256Python313(t *testing.T) {
	private := mustSpace(t, "10.0.0.0/8", "::ffff:0:0/96", "2001:db8::/32").toIPSetSpace()
	ru := mustSpace(t, "8.8.8.0/24", "2001:4860::/32").toIPSetSpace()
	// Python 3.13 ipaddress renders the mapped IPv6 network as ::ffff:0.0.0.0/96.
	const want = "01fef5f5e48c895a93244e87a93b59f7eb42ac277ae8b56d816dcec5cd54f53f"
	if got := PreOverlaySHA256(private, ru); got != want {
		t.Fatalf("pre-overlay SHA-256 = %s, want %s", got, want)
	}
}

func TestCoreBlockSnapshotBinding(t *testing.T) {
	raw, index, data, derived := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	write := func(root, name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for key, name := range replayFileBindings {
		if key == "hard-blocks" {
			write(derived, name)
			continue
		}
		write(raw, name)
	}
	for _, name := range registryFileBindings {
		write(data, name)
	}
	for _, name := range indexFileBindings {
		write(index, name)
	}
	snap, err := bindSnapshotFromDir(raw, index, data, "2026-12-10", true, derived)
	if err != nil {
		t.Fatal(err)
	}
	for key := range replayFileBindings {
		if _, present := snap.Files[key]; !present {
			t.Fatalf("missing Core snapshot binding for %s", key)
		}
	}
	hard := replayFileBindings["hard-blocks"]
	if err := os.Remove(filepath.Join(derived, hard)); err != nil {
		t.Fatal(err)
	}
	write(raw, hard)
	if _, err := bindSnapshotFromDir(raw, index, data, "2026-12-10", true, derived); err == nil {
		t.Fatal("Core snapshot accepted unbound fallback hard evidence")
	}
}
