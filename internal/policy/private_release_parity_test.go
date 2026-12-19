package policy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestPrivateReleaseParity binds the reconstructed PRIVATE space to a retained
// release and its exported IANA observations. Set GEOIP_TEST_SING_BOX to also
// decompile the retained SRS during the test rather than using its JSON export.
func TestPrivateReleaseParity(t *testing.T) {
	dir := filepath.Join("testdata", "private-parity")
	snap := policySnapshot{Files: map[string]policyInputFile{}}
	// From immutable snapshot 50529921638.1, registry archive SHA-256
	// 11df2b8e3d4134aa3f16610eae68a2d2d465b823a3e4886cf062f0b8bd24499a.
	wantSHA := map[string]string{
		"iana-v4": "eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b",
		"iana-v6": "bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66",
	}
	for _, family := range []string{"iana-v4", "iana-v6"} {
		path := filepath.Join(dir, family+".csv")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(raw))
		if digest != wantSHA[family] {
			t.Fatalf("%s fixture digest: %s", family, digest)
		}
		snap.Files[family] = policyInputFile{path, digest}
	}
	actual, _, err := readPolicyPrivate(snap)
	if err != nil {
		t.Fatal(err)
	}
	srs := filepath.Join(dir, "geoip_PRIVATE.srs")
	raw, err := os.ReadFile(srs)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != "b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4" {
		t.Fatalf("release SRS digest: %s", got)
	}
	jsonPath := filepath.Join(dir, "geoip_PRIVATE.json")
	if binary := os.Getenv("GEOIP_TEST_SING_BOX"); binary != "" {
		jsonPath = filepath.Join(t.TempDir(), "private.json")
		output, err := exec.Command(binary, "rule-set", "decompile", srs, "-o", jsonPath).CombinedOutput()
		if err != nil {
			t.Fatalf("decompile: %v: %s", err, output)
		}
	}
	raw, err = os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version int `json:"version"`
		Rules   []struct {
			CIDRs []string `json:"ip_cidr"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || len(doc.Rules) != 1 {
		t.Fatal("unexpected SRS export")
	}
	var prefixes []netip.Prefix
	for _, item := range doc.Rules[0].CIDRs {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			t.Fatal(err)
		}
		prefixes = append(prefixes, p)
	}
	expected := policySpaceFromPrefixes(prefixes)
	if !actual.subtract(expected).empty() || !expected.subtract(actual).empty() {
		t.Fatal("PRIVATE differs from retained release")
	}
	result := actual.toIPSetSpace()
	if result.V4.Count() != "592708862" || result.V6.Count() != "4325545831231176725068219651071148031" {
		t.Fatalf("unexpected counts: %s %s", result.V4.Count(), result.V6.Count())
	}
}
