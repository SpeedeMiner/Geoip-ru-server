package policy

import (
	"net/netip"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestP10RegionalResourcesDoNotProtectGlobalOrigins(t *testing.T) {
	// AWS-only routes are inside regional RIR resources. The regional
	// Akamai cache is inside a global provider aggregate.
	aws := policyTestSpace("31.223.192.0/21", "193.176.179.0/24")
	cache := policyTestSpace("2.16.20.0/24")
	inputs := policyInputs{
		"selected-regional":        aws.union(cache),
		"regional-resources":       aws,
		"regional-origins":         cache,
		"global-providers":         aws.union(policyTestSpace("2.16.0.0/16")),
		"global-origin-exceptions": cache,
	}
	result, err := computeAuthoritativePolicy(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	requirePolicySpace(t, result.stages["P10"], "31.223.192.0/21", "193.176.179.0/24")
	requirePolicySpace(t, result.stages["P12"], "2.16.20.0/24")
	stages := make(map[string]ipset.Space)
	for name, space := range result.stages {
		stages[name] = space.toIPSetSpace()
	}
	build := BuildResult{inputs: inputs, Stages: stages}
	if !build.ProtectedEligible()["regional-resources"].IsEmpty() {
		t.Fatal("guarded regional resources cannot count as protected coverage")
	}
	shadow := reconstructCoreGuardMasks(inputs, aws.union(cache).toIPSetSpace())
	added, removed := shadow.P10.Diff(stages["P10"])
	if !added.IsEmpty() || !removed.IsEmpty() {
		t.Fatal("P10 reconstruction differs from policy")
	}
}

func TestP10RequiresStrongNonSetRISForConflict(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	key := risKey{prefix: prefix, asn: 12389}
	set := risKey{prefix: prefix, asn: 0}
	index := policyBGP{
		providers: []netip.Prefix{prefix},
		conflicts: []risKey{key, set},
		ris:       map[risKey]risPeerCount{set: {small: 10}},
	}
	_, exceptions := index.guardInputs(true)
	requirePolicySpace(t, exceptions)
	index.ris[key] = risPeerCount{small: 4}
	_, exceptions = index.guardInputs(true)
	requirePolicySpace(t, exceptions)
	index.ris[key] = risPeerCount{small: 5}
	_, exceptions = index.guardInputs(true)
	requirePolicySpace(t, exceptions, prefix.String())
}

func TestRIRRegionalOriginsIncludeStrongRIS(t *testing.T) {
	var rir policyRIR
	for i := range rir.asns {
		rir.asns[i] = make(map[uint32]bool)
	}
	index := policyBGP{
		targets:      make(map[uint32]bool),
		observations: make(map[uint32][]netip.Prefix),
		ris:          make(map[risKey]risPeerCount),
	}
	for i := uint32(1); i <= 25; i++ {
		asn := 64500 + i
		index.targets[asn] = true
		rir.asns[0][asn] = true
		rir.asns[1][asn] = true
		rir.asns[2][asn] = true
		if i < 25 {
			index.observations[asn] = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}
	}
	rir.resources[0] = policyTestSpace("192.0.2.0/24")
	rir.resources[1] = policyTestSpace("198.51.100.0/24")
	rir.resources[2] = policyTestSpace("203.0.113.0/24")
	prefix := netip.MustParsePrefix("2.16.20.0/24")
	key := risKey{prefix: prefix, asn: 64525}
	index.ris[key] = risPeerCount{small: 4}
	origins := policyOrigins{company: map[uint32]string{}, static: map[netip.Prefix]uint32{}}
	if _, status, err := deriveRIRPolicyInputs(index, origins, []policyRIR{rir}, -1); err != nil || status != "requires_builder_hook" {
		t.Fatalf("weak RIS must not count as active: %s, %v", status, err)
	}
	index.ris[key] = risPeerCount{small: 5}
	inputs, status, err := deriveRIRPolicyInputs(index, origins, []policyRIR{rir}, -1)
	if err != nil || status != "measured" {
		t.Fatalf("strong RIS must count as active: %s, %v", status, err)
	}
	requirePolicySpace(t, inputs["regional-origins"].intersect(policyTestSpace(prefix.String())), prefix.String())
	requirePolicySpace(t, inputs["selected-regional"].intersect(policyTestSpace(prefix.String())))
	for _, cidr := range []string{"12.0.0.0/7", "3000::/11", "2400::/12", "8.0.0.0/8"} {
		p := netip.MustParsePrefix(cidr)
		index.ris[risKey{prefix: p, asn: 64525}] = risPeerCount{small: 5}
	}
	inputs, status, err = deriveRIRPolicyInputs(index, origins, []policyRIR{rir}, -1)
	if err != nil || status != "measured" {
		t.Fatalf("derive regional inputs: %s, %v", status, err)
	}
	for _, cidr := range []string{"12.0.0.0/7", "3000::/11"} {
		requirePolicySpace(t, inputs["regional-origins"].intersect(policyTestSpace(cidr)))
	}
	for _, cidr := range []string{"2400::/12", "8.0.0.0/8"} {
		requirePolicySpace(t, inputs["regional-origins"].intersect(policyTestSpace(cidr)), cidr)
	}
	for k := range index.ris {
		delete(index.ris, k)
	}
	index.targets[65000] = true
	origins.company[65000] = "core"
	index.ris[risKey{prefix: prefix, asn: 65000}] = risPeerCount{small: 5}
	if _, status, err := deriveRIRPolicyInputs(index, origins, []policyRIR{rir}, -1); err != nil || status != "requires_builder_hook" {
		t.Fatalf("nonregional core RIS must not count as active: %s, %v", status, err)
	}
	delete(index.ris, risKey{prefix: prefix, asn: 65000})
	index.observations[65000] = []netip.Prefix{prefix}
	origins.company[65000] = "shared"
	if _, status, err := deriveRIRPolicyInputs(index, origins, []policyRIR{rir}, -1); err != nil || status != "requires_builder_hook" {
		t.Fatalf("nonregional SHARED_INFRA must not count as active: %s, %v", status, err)
	}
}
