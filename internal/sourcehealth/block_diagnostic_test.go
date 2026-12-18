package sourcehealth

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCoreBlockDiagnosticState(t *testing.T) {
	ref, digest := strings.Repeat("a", 40), strings.Repeat("b", 64)
	tag, healthyTag := "geoip-v41-snapshot-123.1", "geoip-v41-snapshot-122.1"
	observed, healthy := strings.Repeat("c", 64), strings.Repeat("d", 64)
	prior := map[string]json.RawMessage{
		"source_health": json.RawMessage(`{"contract":"F-043-v2","advisory_status":"DEGRADED","advisory_baselines":{"antifilter-ip.lst":{"last_observed_sha256":"` + observed + `","last_healthy_sha256":"` + healthy + `","last_healthy_snapshot":"` + healthyTag + `"}}}`),
	}
	want := blockDiagnosticState{Release: ref, Tag: tag, PolicySHA: digest, ObservedSHA: observed, HealthySHA: healthy, HealthyTag: healthyTag}
	if got := carryBlockDiagnosticState(false, prior, ref, tag, digest); got != want {
		t.Fatalf("historical diagnostic reference: %+v", got)
	}
	bound := map[string]json.RawMessage{}
	if err := bindBlockDiagnosticState("bind", bound, want); err != nil {
		t.Fatal(err)
	}
	if err := bindBlockDiagnosticState("check", bound, want); err != nil {
		t.Fatal(err)
	}
	// A later Core generation is not a new observation or a recovery.
	if got := carryBlockDiagnosticState(true, bound, strings.Repeat("e", 40), "geoip-v41-snapshot-124.1", strings.Repeat("f", 64)); got != want {
		t.Fatalf("Core advanced historical diagnostic state: %+v", got)
	}
	if err := bindBlockDiagnosticState("bind", bound, want); err == nil {
		t.Fatal("preexisting diagnostic state accepted at bind")
	}
	mutated := want
	mutated.HealthyTag = tag
	if err := bindBlockDiagnosticState("check", bound, mutated); err == nil {
		t.Fatal("substituted historical diagnostic state accepted")
	}
	bound[blockDiagnosticField] = json.RawMessage(`{"historical_release_sha":"invalid"}`)
	if got := carryBlockDiagnosticState(true, bound, ref, tag, digest); got != (blockDiagnosticState{}) {
		t.Fatalf("malformed state not unavailable: %+v", got)
	}
	if got := carryBlockDiagnosticState(true, nil, ref, tag, digest); got != (blockDiagnosticState{}) {
		t.Fatalf("missing state not unavailable: %+v", got)
	}
	if err := bindBlockDiagnosticState("bind", map[string]json.RawMessage{}, blockDiagnosticState{}); err != nil {
		t.Fatalf("unavailable diagnostics blocked binding: %v", err)
	}
	// Old historical policies without F-043 metadata retain only an anchor.
	if got := carryBlockDiagnosticState(false, nil, ref, tag, digest); !got.validAnchor() || got.validBaseline() {
		t.Fatalf("invented historic baseline: %+v", got)
	}
}
