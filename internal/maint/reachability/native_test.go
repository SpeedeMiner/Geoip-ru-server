package reachability

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability/vpntunnel"
)

func TestNativeReceiptAndIndependentConsensus(t *testing.T) {
	now := time.Now().UTC()
	target := Target{ID: "test", Domain: "example.com"}
	native := Observation{
		Source: SourceVPNGate, Tier: TierPrimary, Collector: "vpngate:native:vpn1",
		RUASN: 13238, EgressIP: "77.88.8.8", EgressCountry: "RU", EgressVerified: true, ObservedAt: now,
		Status: ObsReachable, TCP443: TCPCheckResult{Performed: true, Connected: true},
		TLSSNI: TLSCheckResult{Performed: true, HandshakeOK: true},
		HTTP:   HTTPCheckResult{Performed: true, Reachable: true, StatusCode: 200},
	}
	exit := vpntunnel.ExitIdentity{IP: native.EgressIP, Country: "RU", ASN: native.RUASN,
		MetadataURLs: []string{"https://ipinfo.io/json", "https://4.ident.me/json"}, BGPURL: "https://stat.ripe.net"}
	canary := vpntunnel.CanaryReceipt{
		RUURL: "https://ya.ru/", RUStatusCode: http.StatusOK,
		GlobalURL: "https://www.iana.org/", GlobalStatusCode: http.StatusMovedPermanently,
	}
	receipt := &vpntunnel.ExitReceipt{Before: exit, PreCanary: canary, PostCanary: canary, After: exit}
	globalping := native
	globalping.Source, globalping.Collector = SourceGlobalping, "globalping:Moscow:AS12389:0"
	globalping.RUASN, globalping.EgressIP = 12389, ""
	globalping.ControlOK = true

	for _, source := range []string{SourceVPNGate, SourceObratno} {
		native.Source = source
		native.Collector = source + ":native:vpn1"
		obs := sealNativeObservation(native, receipt)
		if !obs.ControlOK || obs.EvidenceSHA256 == "" || obs.ExitReceipt == nil || obs.EgressIP != exit.IP || obs.RUASN != exit.ASN {
			t.Fatalf("missing native evidence: %+v", obs)
		}
		got := EvaluateConsensus(target, []Observation{globalping, obs}, now)
		if got.Verdict != VerdictReachable || len(got.IndependentRUASNs) != 2 {
			t.Fatalf("expected independent consensus, got %+v", got)
		}
		sameASN := globalping
		sameASN.RUASN = obs.RUASN
		if got := EvaluateConsensus(target, []Observation{sameASN, obs}, now); got.Verdict == VerdictReachable {
			t.Fatal("same ASN reached consensus")
		}
	}

	native.Status, native.FailureLayer = ObsUnreachable, FailureIPLayerDenied
	for _, tc := range []struct {
		name string
		edit func(*vpntunnel.ExitReceipt)
	}{
		{"pre canary outside RU allowlist", func(r *vpntunnel.ExitReceipt) { r.PreCanary.RUURL = r.PreCanary.GlobalURL }},
		{"post canary outside global allowlist", func(r *vpntunnel.ExitReceipt) { r.PostCanary.GlobalURL = "https://unrelated.example/" }},
		{"post canary HTTP error", func(r *vpntunnel.ExitReceipt) { r.PostCanary.GlobalStatusCode = http.StatusInternalServerError }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badReceipt := *receipt
			tc.edit(&badReceipt)
			got := sealNativeObservation(native, &badReceipt)
			if got.Status != ObsUnknown || got.FailureLayer != FailureNone || got.ControlOK {
				t.Fatalf("degraded tunnel became target evidence: %+v", got)
			}
		})
	}
}

func TestNativeWorkerOutsideNamespaceReturnsUnknown(t *testing.T) {
	if vpntunnel.InNamespace(context.Background()) {
		t.Skip("test requires execution outside a VPN namespace")
	}
	request := nativeRequest{Source: SourceVPNGate, Targets: []Target{{Domain: "example.com"}}, Now: time.Now().UTC()}
	input, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := RunNativeWorker(context.Background(), bytes.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	var rows [][]Observation
	if err := json.Unmarshal(output.Bytes(), &rows); err != nil || len(rows) != 1 || len(rows[0]) != 1 {
		t.Fatalf("invalid worker reply %s, %v", output.String(), err)
	}
	if obs := rows[0][0]; obs.Status != ObsUnknown || obs.ControlOK || obs.EgressVerified {
		t.Fatalf("unexpected fallback: %+v", obs)
	}
}

func TestNativeConfigPreservesHTTPAdapterPriority(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()
	native := &NativeTunnel{Script: "/not/a/script"}
	target := Target{Domain: "example.com"}
	runner := Runner{Sources: []ProbeSource{
		&VPNGateSource{Native: native, AdapterURL: srv.URL},
		&ObratnoSource{Native: native, BaseURL: srv.URL},
	}}
	_ = runner.Run(context.Background(), []Target{target})
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected both HTTP adapters to be called, got %d calls", got)
	}
}
