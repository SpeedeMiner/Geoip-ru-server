package audit

import (
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestBlockProfileDeltas(t *testing.T) {
	a := mustSpace(t, "192.0.2.0/26", "2001:db8::/122")
	b := mustSpace(t, "192.0.2.64/26", "2001:db8::40/122")
	before := map[string]ipset.Space{"P08": a}
	after := map[string]ipset.Space{"P08": a}
	if _, ok := blockProfileDeltas(before, after, []string{"P08"}); !ok {
		t.Fatal("equal coverage rejected")
	}
	after["P08"] = b
	deltas, ok := blockProfileDeltas(before, after, []string{"P08"})
	if ok || deltas["P08"].IPv4.AddedAddresses != "64" || deltas["P08"].IPv6.RemovedAddresses != "64" {
		t.Fatalf("equal-count shifted coverage accepted: %+v", deltas)
	}
	delete(after, "P08")
	if _, ok := blockProfileDeltas(before, after, []string{"P08"}); ok {
		t.Fatal("missing stage accepted")
	}
}
