package clientdns

import (
	"sync"
	"testing"
)

func TestSocksAndDNSLoopbackServers(t *testing.T) {
	var mu sync.Mutex
	var deliveries []delivery
	var queries []dnsQuery

	port, stop, err := startSocksServer("direct", &mu, &deliveries)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := socksRequest(port, "77.88.8.8"); err != nil {
		t.Fatalf("socksRequest: %v", err)
	}
	if len(deliveries) != 1 || deliveries[0].lane != "direct" || deliveries[0].dest != "77.88.8.8" {
		t.Fatalf("unexpected deliveries: %+v", deliveries)
	}

	dnsPort, stopDNS, err := startDNSServer(&mu, &queries)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDNS()
	if dnsPort <= 0 {
		t.Fatalf("expected positive DNS port, got %d", dnsPort)
	}
}
