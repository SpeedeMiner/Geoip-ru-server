package routeviews

import (
	"context"
	"net/netip"
	"testing"
)

func TestRequestBudget(t *testing.T) {
	check := NewCheck(context.Background())
	check.requests = MaxRequests
	status, _ := check.Classify(netip.MustParsePrefix("8.8.8.0/24"), 123)
	if status != Unknown {
		t.Fatal(status)
	}
}
