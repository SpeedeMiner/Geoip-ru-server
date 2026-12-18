package maint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/routeviews"
)

func TestRouteViewsVisibility(t *testing.T) {
	prefix := netip.MustParsePrefix("2a09:7c47::/32")
	for _, tc := range []struct {
		name, body, want string
		code             int
		timeout          bool
	}{
		{"visible", `[{"prefix":"2a09:7c47::/32","origin_asn":33993,"reporting_peers":[{"collector":"rv6"}]}]`, routeviews.VisibilityDip, 200, false},
		{"absent", `[]`, routeviews.ConfirmedWithdrawal, 200, false},
		{"other-origin", `[{"prefix":"2a09:7c47::/32","origin_asn":123,"reporting_peers":[{"collector":"rv6"}]}]`, routeviews.ConfirmedWithdrawal, 200, false},
		{"timeout", "", routeviews.Unknown, 200, true},
		{"unavailable", "", routeviews.Unknown, 503, false},
		{"invalid", `null`, routeviews.Unknown, 200, false},
		{"covering", `[{"prefix":"::/0","origin_asn":33993,"reporting_peers":[{"collector":"rv6"}]}]`, routeviews.Unknown, 200, false},
		{"no-peers", `[{"prefix":"2a09:7c47::/32","origin_asn":33993,"reporting_peers":[]}]`, routeviews.Unknown, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/guest/prefix/2a09:7c47::/32" || r.URL.Query().Get("strict-match") != "yes" {
					t.Errorf("unexpected request %s", r.URL.String())
				}
				if tc.timeout {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(tc.code)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			check := routeviews.NewCheck(ctx)
			check.BaseURL = srv.URL + "/guest/prefix/"
			check.Client.Timeout = 50 * time.Millisecond
			got, _ := check.Classify(prefix, 33993)
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestWeakRISReviewQueue(t *testing.T) {
	p := netip.MustParsePrefix("2a09:7c47::/32")
	entries := []operatorEntry{{Prefix: p, ASN: 33993}}
	index := bgpindex.OperatorOrigins{
		WeakRIS: map[netip.Prefix]map[uint32]int64{p: {33993: 1}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"prefix":"2a09:7c47::/32","origin_asn":33993,"reporting_peers":[{"collector":"rv6"}]}]`)
	}))
	defer srv.Close()
	check := routeviews.NewCheck(context.Background())
	check.BaseURL = srv.URL + "/guest/prefix/"
	findings := operatorDrift(entries, index)
	queue := annotateWeakRIS(entries, index, findings, check)
	if len(queue) != 1 || queue[0]["visibility_status"] != routeviews.VisibilityDip || queue[0]["ris_peers"] != int64(1) {
		t.Fatalf("unexpected queue: %v", queue)
	}
	index.RIS = map[netip.Prefix][]uint32{p: {33993}}
	if queue := annotateWeakRIS(entries, index, operatorDrift(entries, index), check); len(queue) != 0 {
		t.Fatal(queue)
	}
}
