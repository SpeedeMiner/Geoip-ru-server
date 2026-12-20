package maint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
)

type shodanTestTransport struct {
	target *url.URL
}

func (t shodanTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme, clone.URL.Host = t.target.Scheme, t.target.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func TestShodanAuditFetcherRunScope(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: shodanTestTransport{target: target}}
	fetch := auditFetcher(context.Background(), client)
	if _, err := fetch(shodanBaseURL + "/8.8.8.1"); err == nil {
		t.Fatal("expected HTTP error")
	}
	if _, err := fetch(shodanBaseURL + "/9.9.9.1"); !errors.Is(err, errShodanCircuitOpen) || calls.Load() != 1 {
		t.Fatalf("run breaker: %v calls %d", err, calls.Load())
	}
	nextRun := auditFetcher(context.Background(), client)
	if _, err := nextRun(shodanBaseURL + "/9.9.9.1"); err == nil || calls.Load() != 2 {
		t.Fatalf("new run: %v calls %d", err, calls.Load())
	}
}

func TestShodanSamples(t *testing.T) {
	got := selectShodanSampleIPv4([]string{"2001:db8::/32", "10.0.0.0/8", "100.64.0.0/10", "192.0.2.0/24", "9.9.9.9/32", "8.8.8.0/24", "8.8.8.0/24", "127.0.0.1/32"}, 2)
	if len(got) != 2 || got[0].String() != "8.8.8.1" || got[1].String() != "9.9.9.9" {
		t.Fatalf("samples: %v", got)
	}
}

func TestShodanBreaker(t *testing.T) {
	for _, status := range []int{404, 403, 429, 503, 200} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.Header.Get("Accept") != "application/json" {
					t.Error("missing accept")
				}
				if n == 1 {
					w.WriteHeader(status)
					if status == 200 {
						_, _ = fmt.Fprint(w, "{")
					}
					return
				}
				_, _ = fmt.Fprint(w, `{"tags":["VPN","vpn"],"ports":[443,80,443],"hostnames":["B","a","a"]}`)
			}))
			defer server.Close()
			b := &shodanRunBreaker{}
			ip := netip.MustParseAddr("8.8.8.1")
			_, found, err := fetchShodanInternetDB(context.Background(), server.Client(), server.URL, b, ip)
			if found {
				t.Fatal("unexpected first record")
			}
			if status == 404 {
				if err != nil || !b.Allow() {
					t.Fatalf("404: %v", err)
				}
				rec, found, err := fetchShodanInternetDB(context.Background(), server.Client(), server.URL, b, ip)
				if err != nil || !found || len(rec.Tags) != 1 || rec.Tags[0] != "vpn" || len(rec.Ports) != 2 || rec.Ports[0] != 80 || len(rec.Hostnames) != 2 || rec.Hostnames[0] != "a" || calls.Load() != 2 {
					t.Fatalf("record: %+v %v", rec, err)
				}
			} else {
				if err == nil || b.Allow() {
					t.Fatalf("breaker did not open: %v", err)
				}
				_, _, err = fetchShodanInternetDB(context.Background(), server.Client(), server.URL, b, ip)
				if !errors.Is(err, errShodanCircuitOpen) || calls.Load() != 1 {
					t.Fatalf("open breaker: %v calls %d", err, calls.Load())
				}
			}
		})
	}
}

func TestShodanNetworkFailure(t *testing.T) {
	b := &shodanRunBreaker{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := fetchShodanInternetDB(ctx, http.DefaultClient, "http://127.0.0.1:1", b, netip.MustParseAddr("8.8.8.1"))
	if err == nil || b.Allow() {
		t.Fatalf("network failure: %v", err)
	}
}

func TestShodanNoRedirect(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	b := &shodanRunBreaker{}
	_, _, err := fetchShodanInternetDB(context.Background(), server.Client(), server.URL, b, netip.MustParseAddr("8.8.8.1"))
	if err == nil || calls.Load() != 1 || !b.Allow() {
		t.Fatalf("redirect: %v", err)
	}
}
