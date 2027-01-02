package maint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditSourcePolicies(t *testing.T) {
	tests := []struct {
		host             string
		key              string
		maxConcurrent    int
		minInterval      time.Duration
		endpointInterval time.Duration
		retry            bool
	}{
		{"stat.ripe.net", "ripestat", 4, 0, 0, true},
		{"rdap.db.ripe.net", "rdap", 3, 0, 0, true},
		{"www.peeringdb.com", "peeringdb", 1, 3100 * time.Millisecond, 30 * time.Second, false},
		{"peeringdb.com", "peeringdb", 1, 3100 * time.Millisecond, 30 * time.Second, false},
		{"dns.google", "", 0, 0, 0, true},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			if got := auditSourceKey(test.host); got != test.key {
				t.Fatalf("source key = %q, want %q", got, test.key)
			}
			got := auditSourcePolicyForHost(test.host)
			if got.maxConcurrent != test.maxConcurrent || got.minInterval != test.minInterval ||
				got.endpointMinInterval != test.endpointInterval || got.retry != test.retry {
				t.Fatalf("policy = %+v", got)
			}
		})
	}
}

func TestAuditRequestLimiterConcurrencyAndIntervals(t *testing.T) {
	t.Run("concurrency", func(t *testing.T) {
		limiter := newAuditRequestLimiter(auditSourcePolicy{maxConcurrent: 3})
		var active, peak atomic.Int32
		var wg sync.WaitGroup
		entered := make(chan struct{}, 12)
		proceed := make(chan struct{})
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				release, err := limiter.acquire(context.Background())
				if err != nil {
					t.Errorf("acquire: %v", err)
					return
				}
				n := active.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				entered <- struct{}{}
				<-proceed
				active.Add(-1)
				release()
			}()
		}
		for i := 0; i < 3; i++ {
			<-entered
		}
		close(proceed)
		wg.Wait()
		if got := peak.Load(); got != 3 {
			t.Fatalf("peak concurrent requests = %d, want 3", got)
		}
	})

	t.Run("host and identical-endpoint pacing", func(t *testing.T) {
		const hostInterval = 20 * time.Millisecond
		const endpointInterval = 35 * time.Millisecond
		limiter := newAuditRequestLimiter(auditSourcePolicy{
			maxConcurrent:       1,
			minInterval:         hostInterval,
			endpointMinInterval: endpointInterval,
		})
		ctx := context.Background()
		now := time.Unix(0, 0)
		limiter.now = func() time.Time { return now }
		var delay time.Duration
		limiter.sleep = func(ctx context.Context, d time.Duration) error {
			delay = d
			now = now.Add(d)
			return ctx.Err()
		}
		for _, test := range []struct {
			endpoint string
			want     time.Duration
		}{
			{"https://www.peeringdb.com/api/net?asn=1", 0},
			{"https://www.peeringdb.com/api/net?asn=2", hostInterval},
			{"https://www.peeringdb.com/api/net?asn=2", endpointInterval},
		} {
			delay = 0
			release, err := limiter.acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := limiter.wait(ctx, test.endpoint); err != nil {
				release()
				t.Fatal(err)
			}
			release()
			if delay != test.want {
				t.Fatalf("wait for %s = %s, want %s", test.endpoint, delay, test.want)
			}
		}
	})
}

type auditRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f auditRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuditFetcherDoesNotRetryAnonymousPeeringDBFailure(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "temporary upstream failure", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	target := strings.TrimPrefix(server.URL, "http://")
	client := &http.Client{Transport: auditRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		copyReq := req.Clone(req.Context())
		copyURL := *req.URL
		copyURL.Scheme = "http"
		copyURL.Host = target
		copyReq.URL = &copyURL
		copyReq.Host = target
		return http.DefaultTransport.RoundTrip(copyReq)
	})}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	started := time.Now()
	_, err := auditFetcher(ctx, client)("https://www.peeringdb.com/api/net?asn=64512")
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("expected PeeringDB outage to be reported")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("PeeringDB requests = %d, want one attempt", got)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("PeeringDB retry suppression took %s; expected prompt return", elapsed)
	}
	if strings.Contains(err.Error(), "context deadline") {
		t.Fatalf("unexpected context timeout: %v", err)
	}
}

func TestAuditRequestLimiterCancellationReleasesSlot(t *testing.T) {
	limiter := newAuditRequestLimiter(auditSourcePolicy{maxConcurrent: 1})
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := limiter.acquire(ctx); err == nil {
		t.Fatal("expected waiting acquire to be cancelled")
	}
	release()

	releaseNext, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatalf("slot was not released after cancellation: %v", err)
	}
	releaseNext()
}

func TestAuditRequestLimiterWaitHonorsCancelledContext(t *testing.T) {
	limiter := newAuditRequestLimiter(auditSourcePolicy{minInterval: time.Second})
	if err := limiter.wait(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := limiter.wait(ctx, "two"); err == nil {
		t.Fatal("expected paced wait to be cancelled")
	}
}
