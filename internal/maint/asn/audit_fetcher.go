package asn

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

type auditSourcePolicy struct {
	maxConcurrent       int
	minInterval         time.Duration
	endpointMinInterval time.Duration
	retry               bool
}

func auditSourceKey(host string) string {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "stat.ripe.net":
		return "ripestat"
	case "rdap.db.ripe.net":
		return "rdap"
	case "www.peeringdb.com", "peeringdb.com":
		return "peeringdb"
	case "internetdb.shodan.io":
		return "shodan"
	default:
		return ""
	}
}

func auditSourcePolicyForHost(host string) auditSourcePolicy {
	switch auditSourceKey(host) {
	case "ripestat":
		// RIPEstat permits eight concurrent requests per source IP. Keep this
		// process at four to leave headroom for other jobs sharing the IP.
		// https://stat.ripe.net/docs/data-api/ripestat-data-api
		return auditSourcePolicy{maxConcurrent: 4, retry: true}
	case "rdap":
		// RIPE Database publishes a limit of three simultaneous connections.
		// https://docs.db.ripe.net/RIPE-Database-Acceptable-Use-Policy/
		return auditSourcePolicy{maxConcurrent: 3, retry: true}
	case "peeringdb":
		// Anonymous PeeringDB access is limited to 20 requests/minute/IP.
		// Identical anonymous queries are limited to 2/minute.
		// https://docs.peeringdb.com/howto/work_within_peeringdbs_query_limits/
		return auditSourcePolicy{
			maxConcurrent:       1,
			minInterval:         3100 * time.Millisecond,
			endpointMinInterval: 30 * time.Second,
			retry:               false,
		}
	case "shodan":
		return auditSourcePolicy{maxConcurrent: 2, minInterval: 250 * time.Millisecond, retry: false}
	default:
		return auditSourcePolicy{retry: true}
	}
}

type auditRequestLimiter struct {
	slots               chan struct{}
	minInterval         time.Duration
	endpointMinInterval time.Duration
	mu                  sync.Mutex
	nextSlot            time.Time
	endpointNext        map[string]time.Time
}

func newAuditRequestLimiter(policy auditSourcePolicy) *auditRequestLimiter {
	limiter := &auditRequestLimiter{
		minInterval:         policy.minInterval,
		endpointMinInterval: policy.endpointMinInterval,
	}
	if policy.maxConcurrent > 0 {
		limiter.slots = make(chan struct{}, policy.maxConcurrent)
	}
	if policy.endpointMinInterval > 0 {
		limiter.endpointNext = map[string]time.Time{}
	}
	return limiter
}

func (l *auditRequestLimiter) acquire(ctx context.Context) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	if l.slots != nil {
		select {
		case l.slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if l.slots != nil {
				<-l.slots
			}
		})
	}
	return release, nil
}

func (l *auditRequestLimiter) wait(ctx context.Context, endpoint string) error {
	if l == nil || (l.minInterval <= 0 && l.endpointMinInterval <= 0) {
		return ctx.Err()
	}
	l.mu.Lock()
	now := time.Now()
	slot := now
	if l.minInterval > 0 && l.nextSlot.After(slot) {
		slot = l.nextSlot
	}
	if l.endpointMinInterval > 0 {
		if next := l.endpointNext[endpoint]; next.After(slot) {
			slot = next
		}
	}
	if l.minInterval > 0 {
		l.nextSlot = slot.Add(l.minInterval)
	}
	if l.endpointMinInterval > 0 {
		l.endpointNext[endpoint] = slot.Add(l.endpointMinInterval)
	}
	l.mu.Unlock()

	delay := time.Until(slot)
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

const (
	// DefaultAuditFetchMaxAttempts bounds transient retries for research HTTP fetches.
	DefaultAuditFetchMaxAttempts = 3
	// HardAuditFetchMaxAttempts caps caller-supplied retry counts.
	HardAuditFetchMaxAttempts = 4
	// DefaultAuditFetchRetryDelay is the base exponential backoff delay between retries.
	DefaultAuditFetchRetryDelay = 2 * time.Second
)

// AuditFetcher retains the 8s HTTP timeout, a 250ms global safety interval,
// successful-response caching and bounded retries. Source-specific limits
// additionally respect each upstream's published concurrency/rate policy.
func AuditFetcher(ctx context.Context, client *http.Client) auditJSONFetcher {
	return AuditFetcherWithRetry(ctx, client, DefaultAuditFetchMaxAttempts, DefaultAuditFetchRetryDelay)
}

// AuditFetcherWithRetry creates a rate-limited audit JSON fetcher with bounded
// exponential-backoff retries for transient network errors and HTTP 429/5xx.
func AuditFetcherWithRetry(ctx context.Context, client *http.Client, maxAttempts int, retryDelay time.Duration) auditJSONFetcher {
	if maxAttempts <= 0 {
		maxAttempts = DefaultAuditFetchMaxAttempts
	}
	if maxAttempts > HardAuditFetchMaxAttempts {
		maxAttempts = HardAuditFetchMaxAttempts
	}
	if retryDelay < 0 {
		retryDelay = 0
	}
	var cacheMu sync.RWMutex
	cache := map[string]map[string]any{}
	var paceMu sync.Mutex
	var nextSlot time.Time
	limiters := map[string]*auditRequestLimiter{
		"ripestat":  newAuditRequestLimiter(auditSourcePolicyForHost("stat.ripe.net")),
		"rdap":      newAuditRequestLimiter(auditSourcePolicyForHost("rdap.db.ripe.net")),
		"peeringdb": newAuditRequestLimiter(auditSourcePolicyForHost("www.peeringdb.com")),
		"shodan":    newAuditRequestLimiter(auditSourcePolicyForHost("internetdb.shodan.io")),
	}
	shodanBreaker := &shodanRunBreaker{}
	pause := func(delay time.Duration) error {
		if delay <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	reserveSlot := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		paceMu.Lock()
		now := time.Now()
		var wait time.Duration
		if now.Before(nextSlot) {
			wait = nextSlot.Sub(now)
			nextSlot = nextSlot.Add(250 * time.Millisecond)
		} else {
			nextSlot = now.Add(250 * time.Millisecond)
		}
		paceMu.Unlock()
		return pause(wait)
	}
	return func(endpoint string) (map[string]any, error) {
		cacheMu.RLock()
		doc, ok := cache[endpoint]
		cacheMu.RUnlock()
		if ok {
			return doc, nil
		}
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		key := auditSourceKey(parsed.Hostname())
		if key == "shodan" {
			if !shodanBreaker.Allow() {
				return nil, errShodanCircuitOpen
			}
			ip, err := netip.ParseAddr(strings.TrimPrefix(parsed.Path, "/"))
			if err != nil {
				return nil, err
			}
			limiter := limiters[key]
			release, err := limiter.acquire(ctx)
			if err != nil {
				return nil, err
			}
			defer release()
			if !shodanBreaker.Allow() {
				return nil, errShodanCircuitOpen
			}
			if err := limiter.wait(ctx, endpoint); err != nil {
				return nil, err
			}
			record, found, err := fetchShodanInternetDB(ctx, client, shodanBaseURL, shodanBreaker, ip)
			if err != nil {
				return nil, err
			}
			return map[string]any{"found": found, "tags": record.Tags}, nil
		}
		policy := auditSourcePolicyForHost(parsed.Hostname())
		limiter := limiters[key]
		for attempt := 0; attempt < maxAttempts; attempt++ {
			if err := reserveSlot(); err != nil {
				return nil, err
			}
			release, err := limiter.acquire(ctx)
			if err != nil {
				return nil, err
			}

			// A same-endpoint caller may have waited behind a successful fetch.
			// Recheck the cache before reserving another upstream request.
			cacheMu.RLock()
			doc, ok := cache[endpoint]
			cacheMu.RUnlock()
			if ok {
				release()
				return doc, nil
			}
			if err := limiter.wait(ctx, endpoint); err != nil {
				release()
				return nil, err
			}

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				release()
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "Geoip-ru-server-v42-audit/1.0")
			resp, requestErr := client.Do(req)
			retryable := requestErr != nil
			var responseErr error
			if requestErr == nil {
				const limit = 4 * 1024 * 1024
				raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && readErr == nil && len(raw) <= limit {
					doc, decodeErr := decodeStateJSON(raw)
					if decodeErr == nil {
						cacheMu.Lock()
						cache[endpoint] = doc
						cacheMu.Unlock()
						release()
						return doc, nil
					}
					retryable = true
				} else if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusTooManyRequests &&
					resp.StatusCode != http.StatusInternalServerError &&
					resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusServiceUnavailable &&
					resp.StatusCode != http.StatusGatewayTimeout {
					responseErr = fmt.Errorf("source HTTP %d", resp.StatusCode)
				} else {
					retryable = true
				}
			}
			release()
			if responseErr != nil {
				return nil, responseErr
			}
			if attempt+1 < maxAttempts && policy.retry && retryable {
				if err := pause(retryDelay * time.Duration(1<<attempt)); err != nil {
					return nil, err
				}
				continue
			}
			break
		}
		return nil, fmt.Errorf("audit source unavailable")
	}
}

func auditFetcher(ctx context.Context, client *http.Client) auditJSONFetcher {
	return AuditFetcher(ctx, client)
}
