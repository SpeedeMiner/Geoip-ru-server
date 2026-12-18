package routeviews

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

const (
	VisibilityDip       = "COLLECTOR_VISIBILITY_DIP"
	ConfirmedWithdrawal = "CONFIRMED_WITHDRAWAL"
	Unknown             = "UNKNOWN"
	MaxRequests         = 16
	RunBudget           = 35 * time.Second
	Timeout             = 4 * time.Second
	maxBody             = 1 << 20
)

// Check is scoped to one audit. Guest requests are serialized and
// spaced at least one second apart. Exhausted budgets remain unknown.
type Check struct {
	Client   *http.Client
	BaseURL  string
	deadline context.Context
	requests int
	next     time.Time
}

func NewCheck(ctx context.Context) *Check {
	return &Check{
		Client: &http.Client{
			Timeout: Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		BaseURL:  "https://api.routeviews.org/guest/prefix/",
		deadline: ctx,
	}
}

// Classify checks the exact prefix/origin pair. Covering routes and other
// origins do not confirm the expected announcement.
func (c *Check) Classify(prefix netip.Prefix, asn uint32) (string, string) {
	if !prefix.IsValid() || prefix != prefix.Masked() || asn == 0 || c.requests >= MaxRequests {
		return Unknown, "INVALID_TARGET_OR_REQUEST_BUDGET"
	}
	if delay := time.Until(c.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-c.deadline.Done():
			return Unknown, "TIME_BUDGET_EXCEEDED"
		}
	}
	if c.deadline.Err() != nil {
		return Unknown, "TIME_BUDGET_EXCEEDED"
	}
	req, err := http.NewRequestWithContext(c.deadline, http.MethodGet, c.BaseURL+prefix.String()+"?strict-match=yes", nil)
	if err != nil {
		return Unknown, "INVALID_REQUEST"
	}
	c.requests++
	c.next = time.Now().Add(time.Second)
	resp, err := c.Client.Do(req)
	if err != nil {
		return Unknown, "API_ERROR_OR_TIMEOUT"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Unknown, fmt.Sprintf("HTTP_%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return Unknown, "INVALID_RESPONSE_BODY"
	}
	var rows []struct {
		Prefix string `json:"prefix"`
		Origin uint32 `json:"origin_asn"`
		Peers  []struct {
			Collector string `json:"collector"`
		} `json:"reporting_peers"`
	}
	if err := json.Unmarshal(body, &rows); err != nil || rows == nil {
		return Unknown, "INVALID_RESPONSE_JSON"
	}
	found := false
	for _, row := range rows {
		p, err := netip.ParsePrefix(row.Prefix)
		if err != nil || p != prefix || row.Origin == 0 || len(row.Peers) == 0 {
			return Unknown, "INVALID_ROUTE"
		}
		for _, peer := range row.Peers {
			if peer.Collector == "" {
				return Unknown, "INVALID_ROUTE"
			}
		}
		found = found || row.Origin == asn
	}
	if found {
		return VisibilityDip, "EXACT_PREFIX_ORIGIN_IN_ROUTEVIEWS"
	}
	return ConfirmedWithdrawal, "EXACT_PREFIX_ORIGIN_ABSENT_IN_ROUTEVIEWS"
}
