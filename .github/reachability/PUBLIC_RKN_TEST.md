# RKN Test public domain evidence (advisory only)

Reviewed 2026-12-11. Related findings: F-031, F-035, F-038; this
additional source does not close the original signed RF evidence findings.
Separate from Cheburcheck, OONI, Globalping, production build, daily review,
publication and signed RF evidence inbox.

Sources:
- API contract: https://rkn-test.ru/api-docs
- Vantage limitations: https://rkn-test.ru/faq
- Terms (dated 2026-08-08): https://rkn-test.ru/terms
- API pricing/registration wording: https://rkn-test.ru/

The documented GET /api/check?domain=... initiates a domain diagnostic
through a Russian proxy. The FAQ specifies one operator; no independent
access ASN, stable probe identity, measurement ID or matched foreign control
is supplied. The JSON example gives DPI flag, HTTP code, response time/size,
registry flag/source, an IP and IP-blocked flag, overall status, cached flag
and checked_at without timezone. The IP is reported metadata, not a bound
connection destination. The registry flag comes from rublacklist.net and
cannot corroborate the same underlying source independently.

All reports have routing_verdict=UNKNOWN, reachability=UNKNOWN,
attested=false, eligible_for_signed_quorum=false and
independent_vantage_count=0. Reported available/blocked/partial is not a
routing verdict, verified blocking or reachability across Russia. No
inference of separate DNS/TCP/TLS/HTTP results from aggregate DPI flags.
The documented timestamp is naive: keep the reported string, leave
measurement_time=null, do not assign a timezone or assume freshness.
Cached observations are not independent measurements. Even uncached reports
lack a verifiable measurement timestamp and identity. No production consumers,
HOLD extension, registry update, signed evidence or publication.

## Activation and limits

No active requests on pull_request; offline fixtures and a CLI no-target
smoke run only. The isolated manual diagnostic workflow is main-only.
There is no schedule, automatic discovery, retry, pagination, credential,
paid API fallback, quota rotation or alternate provider IP. Documentation and
terms advertise 5 requests/hour and 15/day per client IP, 15-minute caching;
the home page also mentions API access in paid tariffs and API keys.
Actual anonymous API availability and permitted retention/redistribution
have not been verified. Stop on any error, including 401/403/429.

Before enabling, administrator must verify the free API is applicable,
accept the terms and confirm permission to send the specific domain and
retain its normalized result in GitHub Actions artifacts (potentially public).
Only operator-approved service domains with ownership, consent or documented
permission for public checks may be included. Example schema (not target
approval):

    [{"id":"service","domain":"example.org"}]

Set repository variable V42_APPROVED_RKN_TEST_TARGETS to the approved JSON
array (maximum 6 entries / 8192 bytes; exact lower-case ASCII domain or
punycode; no IP, CIDR, URL, wildcard, arbitrary port or ASN). Set
V42_RKN_TEST_OPT_IN=yes only after the checks above. Run the diagnostic
workflow with one inventory target ID. Missing opt-in or unknown ID:
SKIPPED without network requests. Invalid inventory: UNKNOWN.
No target is configured by this PR.

One GET at most per invocation; fixed HTTPS origin, no redirects or proxy,
128 KiB response cap, 40s socket timeout and 50s watchdog. Workflow concurrency
serializes runs but does not enforce the provider's rolling per-IP limits
across runners; operator must respect both limits and shared quota. No
automatic retry. A 429 terminates the attempt. No raw provider messages,
response body, cookies, keys or arbitrary JSON fields retained. Normalized
report artifact retention 14 days. Contradictory or malformed data fails
closed. Private reported IPs rejected.

## Verification

    python3 -m py_compile .github/scripts/v42_public_rkn_test.py .github/scripts/test_v42_public_rkn_test.py
    python3 -m unittest discover -s .github/scripts -p 'test_v42_public_rkn_test.py' -v

Real API check requires an approved target and explicit activation; offline
tests use synthetic documented-shaped responses. No measured coverage delta
is implied by diagnostic isolation. Rollback via git revert of a future
squash commit in a separate PR; no direct main/release/cdn writes.
