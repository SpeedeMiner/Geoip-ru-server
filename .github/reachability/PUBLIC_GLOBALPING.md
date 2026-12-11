# Public Multi-Vantage Reachability: Globalping (diagnostic only)

No private probes, VPS, VPN credentials or signing keys are required.
The manual workflow v42-public-globalping.yml is separate from publication,
daily maintenance, signed RF evidence and VPN profile handling.

- Configure repository variable V42_APPROVED_PROBE_TARGETS using the exact
  target inventory format in EXACT_PROBE.md (1–6 approved IPv4 service
  endpoints; only TCP/443). List only services for which measurement is
  authorized; public addressing by itself is not authorization.
- Run the workflow on main with one inventory target ID. No arbitrary
  address, port, CIDR traversal, hostname resolution or IPv6 probing.
- The fixed Globalping HTTPS API lists online probes, selects up to three
  reported RU eyeball-network ASNs with distinct reported network names,
  plus one DE control, and submits one TCP ping packet per selected probe.
  RU inventory and returned results reject datacenter-network tags;
  the API supports positive tag filters, not cryptographic identity or a
  pinned probe ID. No fallback to RU datacenter probes; fewer than two RU selections or
  missing DE means no measurement submission. Maximum four tests in P1-only mode.
- No token or paid credits; no POST retry, no redirect or environment
  proxy. Result polling is bounded; HTTP/API failures, missing probes
  and incomplete results cannot produce a routing decision. A creation
  response must confirm the exact selected count; no further polling if
  the count differs. At most ten polls, two seconds apart. Measurement
  timestamps must be consistent with the current submission (60 seconds
  clock-skew allowance); inconsistent packet loss or timing statistics
  invalidate the diagnostic. The API allows 250 unauthenticated tests/hour,
  50 probes/measurement, and at most two result requests/second. No retry
  or quota escalation. P1-only mode requests at most four tests.
  On the Linux workflow the collection deadline is 210 seconds, leaving
  time to write UNKNOWN before the outer watchdog. An empty inventory
  or unapproved target ID is SKIPPED without any API call.
- Only sanitized result.json is retained (14 days). No rawOutput, probe
  coordinates, DNS resolvers or provider inventory dumps. The target
  and measurement ID are visible in the public measurement system.
- TCP_REPLY_OBSERVED means a TCP ping reply, not a verified TLS or HTTP
  service or even necessarily a successful application connection.
  NO_TCP_REPLY_OBSERVED is not proof of censorship or a subnet verdict.
  The DE comparison is a simultaneous diagnostic control, not attestation.
- OBSERVED indicates complete diagnostic rows, never a positive routing
  verdict. Every report has routing_verdict UNKNOWN, attested false,
  eligible_for_signed_quorum false. Globalping tags and ASN/network names
  are reported metadata, not verified subscriber identities.
  Different names/ASNs need not mean independent organizations.
- No automatic consumption of this report in production, no changes
  to DIRECT/PROXY, HOLD, state, registries or published DAT/SRS/MRS.
  No daily scheduling, cross-source corroboration or repeat-window quorum.
  P4 extended measurements require a separate authorization below.

VPN Gate and VPN Obratno remain separate from this workflow; they use
the same underlying volunteer infrastructure and cannot be counted as
independent sources merely because their catalog URLs differ.

API: https://globalping.io/docs/api.globalping.io
Specification: https://github.com/jsdelivr/globalping/tree/master/public/v1
Terms: https://globalping.io/terms/terms-of-use

## P4 extended service measurements (explicit opt-in)

P1 remains TCP/443-only if V42_APPROVED_GLOBALPING_SERVICE_TARGETS is unset.
Set that separate repository variable to the same exact inventory tuple(s) only
when the operator has explicit authorization for HTTPS HEAD / on the pinned
IPv4:443 with that hostname and DNS A/AAAA queries for the approved hostname.
No new credentials. No approval/matching hostname means SKIPPED, no API calls.
Do not put credentials, private hostnames or arbitrary domains in the inventory.

The extended report uses v42-public-globalping-v2. Its TCP observations are
EXACT_IP; HTTPS uses an IP target, request.host and HEAD / on port 443; DNS
A and AAAA use DOMAIN_LEVEL and the probe default system resolver. The public
OpenAPI schema describes request.host as HTTP Host, not an independent SNI
parameter. The upstream probe implementation uses it for TLS servername as
well as Host and opens the connection to the IP target. Its Undici Client
uses a single dispatch, without redirect handling. See upstream
[HTTP handler](https://github.com/jsdelivr/globalping-probe/blob/master/src/command/handlers/http/undici.ts)
(blob d8737c74b015662394526154531f7aa96eddfcdf) and
[API schema](https://github.com/jsdelivr/globalping/blob/master/public/v1/components/schemas.yaml)
(blob 880bb6e381ea0b025d3fc9736fffea1f7d730442).
This is implementation evidence, not per-probe version or SNI attestation.
HTTPS response evidence requires matching reported resolvedAddress, request
options, completed TCP/TLS timings and reported certificate authorization
plus conservative DNS SAN matching. The upstream probe uses
rejectUnauthorized=false; certificate errors remain distinct, never valid
service reachability. A 3xx response is recorded, never followed by our
adapter; no Location, body, certificate or resolver address is retained.
No standalone TLS, HTTP/80, arbitrary path/header/resolver, domain-targeted
HTTPS (which could contact unapproved IPs), or IPv6 transport is attempted.
DNS answer counts and approved IPv4 presence are kept separately; AAAA
presence never proves IPv6 connectivity. Probe errors and ambiguous target
failures remain UNKNOWN; structured timing only permits suspected timeout
or TLS failure/timeout, not reliable classification of all errors. Raw
output is not parsed. HTTP 403/451 is an HTTP response, not IP blocking.

Reuse the same requested RU/DE ASN selectors, not the same physical probe.
Shared maximum: 16 requested tests (4 protocols x at most 4 probes),
charged before each POST, no retries or additional quota. Stop submissions
on rate limit or invalid measurement identity. Each test has a five-second
probe timeout and at most ten two-second polls; global 210-second watchdog
and 240-second outer timeout. Partial or inconsistent layers remain UNKNOWN; an A answer without the
approved IPv4 is DNS_IP_DIVERGENCE, not a routing verdict.
All routing_verdict values remain UNKNOWN; no signed quorum or production
consumers. No measurement is executed by CI.
