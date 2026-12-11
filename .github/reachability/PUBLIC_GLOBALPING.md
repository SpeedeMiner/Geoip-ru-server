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
  missing DE means no measurement submission. Maximum four tests/run.
- No token or paid credits; no POST retry, no redirect or environment
  proxy. Result polling is bounded; HTTP/API failures, missing probes
  and incomplete results cannot produce a routing decision. A creation
  response must confirm the exact selected count; no further polling if
  the count differs. At most ten polls, two seconds apart. Measurement
  timestamps must be consistent with the current submission (60 seconds
  clock-skew allowance); inconsistent packet loss or timing statistics
  invalidate the diagnostic. The API allows 250 unauthenticated tests/hour,
  50 probes/measurement, and at most two result requests/second. No retry
  or quota escalation. Each invocation requests at most four tests.
  On the Linux workflow the collection deadline is 130 seconds, leaving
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
  No daily scheduling, DNS/TLS/HTTP, cross-source corroboration or
  repeat-window quorum in this first adapter.

VPN Gate and VPN Obratno remain separate from this workflow; they use
the same underlying volunteer infrastructure and cannot be counted as
independent sources merely because their catalog URLs differ.

API: https://globalping.io/docs/api.globalping.io
Specification: https://github.com/jsdelivr/globalping/tree/master/public/v1
Terms: https://globalping.io/terms/terms-of-use
