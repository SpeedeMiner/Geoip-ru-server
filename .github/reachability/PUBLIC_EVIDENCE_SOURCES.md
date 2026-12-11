# P5 — External public reachability evidence (advisory only)

Reviewed 2026-12-11. Addresses F-031, F-035, F-038 without replacing the
signed RF inbox. Public observations are not attested subscriber-network
observations; no signed quorum, routing recommendation, HOLD change, registry
mutation, corrective PR, production input or publication consumer is added.

## Source screening

| Source | Available evidence | Decision |
| --- | --- | --- |
| OONI Explorer / API | Measurement UID, exact tested URL, probe country and reported ASN, measurement start time, test name, anomaly/confirmed/failure flags. Single raw measurements and OONI Findings observations can contain DNS, TCP, TLS and HTTP details. A web-connectivity measurement may include several addresses, redirects and controls. | Opt-in metadata-only, DOMAIN_LEVEL, never EXACT_IP. |
| Red Atlas | Public hoster/subnet/IP lookup and sampled reachability summaries; underlying RIPE Atlas, Globalping and other contributors. Published method says its RIPE Atlas measurements are private; per-address history may use anonymized address labels. | RESEARCH_REQUIRED: no independently reproducible upstream measurement identity/ASN/time binding for individual service observations established. Do not ingest subnet verdicts, or POST /check or /reports. |
| RIPE Atlas | Public measurements can be read without account or credits; result API supports measurement ID, time range and probe IDs, protocol-specific target/results. Public probe metadata supplies country and IPv4/IPv6 ASN separately; historical probe identity requires explicit time-matched attribution. | RESEARCH_REQUIRED: no approved public measurement/probe inventory and bounded historical ASN/target join validated in P5. Do not create measurements or download probe archives. |

Official references, checked on the date above:

- OONI: https://docs.ooni.org/data/ and https://api.ooni.org/apidocs/ .
  The measurements listing supports input, probe_cc, probe_asn, test_name,
  since/until, limit and offset. See the official implementation:
  https://github.com/ooni/backend/blob/master/api/ooniapi/measurements.py .
  OONI asks for modest request rates and discourages bulk extraction; its
  listing limit is 100, not an entitlement to a fixed request rate.
  Data policy https://ooni.org/about/data-policy and data license
  https://github.com/ooni/license/blob/master/data/LICENSE.md specify
  Creative Commons Attribution-NonCommercial-ShareAlike 4.0.
  Findings schema: https://docs.ooni.org/api-oonifindings/operations/list_observations_api_v1_observations_get .
- Red Atlas: https://atlas.redline.ac/api/ and
  https://atlas.redline.ac/method/ . Public API does not need a key; documented
  limits are 120 requests/minute/IP, six live checks/10 minutes and ten
  reports/hour; HTTP 429 and Retry-After on excess. Attribution link requested.
  Extended paid access is not used. No separate permissive data license
  verified. Its live check uses Globalping, so it is not a second independent
  Globalping observation. Private RIPE Atlas measurements cannot be
  independently retrieved from the public RIPE Atlas result API.
- RIPE Atlas: https://atlas.ripe.net/docs/getting-started/what-is-ripe-atlas/ ,
  https://atlas.ripe.net/docs/apis/rest-api-manual/authentication/anonymous-access/ ,
  https://atlas.ripe.net/docs/apis/rest-api-manual/core-concepts/rate-limiting/ ,
  https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/results-and-latest/ ,
  https://atlas.ripe.net/docs/apis/rest-api-reference/probes/probes_retrieve ,
  https://atlas.ripe.net/docs/apis/rest-api-reference/probes/probes_archive/ ,
  https://www.ripe.net/about-us/legal/ripe-atlas-service-terms-and-conditions/ .
  Read-only public data is freely available, active tests use credits;
  API has fair-use limits and 429, no fixed universal numeric read quota
  established. Public availability is not cryptographic attestation or
  blanket license for redistribution. Probe ASN from a current metadata
  lookup is not necessarily the ASN at observation time. Revisit when
  time-specific provenance and terms of reuse are established.

No new public measurements, keys, paid quotas, VPS or probes are required.
No live API query was made while developing this feature: no approved targets
were supplied. All test fixtures are synthetic and offline.

## Opt-in OONI metadata collector

Use the manual workflow **v42 external public evidence (review only)** on
main, or run the same diagnostic CLI separately from all production jobs.
Configure repository variable V42_APPROVED_EXTERNAL_PUBLIC_TARGETS only
for explicitly approved public service URLs and permitted reported networks.
It is independent of the exact-IP Globalping/VPN/RF inventories. The format:

    [{"id":"service","url":"https://example.org/","networks":[{"country":"RU","asn":12389},{"country":"DE","asn":3320}]}]

Illustrative schema only; this is not an approved inventory. Replace with
approved URLs and networks. One exact HTTPS root URL per target, lowercase
ASCII hostname (IDNA A-labels), no literal IP, alternate port, query, fragment,
credentials or arbitrary path. At most six targets, four distinct country/ASN
pairs per target and 8192 bytes of inventory. Countries and ASN are reported
metadata, not evidence of subscriber class or independent operators.

OONI data is not unrestricted open-source data. Only when the operator has
confirmed the proposed use is noncommercial and complies with attribution
and ShareAlike, set V42_OONI_NONCOMMERCIAL to the literal CC-BY-NC-SA-4.0.
Do not set it for commercial or uncertain use. Normalized output is kept
separate from repository code and production databases; preserve attribution
and applicable CC BY-NC-SA 4.0 terms on redistribution. Do not commit actual
observations to the code repository. Without the opt-in or an approved target,
the collector returns SKIPPED without API access.

CLI:

    python3 .github/scripts/v42_public_reachability_sources.py --target-id service --report /tmp/result.json

The collector uses only GET on https://api.ooni.org/api/v1/measurements,
not the target itself. It requests exact input URL, web_connectivity,
approved country/ASN and a 48-hour UTC window. Maximum four GETs, ten rows
per GET, 256 KiB per response, eight-second socket timeout and 45-second
Linux watchdog. No pagination, retry, response-provided URL, redirect,
environment proxy, raw measurement fetch or active test. On HTTP 429 stop
all queries, without retry; a later separately approved run is necessary.
No scraping or unbounded fetches. Responses are parsed in memory; only
the sanitized JSON is retained by the diagnostic workflow (14 days).

The row must match the selected URL, country, ASN and test type, have a
valid original measurement UID, timezone-aware observation time within TTL
and boolean outcome flags. Schema/provenance mismatch fails closed.
Each observation includes source, upstream_source, measurement_id, evidence
URL (constructed from trusted OONI Explorer origin), time, reported ASN and
country, target type/domain, test name, confidence and outcome. Only metadata
flags are normalized. Destination IP is null; TCP/TLS/HTTP/DNS are UNKNOWN.
NO_ANOMALY_REPORTED does not prove availability, and ANOMALY_REPORTED or
CONFIRMED_ANOMALY_REPORTED does not prove IP blocking. Failed tests,
conflicting outcomes, stale/future timestamps, incomplete or capped pages,
missing results and API errors yield UNKNOWN. OBSERVED denotes only complete
consistent metadata for the approved query set; it is not a reachability
verdict or a contemporaneous foreign control. When individually complete
network queries have different outcomes, the aggregate remains UNKNOWN
(MIXED_NETWORK_OUTCOMES). Keep the validated observations and individual
query statuses: geographic differences are not identity conflicts. Identical upstream IDs are
deduplicated; conflicting rows for the same upstream ID invalidate evidence.
Future adapters must use the original upstream identity, not the publisher
name; if an upstream identity is missing they must not add independent votes.

Every report has routing_verdict=UNKNOWN, attested=false,
eligible_for_signed_quorum=false and mode=PUBLIC_DIAGNOSTIC_ONLY. No probe
IP, resolver IP, location coordinates, raw data, response body or HTTP
headers are retained. Neither a public ASN nor multiple OONI rows establish
independent access networks. Red Atlas and RIPE Atlas remain research-only
with no executable adapter in this stage.

Offline checks:
    python3 -m unittest discover -s .github/scripts -p 'test_v42_public_reachability_sources.py' -v
    python3 -m py_compile .github/scripts/v42_public_reachability_sources.py .github/scripts/test_v42_public_reachability_sources.py

Rollback: revert the P5 squash commit via a new branch and PR after merge;
do not edit release/cdn or trigger production publication manually.
