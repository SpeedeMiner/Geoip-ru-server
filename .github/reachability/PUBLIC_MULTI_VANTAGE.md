# P7 — Automated Public Multi-Vantage Reachability Review

Addresses F-031, F-035, F-038; public diagnostic scope only. P1–P6 are
merged; base 92f70f5393538959e9bf2d0d8a799e4fd8930b91, production workflow
48947110597 completed successfully before implementation. See the
[audit backlog](../../docs/audit/2026-12-10/FINDINGS.tsv).

## Architecture and boundaries

* **Production**: unchanged GeoIP v42 Authoritative Core and client
  contract v41 (DAT/SRS/MRS), existing registries, exclusions, publication,
  HOLD and proposed maintenance actions. No new production input or consumer.
* **Signed RF evidence**: PR #129, separately configured signed inbox and
  verifier. Public observations are never eligible for signed quorum or
  cryptographic subscriber-network attestation.
* **Public advisory**: P7 runs P1/P2/P4/P5 adapters and P6 correlation in
  its own GitHub-hosted workflow. It uses no own VPS, provisioned agents,
  paid quotas or signing keys. No automated corrective PR, DIRECT/PROXY
  admission/removal, or modification to production files. Its token has
  only contents:read and actions:read; adapter subprocesses do not receive it.
  PR jobs run offline tests, never measurements or production publishing.

| Stage | PR | Actual scope |
| --- | --- | --- |
| P1 | #130 | Globalping TCP/443 |
| P2 | #137 | VPN Gate + VPN Obratno, one volunteer lineage |
| P3 | #141 | Research only; no additional source admitted |
| P4 | #142 | Exact-IP HTTPS HEAD and domain-level DNS A/AAAA, separate opt-in |
| P5 | #143/#144/#145 | OONI metadata, Cheburcheck lists, RKN Test single operator |
| P6 | #150 | Offline normalization/correlation, L0–L4 |
| P7 | this change | Isolated scheduled orchestration and redacted reports |

## Source register

| Source | Status | Evidence / limit |
| --- | --- | --- |
| Globalping | supported | Public reported RU eyeball-tagged and DE probes; TCP_PING is not TCP_CONNECT; exact-IP HTTPS requires approved hostname and certificate; DNS is domain only |
| VPN_GATE_VOLUNTEER | supported | VPN Gate and VPN Obratno share one lineage. Reported exit ASN is not access ASN; no matched foreign target control in this adapter. The egress health check is not that control. |
| OONI | supported, explicit noncommercial opt-in | Existing web_connectivity metadata only, DOMAIN_LEVEL, no destination IP, no raw measurements |
| Cheburcheck | auxiliary only | GET status/list lookup; aggregated lists, no active scanner, no contribution to L1–L4 |
| RKN Test | auxiliary only | One operator, no confirmed ASN or measurement ID; naive checked_at has no verified timezone and never participates in time windows |
| Red Atlas | research_required | Private RIPE Atlas measurements and overlapping Globalping lineage; no independent per-service provenance |
| RIPE Atlas | research_required | No validated approved measurement/probe inventory or historical ASN/target join |
| Muddog | research_required | No verified client-only isolated headless mode, volunteer consent/lineage or automation permission; do not install |
| Mudfish public nodes | research_required | No confirmed independent catalog, consent or safe integration |
| VPN Gate mirrors as independent; Urban VPN; VPN Jantit; Hola; Tuxler; Mysterium; Sentinel; Proton Free; VPNBook; Tor/Snowflake; Psiphon; unattributed configs | rejected | See P3 screening; no executable adapter |

See [P3 source screening](PUBLIC_VPN_SOURCES.md), [P5 source screening](PUBLIC_EVIDENCE_SOURCES.md),
[Globalping](PUBLIC_GLOBALPING.md), [VPN isolation](EXACT_PROBE.md),
[Cheburcheck](PUBLIC_CHEBURCHECK.md), [RKN Test](PUBLIC_RKN_TEST.md) and
[P6 evidence model](PUBLIC_EVIDENCE_MODEL.md) for detailed contracts and terms.

## Configuration and schedule

The only base authorization is repository variable V42_APPROVED_PROBE_TARGETS.
The exact normalized id/IP/prefix/domain/port tuple must be approved; a
public IP or prefix is not authorization. Use the schema documented in
EXACT_PROBE.md. The existing parser admits at most six explicit IPv4
TCP/443 targets, 8192 bytes, rejects special-purpose IPs and duplicate
identities. Do not copy examples as approved targets. P7 chooses **one**
target per run, never a prefix scan. Scheduled rotation sorts by ID and
uses a UTC day boundary at 04:00. Cron is 00:15, 08:15, 16:15 UTC (05:15,
13:15, 21:15 UTC+5). Thus the three planned windows in a rotation day use
the same target. Schedule delays or release changes may prevent a repeat;
the report remains UNKNOWN or lower-level, never fabricates one.

To run manually, use **v42 automated public reachability review (advisory
only)** on main; optional target_id must be an exact approved ID. Unknown
ID never falls back to another target. Without base approvals, P7
returns SKIPPED before any external source or release/history API request.
Malformed inventory fails closed as UNKNOWN. The GitHub checkout and
upload of the empty diagnostic report are runner infrastructure, not probes.
No target or token is printed.

Additional independently approved variables (optional):

* V42_APPROVED_GLOBALPING_SERVICE_TARGETS: same exact tuple as the base
  inventory, including hostname. Without exact match use only P1 TCP/443;
  do not send HTTPS or DNS requests.
* V42_APPROVED_EXTERNAL_PUBLIC_TARGETS: exact approved ID and HTTPS root
  URL matching the base hostname plus at most four country/ASN pairs
  (see PUBLIC_EVIDENCE_SOURCES.md). V42_OONI_NONCOMMERCIAL must be exactly
  CC-BY-NC-SA-4.0 only after confirming license compliance. Retain attribution
  and ShareAlike terms for any redistribution of OONI-derived metadata.
* V42_APPROVED_CHEBURCHECK_TARGETS: exact ID and approved IP or domain;
  V42_CHEBURCHECK_LIST_OPT_IN=yes. The existing adapter is unauthenticated;
  no optional token is required or sent. Do not call /scan or active scanners.
* V42_APPROVED_RKN_TEST_TARGETS: exact ID and approved domain;
  V42_RKN_TEST_OPT_IN=yes. No invented access identity.

Optional variables cannot expand base authority. Missing or mismatching
approvals skip the particular source with no API request. With a base
target, resolve the current immutable release SHA and SHA-256 of its
validated v41 manifest through bounded GitHub API reads before collection.
If this fails, no active probe is made. The VPN prepare/measure pipeline
independently validates the pinned release/DAT membership; if release
moves during preparation the VPN evidence fails closed. The other sources
are point/domain observations referenced to the snapshot, not assertions
of DAT membership or prefix reachability.

## Budgets and isolation

One target/run, no automatic retries. VPN up to six total connections
across both catalogs, 300s collection budget / 360s inner watchdog,
bounded preparation (140s), package install and namespace startup. Only
the existing disposable netns, slirp4netns, route check, firewall, profile
parser, pre/post exit verification and watchdog are used. No host route
or host firewall change. A failed namespace/watchdog/cleanup discards its
report; no fallback to host networking. Profiles, credentials, exit
addresses and raw adapter files stay in private temporary runner storage.
No package installation if preparation did not authorize a plan.

Globalping max 16 tests/run (four probes each for TCP, HTTPS, DNS A,
DNS AAAA); no extended opt-in means at most four TCP probes. Existing
poll budgets and stop on 429 preserved, outer deadline 240s. OONI max
four GETs, ten metadata rows each, 60s outer deadline (45s adapter).
Cheburcheck max two GETs, 25s outer deadline; RKN Test max one GET,
55s outer deadline. No external pagination/retry, redirects or raw payloads.
HTTP 429 stops the respective adapter; source failures are UNKNOWN and
do not prevent other approved adapters from completing. Production
does not depend on this workflow or any public API.

History: bounded read-only GitHub API, at most eight successful earlier
runs of this exact workflow on main in the previous 48h (schedule or
manual; not PR, fork, or other repository), at most ten artifact metadata
rows per run, 128 KiB ZIP and single 128 KiB JSON member, total 75s.
Only the exact same authorized tuple, release SHA, manifest SHA and
compatible opt-in may contribute. No network/probe address or name is
retained: Globalping network labels are deterministic hashes so equality
checks are preserved; the original observation fields are allowlisted.
GitHub read tokens are not forwarded to signed storage redirects.
Only the current Globalping batch is stored in the separate history
artifact (three days), not a growing chain. OONI supplies bounded
existing historical metadata; VPN, Cheburcheck and RKN raw reports are
not retained/replayed across runs. If compatible history is missing,
no temporal corroboration is invented. No L4 is guaranteed.

Workflow hard limit 25 minutes, report retention 14 days. Diagnostic
workflow has its own concurrency group. Manual source-specific legacy
workflows remain separate and are not triggered by P7. The quota above
is for P7, not a claim about global quotas across independently initiated
legacy workflows.

## Reading the reports

Actions uploads review.json and review.md and displays an aggregate step
summary. JSON includes schema, reference time, snapshot pins, per-source
status/reason, target ID/scopes, evidence counts, deduplicated/rejected
references, normalized redacted observations, artifact digests, reported
ASNs and independent mechanisms by compatible group, matched foreign
control and repeated windows, conflicts/reasons, and L0–L4. Auxiliary
counts are separate; auxiliary observations never count as eligible ASN,
mechanism, timing, conflict or corroboration votes. P6's duplicate
reference count includes same-ASN-in-window references, not necessarily
distinct physical measurements. ASN counts are validated reported
metadata, not verified access ASN. Confirmed subscriber networks = 0
with the existing adapters. No public source is attested.

L0 insufficient; L1 one verified public VPN exit; L2 at least two distinct
reported RU ASNs agree; L3 same pair repeats after >=6h with positive
foreign controls within <=30 minutes; L4 at least two disjoint mechanisms
each independently satisfy L3 at the same protocol/scope. Observations
must be <=48h old and timezone aware. Wave 7A reports the explicit
evaluation instant, fresh/stale/invalid normalized observation counts and
rejection reasons. Globalping (TCP/DNS/HTTPS), VPN Gate/VPN Obratno and
OONI retain the inclusive 48h TTL with zero future-clock skew. Both ends
of an interval must satisfy the time bounds. Cheburcheck and RKN Test have
no verified measurement clock; Red Atlas is not an admitted adapter.
They have no eligible TTL or vote. Freshness alone never authorizes a
route or a HOLD transition. Do not mix TCP_PING/TCP_CONNECT,
DNS_SYSTEM/DNS_A/DNS_AAAA or exact IP/domain evidence. CERTIFICATE_ERROR
has priority over HTTP status. Naive RKN timestamps remain unverified.
CORROBORATED_PUBLIC_EVIDENCE is a public diagnostic label, never an
automatic routing verdict. Group results remain available if another
source fails; report-level status stays UNKNOWN when an attempted
non-auxiliary source fails or P6 does not corroborate all groups.

For replay/audit, use the retained sanitized Globalping history, exact
release/manifest reference, report reference UTC time, schema and
artifact digests. The JSON is deterministic for the same accepted
inputs/reference time. Raw VPN exits and profiles are deliberately not
published: the redacted review is not a byte-for-byte replay input for
P6 and cannot reproduce private exit-identity comparisons independently.
This is a privacy limitation, not an attestation. No raw API data,
probe names, exit addresses, tokens or keys in reports or Step Summary.
Preserve OONI attribution/CC-BY-NC-SA-4.0 on its derived observations.

## Verification and rollback

The new PR workflow runs Python/YAML checks, project Ruff selection and
offline P1–P7 regressions. Existing Full Build and lint remain unmodified.
Before merging, require exact-head CI, actual Full Build, HOLD <=48h,
OFFLINE_REPLAY_ISOLATION, PUBLICATION_STAGING_PREFLIGHT, RU/PRIVATE/hard
exclusion and DAT/SRS/MRS parity checks, then A/B/C delta methodology.
No measured zero delta claim before that verification.

Rollback the P7 squash commit using git revert in a separate branch and
PR. Do not edit main, release or cdn directly or trigger production
workflows manually. To stop measurements immediately, clear the base
approved target variable; subsequent scheduled reviews SKIP.
