# P6 — Public Multi-Vantage Evidence Correlation (advisory only)

Addresses F-031 and F-035, not a replacement or closure of signed RF
evidence. Base: 7ce736c5b9da446f011e91c76f2eced694762bc7. P1–P5 are
merged; production run 48940262824 completed successfully before P6.
No workflow, source collector, registry, builder or publication changes.

## Offline use

    python3 .github/scripts/v42_public_evidence_correlation.py \
      --as-of 2026-12-12T12:00:00+00:00 \
      --json /tmp/public-evidence.json --markdown /tmp/public-evidence.md \
      /tmp/globalping-result.json /tmp/vpn-result.json /tmp/ooni-result.json

Input is the existing sanitized diagnostic artifact JSON, not raw API
responses, signed RF evidence or an arbitrary normalized observation.
Only operator-authorized diagnostic artifacts should be supplied. P6
performs zero network calls and cannot authorize or initiate a probe.
Empty input is SKIPPED. Explicit reference clock makes output reproducible;
unknown/invalid schema is rejected. Limit 128 artifacts, 2 MiB each and
4096 normalized rows. Groups above 256 rows fail closed; output paths must not already exist. SHA-256 is over canonical ASCII JSON (sorted keys,
compact separators), not a signature or a hash of the original ZIP bytes.
Preserve OONI attribution and comply with its CC-BY-NC-SA-4.0 terms.

## Observation model v1

All rows carry schema_version, source, upstream_source, measurement_id,
observed_at, target_id, target_ip, target_domain, target_port, target_scope,
country, reported_asn, access_asn, network_identity, network_classification,
measurement_type, result, provenance and artifact_digest. Unknown data is
null or UNKNOWN; access_asn stays null for all existing public adapters.
Additional fields record the observation interval end, disclosed exit IP,
HTTP status, auxiliary flag, adapter validation and IPv6 transport NOT_TESTED.

* Globalping v1/v2: TCP_PING is not TCP_CONNECT. HTTPS_HEAD is exact IP,
  hostname and port; certificate error has priority over HTTP response.
  403/451 remain explicit response signals; other 4xx/5xx are distinct from 2xx. Only 2xx is a positive HTTPS
  foreign control; redirects are not followed. DNS_A and DNS_AAAA are
  DOMAIN_LEVEL, do not imply IPv6 transport. DNS A divergence from the approved IPv4 leaves that domain group UNKNOWN. The probe IP is not in the
  sanitized report; country/ASN/network are API-reported, not attested.
* VPN schema 2: verify pre/post exit IP, country, reported ASN, target
  binding, route/error flags and time bracket before using a VERIFIED
  attempt. Both catalogs map to VPN_GATE_VOLUNTEER; metadata services
  are not independent measurement mechanisms. TCP_CONNECT, TLS_HANDSHAKE,
  HTTPS_HEAD and DNS_SYSTEM are separate; the latter is domain level
  and does not establish independent DNS A or AAAA tests. No per-target
  measurement ID exists; leave null, retain canonical artifact digest,
  exit and pre/post interval. No foreign target control in this adapter;
  the example.com egress check is not a matched service control.
* OONI: WEB_CONNECTIVITY only, DOMAIN_LEVEL, exact approved root URL,
  original UID and timezone-aware start; no invented exit IP or protocol
  results. Only complete reported queries with retained attribution are
  eligible; reported anomalies are not proven IP blocking.
* Cheburcheck: AGGREGATED_LIST_LOOKUP, strictly auxiliary/L0. A list match
  is not a probe. No target ID or measurement time in the current output.
* RKN Test: REPORTED_DOMAIN_DIAGNOSTIC, strictly auxiliary/L0. The
  reported IP is not a bound target IP. Naive reported_checked_at is
  retained only as metadata; observed_at and observation_end remain null.
  No UTC/MSK assumption. Neither auxiliary source contributes to any
  conflict, independent mechanism, ASN or temporal window.

## Correlation rules

Group by exact target ID, scope, address, hostname, port and measurement
type. Never infer prefix/ASN/category coverage from a point. All observations
are advisory, unsigned and ineligible for signed RF quorum or automatic
DIRECT/PROXY changes. No production consumer.

Freshness is inclusive 48h; reject future, malformed or timezone-free
timestamps. Globalping created/updated and VPN pre/post are conservative
intervals, not precise per-probe timestamps. Require both endpoints of
intervals within bounds. Two RU ASNs must agree within a 30-minute window
and have distinct known network names/exit IPs where disclosed. Control
must be outside RU, different reported ASN, within 30 minutes of both RU
observations and positive at the same protocol level. Repeat requires the
same pair of RU ASNs in two non-overlapping windows at least 6h apart
(measured from first end to second start). No changes to HOLD.

A batch measurement ID is shared by multiple reported probes, not multiple
independent mechanisms. Same batch/ASN or same VPN exit/ASN/time is deduped; OONI UID cannot represent multiple ASNs and a Globalping ID cannot be rebound to a different target or a different batch membership; conflicting IDs are rejected across groups.
same ASN in a window counts once. Duplicates cannot hide a conflict.
Shared measurement IDs, artifacts or disclosed exits across mechanisms
cannot establish independent corroboration. Missing lineage, incomplete
data and conflicting RU/foreign outcomes fail closed. Stale rows are
rejected, never reused. Auxiliary rows do not affect group decisions.

L0: insufficient identity; L1: one verified public exit IP/country/reported
ASN (VPN pre/post, not subscriber access). Globalping/OONI disclose no exit
IP, so a single row does not reach L1. L2: two distinct reported RU ASNs
agree at the same level; this is reported diversity, not verified physical
subscriber identities. Without a matched control the status remains UNKNOWN.
L3: same two RU networks in two windows with matched positive foreign
control. L4: require at least two disjoint disclosed mechanisms each
independently satisfying L3 at the same target/protocol and agreeing.
Current adapters may not supply such evidence: no L4 is promised.
CORROBORATED_PUBLIC_EVIDENCE is only possible for L2/L3/L4 with control
and no conflict. Even then routing_verdict is UNKNOWN. No IP_LAYER_DENIED,
signed RF quorum, HOLD, production mutation or corrective PR.

JSON includes reasons, counts, matched window witnesses, rejected and deduplicated observations;
Markdown includes matching group summaries, windows and reasons. Report-level corroboration requires every non-auxiliary group to corroborate; per-group status remains authoritative for its diagnostic scope. No new public
requests, credentials, production workflows or publish artifacts.

## Verification / rollback

    python3 -m py_compile .github/scripts/v42_public_evidence_correlation.py .github/scripts/test_v42_public_evidence_correlation.py
    python3 -m unittest discover -s .github/scripts -p 'test_v42_public_evidence_correlation.py' -v

Full Build must run the discovered regression tests, replay isolation and
publication staging preflight; coverage delta must follow A/B/C before merge.
No claim of zero measured delta before acceptance. Revert the squash commit
via a separate PR; never edit main, release or cdn directly.
