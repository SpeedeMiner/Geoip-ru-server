# Cheburcheck advisory integration

Reviewed 2026-12-11. This is a separate public diagnostic source, not
signed RF evidence, not a DIRECT/PROXY input and not an independent network
measurement. Addresses F-031, F-035 and F-038 in advisory scope only.

Official API: https://cheburcheck.ru/kb/api .
Upstream schema: https://github.com/LowderPlay/cheburcheck/blob/master/website/src/api/check.rs
and https://github.com/LowderPlay/cheburcheck/blob/master/querying/src/target.rs .
FAQ: https://cheburcheck.ru/kb/faq . The software license is BSD-3-Clause;
it does not establish redistribution rights for the underlying data.

- GET /status is public, read-only and has no service target. Status-only
  smoke checks JSON schema, nonzero list counts, version and a timezone-aware
  list update at most 48 hours old. A fresh list is not a live measurement.
- GET /check is a lookup in aggregated lists, not a probe. The FAQ identifies
  Antifilter sources and provider networks; do not count list matches as
  independent corroboration of those inputs. The lookup may resolve a domain
  at the provider. A result is limited to an approved exact hostname or
  canonical public IP; no subnet, ASN, URL, arbitrary port or target scanning.
- GET /probe/<id> is active SSE scanning, needs an administrator-issued
  token, and can consume credits. The signed 24h context is not a measurement
  ID; cached results (default 3h) are not independent observations. A done
  event can be incomplete. No token, free measurement quota, original
  per-observation timestamp, target/port binding, independent access ASN or
  permission to redistribute measurement data was established. This adapter
  does not invoke /probe, /credits or /feedback, even if a token is present.
  Scanners remain SKIPPED, reachability UNKNOWN. No own agents or paid API.
- No raw response, signed context ID, resolved IP list, provider details,
  reverse DNS, CIDR, complaints or probe metadata is retained. A false
  blocked flag is only absence of a list match; a true flag does not prove
  actual blocking. List lookup has null measurement_id/measurement_time,
  null measurement ASN/country and UNKNOWN TCP/TLS/HTTP/DNS.
- Fixed HTTPS origin, GET only, no redirects, proxies, retry or pagination.
  At most two requests, 256 KiB per response, 8s socket timeout, 20s watchdog.
  Stale/future/missing/malformed data and errors/429 are UNKNOWN.
- All reports have routing_verdict=UNKNOWN, attested=false,
  eligible_for_signed_quorum=false; never modify production registry, HOLD,
  policy, client names, publication or RF inbox. No production consumers.

The isolated workflow runs offline tests and a live status-only smoke on
pull requests touching this adapter; no credentials or target input are
passed. It fails the diagnostic job if status is unavailable or stale.
It is not a production workflow and does not initiate measurements.

After acceptance, manual diagnostic workflow on main accepts an optional
target ID. Without it, status only; status of target evidence is SKIPPED.
For a list lookup, set repository variable V42_APPROVED_CHEBURCHECK_TARGETS
to a JSON array of at most 6 approved entries, up to 8192 bytes, e.g.:

    [{"id":"service","target":"example.org"}]

This is a schema example, not permission to query the domain. Set
V42_CHEBURCHECK_LIST_OPT_IN=yes only after confirming the intended use and
retention of the normalized lookup result is permitted by the provider.
No approval/unknown ID => SKIPPED before any target request.
The report retains only bounded metadata and one list-match boolean,
not underlying lists. Diagnostic artifacts have a 14-day retention.

Offline command:

    python3 -m unittest discover -s .github/scripts -p 'test_v42_public_cheburcheck.py' -v

Rollback via git revert of a future squash commit in a separate PR.
No manual production workflow or release/cdn branch edits.
