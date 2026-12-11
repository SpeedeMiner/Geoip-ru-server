# Wave 9 — F-024: IPv4/IPv6 RPKI/ROV advisory

Base inspected: `c2137c663090cc2eb16bc8524b28c7f585410c19` (main).
Production policy and publication contract: unchanged. F-023 is explicitly out of scope.

## Confirmed finding and isolation

At the base, `v42_asn_research.py:756–782` chooses at most two IPv4 prefixes
(or two IPv6 prefixes only if no IPv4 exists) for WHOIS and the RIPEstat RPKI
endpoint. The flat `rpki_statuses` list loses prefix/origin identity. The legacy
RPKI source family participates in existing classification evidence counts
(912–934, 968–976), and a sampled valid result participates in
`prefix_usage_verified` (1129–1132). Replacing that input in-place could change
candidate selection and later admission. This PR therefore uses an explicitly
invoked, offline sidecar on the saved discovery JSON instead. It never feeds its
results back to the legacy classifier, state, fingerprint, evidence families,
admission, registries, builder, release gate or publisher. The original
RIPEstat/WHOIS sampling and its policy coupling remain separate legacy debt;
retirement requires explicit policy approval and an A/B replay. Neither
`v42_asn_audit.py` nor `audit_v41_prefix_candidates.py` contains an independent
RPKI validator at this base.

## RFC contract

References: [RFC 6811 §2](https://www.rfc-editor.org/rfc/rfc6811#section-2),
[RFC 8481](https://www.rfc-editor.org/rfc/rfc8481),
[RFC 8893](https://www.rfc-editor.org/rfc/rfc8893).
The engine evaluates exact canonical CIDR and a supplied real 32-bit origin ASN
(1–4294967295). It does not derive an origin from AS_PATH or validate BGP paths,
ASPA, BGPsec, certificates, TALs, manifests, CRLs or RRDP/rsync. It trusts the
caller to obtain a complete, already cryptographically validated VRP export.

For a usable family, a VRP covers a route only if it is a same-family ancestor
or exact prefix. A match additionally requires a non-AS0 matching origin and
route prefix length no greater than maxLength. Any match wins over all other
covering VRPs, including AS0. If covered but unmatched, the RFC Invalid state is
split into INVALID_LENGTH (at least one covering same-origin VRP, all too short
in maxLength) and INVALID_ASN (no covering same-origin VRP). If no covering VRP,
the RFC state is NOT_FOUND. AS0 VRPs may cover but cannot authorize a real
origin. AS0 queries and malformed queries are UNKNOWN, not valid routes.
UNKNOWN is a local evidence-health/input state, not a fourth RFC ROV state.

For MOAS, every supplied origin is independently evaluated. Identical prefix
observations are merged without dropping distinct origins. Aggregates are
ALL_VALID, MIXED_VALID_INVALID, ALL_INVALID, NO_ROA or UNKNOWN. An unknown
origin or no supplied origin makes the aggregate UNKNOWN; individual results
remain visible. Discovery output is not a global RIB: the observed candidate
ASN set may be incomplete and does not prove absence of other origins.

The index uses address family, ancestor length, integer network address and
origin, storing the greatest maxLength for each key. Lookup is bounded by
33/129 lengths, independent of unrelated VRP count or number of covering
origins; duplicate triples do not inflate AF integrity counts. Building the
index is linear in VRP rows (hash-table expected complexity), with linear
memory. No quadratic route-by-VRP scan.

Every generated structured result, MOAS group, snapshot report and root report
declares purpose ORIGIN_AUTHORIZATION_ONLY, proves_geolocation false,
allows_auto_admission false. These are engine-owned constants, not snapshot or
route inputs. VALID is only origin authorization for the supplied pair at the
evaluation time; it is NOT location, routing visibility, RF reachability,
service purpose, ownership, or a sufficient DIRECT admission claim.

## VRP freshness and integrity

Input: local JSON with `roas` list of objects containing `prefix`, `asn`
(integer or AS-prefixed decimal), `maxLength` (integer). Generation metadata
supports Routinator/Cloudflare `metadata.generated` (Unix seconds),
Routinator `metadata.generatedTime` (timezone-aware ISO 8601) and rpki-client
`metadata.buildtime` (timezone-aware ISO 8601). Multiple supplied timestamp
fields must agree. See [Routinator export format](https://routinator.docs.nlnetlabs.nl/en/stable/output-formats.html).
CSV/TSV is not required for this initial interface; convert to this explicit
JSON envelope without inventing timestamps. Never infer generation from
file mtime, download time, or wall clock. No remote fetch is performed.

Caller must supply explicit as_of with timezone, normalized to UTC. Default
TTL is 86400 seconds; configure a shorter positive value according to the
validated export's refresh cadence. Exact TTL boundary is accepted; future
timestamps, stale, missing, unreadable, empty, malformed or inconsistent
snapshots are UNKNOWN. One invalid row invalidates the whole snapshot; no
partial data silently retained. Strict CIDR and maxLength between prefix
length and 32/128 inclusive are required. When a row provides expires, an
expired row makes the whole snapshot UNKNOWN at as_of.

AF thresholds are independently configurable positive unique VRP counts
(--min-ipv4/--min-ipv6). Defaults of 1 are presence checks for offline fixtures,
not a completeness guarantee. For real global snapshots set conservative
floors from independently verified historical counts for each AF, record
upstream health and compare count/digest to the retained complete export.
Missing or below-floor AF yields UNKNOWN for that family even if other AF is
usable; never NOT_FOUND. A valid snapshot below both floors cannot yield a
definitive result. No local structural check can detect all truncated but
syntactically valid exports above the thresholds or upstream cryptographic
validator failures. Review exporter provenance, trust anchors, age and
completeness externally. SHA-256 identifies input bytes, not authenticity.

## CLI and offline Stage 3 usage

Explicit route file, e.g.:
```json
[
  {"prefix":"192.0.2.0/24","origins":[64496,64497]},
  {"prefix":"2001:db8:1::/48","origins":[64496]}
]
```

```sh
python3 .github/scripts/v42_rpki_rov.py --vrp /tmp/vrps.json \
  --as-of 2026-12-11T12:00:00Z --ttl-seconds 14400 \
  --min-ipv4 1 --min-ipv6 1 --routes /tmp/routes.json > /tmp/rov.json
python3 .github/scripts/v42_rpki_rov.py --vrp /tmp/vrps.json \
  --as-of 2026-12-11T12:00:00Z --research-report /tmp/asn-audit.json \
  --format markdown > /tmp/rov.md
```

The saved discovery adapter reads all active_ipv4_prefixes and
active_ipv6_prefixes from discovery.candidates, including unchanged entries
present in the report. It does not filter by candidate decision or alter the
input report; only supplied observed origins are assessed. For all changed
prefixes, provide all observed pairs from the pinned discovery window or use
the direct route file with full observed MOAS sets. Without --vrp the same
queries yield UNKNOWN. JSON and Markdown are deterministic for the same
snapshot bytes, routes and as_of. Exit 0 means the report was produced, not
that a route is valid or the source healthy. Invalid CLI/query-file schema
fails with a nonzero exit. Results are explicitly advisory; no automatic
quarantine or DIRECT/PROXY change is implemented.

For Stage 3, F-009 can consume the per-origin observation results, F-010/F-012
can keep origin authorization separate from their service/routing evidence.
Do not use the aggregate to hide an invalid MOAS origin. Store the frozen
snapshot digest, generation time, as_of, TTL and AF floors; compare against an
independent ROV implementation on the same observations before any future
policy change. NOT_FOUND is not invalid; UNKNOWN is never a successful
validation. This sidecar does not start or extend HOLD. Existing client names
and maximum HOLD remain unchanged.

## Acceptance and rollback

```sh
python3 -m py_compile .github/scripts/v42_rpki_rov.py .github/scripts/test_v42_rpki_rov.py
ruff check .github/scripts/v42_rpki_rov.py .github/scripts/test_v42_rpki_rov.py
python3 -m unittest discover -s .github/scripts -p test_v42_rpki_rov.py -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
```

Passive PR CI is the authoritative full-suite, fresh-build gate and offline
snapshot replay check; verify RU/PRIVATE and hard exclusions and exact
DAT/SRS/MRS parity there. Source-level production delta is zero by isolated
scope; numerical parity must not be declared verified before CI evidence.
No production workflow dispatch or merge is authorized. Revert the eventual
merge commit with `git revert` if needed; no manual release/cdn changes.
