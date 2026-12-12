# F-023 — Evidence source independence (P6/P7 and ASN admission)

Base `7ee8e46e6dae979421e0d28a74fe08bad07c3655` (Wave 7A), PR #153.
The user explicitly extended the scope to research/admission and their tests.
FINDINGS.tsv identifies PREFIX_WHOIS / RIPE_DB_REGISTRATION and registration
fields of as-overview as correlated evidence; no historical wrong admission
was demonstrated. This PR addresses the counting defect, not a proven
production misclassification.

## Declarative lineage map

| Source / claim | Effective lineage | Interpretation |
| --- | --- | --- |
| RDAP autnum/org, RIPE DB WHOIS AS/org/prefix, RIR delegated/NRO mirror, as-overview country, RDAP email domain | RIR_REGISTRATION | Related registry and holder metadata; one regional affiliation vote |
| RIS, RIPEstat announced-prefixes/routing-status/prefix-overview, RouteViews, derived ipverse prefixes | BGP_ROUTING | Conservative common family until collector/peer independence is demonstrated; observed routing, not geography |
| RPKI validation | RPKI | Origin authorization, not geography/ownership |
| PeeringDB net and website | PEERINGDB | Distinct operator-maintained dataset; identity/name and regional affiliation corroboration (website ccTLD is only an affiliation hint, not physical geolocation or independent legal ownership proof) |
| Inverse org/mnt, ipverse ASN info | DISCOVERY_SIGNAL | Discovery only, not a fresh observation |
| Globalping | GLOBALPING | Public measurement metadata, not access ASN |
| VPN Gate / VPNObratno | VPN_GATE_VOLUNTEER | Common relay lineage; verified exit metadata is not subscriber access |
| OONI | OONI_PROBE | Domain-level telemetry, never exact prefix denial |
| RIPE Atlas (Red Atlas) | RIPE_ATLAS | Reserved distinct measurement lineage; no new live adapter |
| Other public auxiliary sources | advisory only | No quorum |

Separate regional affiliation and organization identity claims require the
same target ASN, queried object identity, collection timestamp, source,
issuer, dataset, canonical lineage, claim type and normalized value.
Collection time is not upstream last-update time. Prefix WHOIS is bound
to a sampled active prefix; PeeringDB results must identify the requested
ASN. BGP/RPKI and RF cannot serve as a second registration vote.
Related registration signals conflict if their normalized values disagree;
conflicts across classes also fail closed. Unknown/malformed source or
claim provenance is not counted. No system clock in the pure correlator;
collector uses its actual collection UTC timestamp, admission uses its
existing reference clock for TTL. Source labels recycled from a previous
research/discovery state cannot masquerade as freshly fetched evidence.

Research emits `source_independence`: raw fetched-source count, effective
lineage inventory count, and separate regional and identity claim counts,
statuses and collapse reasons. Inventory diversity is not claim quorum.
Example: two RDAP/prefix WHOIS sources -> raw=2, effective=1; adding an
observed route may increase inventory diversity, not geography support.
Independent RIR and PeeringDB affiliation records agreeing on RU -> two
regional lineages. Exact normalized registration/operator name agreement
is required for HIGH organization identity confidence (corroboration,
not independent legal verification). Ambiguous names are not fuzzily
merged. The policy's existing other admission gates still apply.

Admission recomputes from claim records (never trusts cached family
counts), checks conflicts, both same-claim quorums, target/value consistency,
and binds the records to the evidence fingerprint. The same validation
applies on freshness/requeue and before apply. Rules version is
`v42-auto-research-v3-lineage`; old v2 approvals require re-research,
not silent migration. Existing admitted production scope is not revoked
or rewritten by this PR. No new live source or request budget is added.

## Public P6/P7 and signed inbox boundary

P6 already deduplicated identical reported ASNs, exact exits, network
names, VPN catalog lineage and measurement IDs; existing repeat windows
require 6h separation, 30m control, 48h TTL. The added transitive network
classes also collapse /24 IPv4 and /48 IPv6, and separate raw versus
effective network, lineage and temporal counts. Conflicting observations
cannot upgrade strict subscriber quorum. Public adapters deliberately
leave `access_asn=null`, so real public data cannot pass strict
subscriber quorum; the positive controlled two-ASN/two-lineage/two-window
case is synthetic offline only. Existing L0–L4 public corroboration remains
advisory, not attested, never a routing decision.

Read-only review: `v42_review_schedule.py` uses `v42_rf_evidence_inbox.py`,
not P7. The inbox verifies HMAC over signer/schema/payload, trusted
identity inventory, distinct secrets, exact target and snapshot, AF,
freshness, route/egress and healthy controls; pairwise independence
checks access ASN, provider, egress ID/IP, issuer, collector, evidence
digest/URL, same pair and 6h separated matched windows. Public evidence
is not accepted into that signed quorum. Its exact-IP comparison is not
a /24-/48 equivalence check: that independent trust-boundary improvement
is outside this PR. No claim that signed evidence has absolute
independence under arbitrary correlated signers. HOST/PREFIX, signed
inbox and HOLD state code unchanged.

## Verification and rollback

Expected zero current production address-space delta; future unverified
admissions can be deferred by design. Current registries, build and
publication scripts, workflows, data, eval contracts and client names
are unchanged. Full Build, full pytest, candidate invariants and input
SHA-256/delta acceptance A/C must be verified for exact final HEAD.
If drift and fixed-input double replay cannot be executed, keep Draft
with COVERAGE BLOCKED. Do not label unmeasured delta PASS or rely on
variant B for a change that affects admission behavior. Roll back via
git revert in separate branch and PR, never modify release/cdn directly.
