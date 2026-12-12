# F-023 — public evidence independence (partial, Draft)

Base: `7ee8e46e6dae979421e0d28a74fe08bad07c3655` (Wave 7A merged). Scope: P6/P7 advisory correlation only.

## Finding verification and scope boundary

FINDINGS.tsv F-023 names `v42_asn_research.py` and `v42_asn_admission.py`:
PREFIX_WHOIS, RIPE_DB_REGISTRATION, RIR delegated and registration fields
in as-overview can repeat a registration claim. Current research counts
these families separately, and admission checks the length of the supplied
family list. This remains unresolved: those ASN admission/research files
are not explicitly included in the requested P1–P7 public correlation
file scope. Do not mark F-023 closed on this partial PR.

Audit taxonomy: RIPE DB WHOIS/RDAP/prefix WHOIS and related RIR registration
are not independent geographic claims; as-overview country is registration,
not observed BGP. RIS observations and derived ipverse data are related;
RouteViews may share peers, so independence requires peer provenance.
ROA is authorization, not geography; Red/RIPE Atlas is distinct from
Globalping and OONI, but has no live P6 adapter. These facts are not
a new production admission policy.

## Existing and new defenses

| Vector | Existing P6 | This PR |
| --- | --- | --- |
| Same reported ASN / exact exit / network name | pairwise rejection | transitive class, IPv4 /24 and IPv6 /48 |
| VPN Gate / VPNObratno | shared VPN_GATE_VOLUNTEER lineage | preserved, explicit diagnostic collapse |
| Globalping, OONI | distinct GLOBALPING, OONI_PROBE lineages | explicit map, no access attestation inferred |
| Repeat / replay | 6h minimum gap, 30m control, 48h TTL, ID checks | preserved; separate deterministic effective window counts |
| Conflicting verdict | existing UNKNOWN | preserved; strict quorum reports CONFLICT |
| Unknown access / hosting / relay | no confirmed access ASN | strict subscriber quorum cannot be reached |

Example: two VPN exits in one /24 with different reported ASNs yield raw=2,
reported network classes=1, subscriber access ASNs=0. Five eligible
measurements inside 3 minutes yield one temporal window. The helper's
synthetic normalized positive test is not evidence that any public source
can provide trusted subscriber provenance.

P7 projects per-target/per-phase raw and effective counts and collapse reasons
without disclosing exit addresses. HOST/PREFIX separation, signed inbox,
HOLD, production registries, client names and workflows are unchanged.
The review schedule's authenticated inbox is a different trust boundary;
this PR does not wire public observations into that inbox.

## Acceptance

Expected zero production delta, not measured. Full Build, exact HEAD CI,
snapshot input hashes and actual interval delta pending. If source drift
exists, use project delta methodology; never claim unmeasured PASS.
Rollback via git revert in a new branch and PR. No merge or production dispatch.
