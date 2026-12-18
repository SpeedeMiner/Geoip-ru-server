# ASN gap review — 2026-12-18

## Decision

This is a **review-only candidate inventory**. It is deliberately not wired into the production company-ASN registry or policy. No production DIRECT/PRIVATE inputs, route admission, client contract, or publication path are changed by this PR.

## Reconciliation

- Current production company registry and policy on `main`: 275 ASN rows each.
- Supplied expanded registry and expanded policy: 535 unique ASN rows each.
- The supplied delta is exactly 260 unique additions over the current 275-row registry; the expanded registry and policy have identical ASN sets.
- Delta country split: RU 143, BY 60, KZ 57.
- Proposed class split: 78 `CORE_CORPORATE`, 182 `SHARED_INFRA`.
- Of the 182 shared-infrastructure candidates, 62 are marked `LOCAL_CLOUD`; the remaining 120 are ordinary `SHARED_INFRA`.

## Why the 260 rows are not admitted here

The supplied delta provides one ASN lookup/reference URL per row: 209 `ipinfo.io`, 50 `bgp.he.net`, and one `ipv4.bgp.he.net`. Those references are useful discovery leads, but the supplied package does not contain the per-claim evidence records, independent source-family quorum, active-prefix snapshot, freshness proof, exact-coverage result, or conflict checks required by the current v42 admission pipeline. None of these 260 ASN IDs is present in the current checked-in `v42-asn-research-state.json`.

The repository's v42 policy requires, among other gates:
- at least two independent evidence families and evidence no older than 14 days;
- corroborated ownership and RU/BY/KZ affiliation, with no conflicting claims;
- active BGP announcements and exact prefix-coverage evaluation;
- independent infrastructure-purpose evidence for `CORE_CORPORATE` and `LOCAL_CLOUD`;
- Global Infrastructure Guard, PRIVATE, mandatory hard-exclusion and regional admission-exclusion checks;
- batch selection through the isolated review/admission workflow (maximum 25 ASNs per batch) and required PR CI.

Ordinary `SHARED_INFRA` is classification/provenance only; it does not independently add prefixes to DIRECT. `LOCAL_CLOUD` is different: it carries protected coverage semantics, so the 62 flagged rows require the same stricter validation as other protected admission candidates. Therefore bulk-copying the supplied 535-row expansion into production would bypass the repo's current evidence process and could materially enlarge protected DIRECT coverage.

## Datacenter/hosting inventory cross-check

The separate RU/KZ/BY datacenter/hosting file contains 156 unique ASNs. 151 are already represented in the supplied 535-row expansion. Five entries marked RU-linked in the submitted datacenter/hosting inventory are not included in that expansion and remain review-only: AS44051 (Fornex; source label RU-linked ES), AS199524 (G-Core Labs; RU-linked LU), AS203755 (ITGLOBAL.COM NL B.V.; RU-linked NL), AS215439 (PLAY2GO INTERNATIONAL LIMITED; RU-linked EU), and AS198037 (SPACECORE SOLUTION LTD; RU-linked EU). The EU labels do not establish a local ASN registration. Do not admit these ASNs wholesale based only on Russian customer/service association; any local allocation should be considered at exact-prefix scope with current assignment and origin evidence. For AS199524, a specific KZ customer-assigned prefix would not justify importing the global ASN's full announced space. Do not admit these ASNs wholesale based only on Russian customer/service association; any local allocation should be considered at exact-prefix scope with current assignment and origin evidence. For AS199524, the existence of an individual KZ customer-assigned prefix would not justify importing the global ASN's full announced space.

## Inventory schema

`company-asn-gap-candidates.tsv` retains the 260 candidate IDs, country, proposed class, the supplied `LOCAL_CLOUD` flag, and `REVIEW_STATUS=RESEARCH_REQUIRED` on every row. Every row is a candidate, not an approval. `LOCAL_CLOUD_CANDIDATE` is copied from the submitted policy note and is not a production policy decision.

## Next safe action

Run these 260 ASNs through the existing v42 discovery/research workflow, refresh evidence within the allowed freshness window, and let the normal isolated admission planner split eligible rows into batches of at most 25. Only exact accepted candidates should later be copied into the production registry and policy, after exact-HEAD CI and production gates pass.


## Original input provenance

The supplied expanded organization registry and expanded policy are retained in this PR as source snapshots:

- [`geoip_RU_company_asns_v42_expanded.tsv`](sources/geoip_RU_company_asns_v42_expanded.tsv) — 535 ASN records, source file 43,576 bytes, source SHA-256 `61c3a8b2ac9b3f59b8d10ce0422f30fda93e802320fc838cff490111c24ab97d`.
- [`geoip_RU_company_asn_policy_v42_expanded.tsv`](sources/geoip_RU_company_asn_policy_v42_expanded.tsv) — 535 policy records, source file 54,399 bytes, source SHA-256 `5869337906379dcee903677501aabce0941b0f8cfa8294817a5d96b2266f2260`.

The supplied `geoip_RU_missing_asns_delta.tsv` is not duplicated as a second 260-row list: its ASN set is already represented by the candidate inventory above, while the expanded registry and policy preserve the organization, evidence URL, proposed class and policy details. The original delta file SHA-256 is `39ea7f7f30cdc73a8d7b41300dc75501e321abb7606051d6b06b79fe419c033a` (46,877 bytes).

The separate `ru_kz_by_datacenters_hostings.tsv` was used for the 156-ASN cross-check and the five foreign-registered RU-linked holds described above. Its source SHA-256 is `d18fa7dc5ffb73e237b32e4bb5c0bdbcd20194a2af3562627ed5fa37e947dbd4` (17,511 bytes). It is not currently included byte-for-byte in this PR; the file should be reattached as a source snapshot before anyone attempts to reproduce that secondary cross-check independently.


**Integrity note:** the uploaded expanded ASN registry was reproduced into the PR as 535 ASN rows, but the resulting PR copy is 43,577 bytes versus 43,576 bytes in the original upload. Its content hash therefore does not match the original file hash above; treat it as a transcription requiring byte-level reconciliation before using it as a canonical source. The policy TSV does match its uploaded SHA-256 exactly.
