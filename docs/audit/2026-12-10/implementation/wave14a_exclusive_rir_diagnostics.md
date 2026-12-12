# Wave 14A — F-008, step 1: exclusive regional RIR diagnostics

**Disposition: NO_GO for step 2. Diagnostic only. No production coverage, registry, client contract or workflow change.** Addresses F-008 measurement; does not close the underlying regional-admission risk or authorize exclusion.

## Immutable evidence

- Main pinned at 877fede6a15457cb30c3b96abe90171d0ac01eac (P4 #142 already present, F-048 evaluator/panel present). Release 36150d98e0575e2527dda436c950968aa1eae189, immutable tag [geoip-v41-snapshot-48843185586.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48843185586.1) resolves to the same release commit (Compare identical). Release manifest source_commit exactly equals pinned main. [Production run 48843185586](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48843185586), build 150188472845, publish 150192972561, both success. Review/snapshot time: 2026-12-11 UTC; quality report generated 2026-12-11T18:08:49.226162Z.
- DAT blob 239e6a7c74ea73ac0fa7a5553e63a127f3895cfe, manifest SHA-256 56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62, 179773 bytes. Release manifest blob cdfa140871f642149accff1b6a31aa8bc88c067e. Subsequent offline verification of the frozen Actions candidate artifact 16554963340 (ZIP SHA-256 6c5d70a45052a8c486f6b27582fd2152d736e302cdb1471895ed0b1ee570ef58) confirmed all 16 release manifest asset sizes and SHA-256 hashes. Release manifest SHA-256: 78a0e79e40a3b31530b82918b2fcac6222cf4869c154f608f39f7a0cd5c6f7b5.
- RIR normalized inventory blob 1d47d77c18f54e4e98cf23bf2f7c353af09537da; decision/source prefix provenance blob 09077424b64253b126d1ae79efd0e52482860eb8; selected-origin input blob 71760550539a277118d4fde5472818e92da7ecc8; effective block mask blob 3909e220cefc728c83f04d8febb6fb3964231194. Inputs fetched programmatically through GitHub API at immutable refs, only aggregate output exposed. No full IP dump, raw BGP table or binary in the model context.
- Evidence method: independent exact BigInt interval oracle over decoded protobuf DAT, normalized RIR and published prefix provenance, selected/regional origin inputs and pinned company policy, research state and F-048 panel. **Not an executed Python CLI report.** Python CLI replay, lint and full suite must be verified separately on passive CI or a local offline runner. No live source substitution.
- F-008 in FINDINGS.tsv: country registration is a stand-alone DIRECT decision, not geolocation. Confirmed in build_rir_rukzby_prefixes.py:91–114 and build_v41_overlay.py:946, 1004–1020, 1066–1148. Wave 0 measured RIR omission (2,679,493 IPv4 / 717965757402139239872083766804480 IPv6 loss) on a different pinned snapshot; not the present set subtraction. Wave 7C raw RIR omission was blocked by the RIPE sanity gate; no weakening. Wave 8A established a starter policy sentinel panel, not measured national reachability.

## Decision inventory and set identity

Current authoritative-core base (v42_legacy_compat.py, v42_shared_infra.py) admits selected independent regional, CORE and LOCAL_CLOUD origins plus exact static overrides. Overlay additionally uses RIR RU/BY/KZ, reviewed operator, verified service overlay, reviewed BYOIP, reviewed CDN, and eligible HOLD; BYOIP and reviewed CDN registries empty and manifest retention records empty at this baseline. Advisory Hydra, W1ZARDZ, v2fly, Loyalsoldier and ordinary SHARED_INFRA are NOT independent admissions. Resolver-only protection is not an admission. Use the explicit selected-origin partition and provenance rows for actual decision layers, never every provenance row.

For each AF, half-open integer intervals:
E = (RU intersect RIR) minus NON_RIR; O = (RU intersect RIR) intersect NON_RIR. E and O disjoint; union exactly RU intersect RIR; RU minus union(RIR, NON_RIR) empty for both AF. Counts below merge adjacent intervals, not original RIR records or CIDR counts. Interval counts are not additive after splitting.

| Metric | IPv4 | IPv6 |
|---|---:|---:|
| Production DIRECT addresses | 51982268 | 931592924575000302092059276214272 |
| Production DIRECT intervals | 9759 | 2527 |
| DIRECT intersect RIR addresses | 50441662 | 910411230112967631105220457529344 |
| DIRECT intersect RIR intervals | 7973 | 2286 |
| Non-RIR overlap addresses | 47767289 | 192445473919754210847765865431040 |
| Non-RIR overlap intervals | 8562 | 1472 |
| Exclusive addresses | 2674373 | 717965756193213420257454592098304 |
| Exclusive intervals | 2479 | 2315 |
| Exclusive / DIRECT (percent, rounded down to 4 decimal places) | 5.1447% | 77.0686% |
| Exclusive /48 equivalents | N/A | 593887354 |
| Exclusive /64 equivalents | N/A | 38921001631744 |
| Unattributed DIRECT addresses | 0 | 0 |

Equivalents count address-space volume, not independently routed networks or usable hosts. Exact IPv6 counts and ratios use integers/rationals.

### RIR resource status and canonical exclusive CIDR lengths

| Status | IPv4 intervals | IPv4 addresses | IPv6 intervals | IPv6 addresses |
|---|---:|---:|---:|---:|
| allocated | 2053 | 2233082 | 2123 | 717965521661604415019394699100160 |
| assigned | 430 | 441291 | 192 | 234531609005238059892998144 |
| legacy | 0 | 0 | 0 | 0 |
| conflict / unknown | 0 | 0 | 0 | 0 |

Canonical CIDR cover of exclusive intervals (not original allocation lengths):
- IPv4 prefix length:count: 16:3, 17:4, 18:9, 19:35, 20:77, 21:165, 22:511, 23:681, 24:1506, 25:9, 26:4, 27:3, 28:3, 29:7, 30:14, 31:19, 32:31.
- IPv6 prefix length:count: 29:851, 30:211, 31:273, 32:638, 33:199, 34:242, 35:260, 36:280, 37:255, 38:252, 39:261, 40:261, 41:260, 42:264, 43:268, 44:276, 45:283, 46:323, 47:344, 48:550.

Selected-origin evidence intersection: 0 intervals / 0 addresses in both AF. All exclusive blocks lack selected-origin evidence, which is partly structural because selected independent origins are subtracted. This does NOT establish global BGP absence. Subsequent Actions API artifact download enabled offline BGP analysis. The retained RIS bundle SHA-256 70aa91a2be91b943583d86dd7b91860857a89b87195d87f0da2049e45f67705e matches the release manifest. Its IPv4/IPv6 dumps contain 1272796/323283 rows and SHA-256 46fdbb276c222aaf30a0e9b5f5e12263871b8605fc14448468f144d06f4472c2 / 5f5d9f33cc216dfebc90cbd820e04dc708d6e5b94736d3638b49cd5aa6d049d5. An independent offline Python integer-interval oracle re-established exactly the same E as the API oracle.

| Snapshot visibility scope | AF | Observed addresses | Not observed addresses | E blocks with any overlap | E blocks fully observed | E blocks without overlap |
|---|---|---:|---:|---:|---:|---:|
| ipverse global union | IPv4 | 524287 | 2150086 | 595/2479 | 498 | 1884 |
| ipverse global union | IPv6 | 64173329493499265915402410000384 | 653792426699714154342052182097920 | 232/2315 | 100 | 2083 |
| RIS >=1 peer | IPv4 | 563584 | 2110789 | 662/2479 | 543 | 1817 |
| RIS >=1 peer | IPv6 | 717965756193213420257454592098304 | 0 | 2315/2315 | 2315 | 0 |
| RIS >=5 peers | IPv4 | 528511 | 2145862 | 604/2479 | 506 | 1875 |
| RIS >=5 peers | IPv6 | 64242673478549254533010975358976 | 653723082714664165724443616739328 | 238/2315 | 102 | 2077 |
| ipverse union RIS >=1 | IPv4 | 563584 | 2110789 | 662/2479 | 543 | 1817 |
| ipverse union RIS >=1 | IPv6 | 717965756193213420257454592098304 | 0 | 2315/2315 | 2315 | 0 |

All observed intersections belong to UNCLASSIFIED_OR_NO_METADATA; the other categories are empty. For RIS >=5 peers block visibility is 604/2479 and 238/2315 respectively. Definition: any overlap with a covering or child route, not proof of an exact allocation announcement or reachability. The RIS weak-visibility set contains a /3 IPv6 covering route seen by one peer; hence >=1-peer IPv6 address overlap is non-discriminating, NOT evidence of widespread operational announcement. Neither not-observed nor weakly observed means safely removable. Use >=5 peers as an additional sensitivity slice, not a policy gate. Exclude default/mapped routes and invalid numeric origins; ambiguous AS_SET retained. Sources: frozen build artifact global ipverse prefix sidecar and raw RIS dumps in the pinned bundle; no current feeds substituted. Reproduce the ipverse slice with the tool using --bgp "$SNAP/geoip_RU_global_bgp_prefixes.txt" --bgp-scope global_snapshot; for RIS provide decoded CIDR list generated from each frozen gzip dump by parsing origin/prefix/peers and applying the above filtering (threshold 1 or 5), then run separately. RPKI: NOT_MEASURED, no VRP validation, proves_geolocation=false, allows_auto_admission=false. Do not interpret RPKI UNKNOWN or an unobserved prefix as foreign or disposable.

### Mutually exclusive purpose classification

Explicit prefix-scoped metadata only. Pinned research state v42-asn-research-state.json yields 54 ISP and 2 hosting/cloud prefix claims from records with SUFFICIENT evidence, explicit infrastructure type, HIGH regional and ownership confidence, RU/BY/KZ registration, MEDIUM/HIGH infrastructure confidence and retained source references. Explicit reviewed foreign assignment exclusions contribute 20 risk claims from provenance. These are not inferred by organization name, RIR country alone, or stale ASN-to-prefix expansion. Generic CORPORATE research label cannot distinguish bank, government, industrial or other enterprise use and is not promoted to an exact purpose. No prefix claim intersects E on this baseline. Conflicting or unsupported classifications stay unknown. The tool also accepts explicitly evidenced prefix/category/provenance/verified_at TSV for all seven categories.

| Purpose | IPv4 blocks | IPv4 addresses | IPv6 blocks | IPv6 addresses | /48 eq | Selected BGP visible blocks | Protected union addresses v4/v6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| ISP_AND_TELECOM_ACCESS | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| BANKS_AND_FINTECH | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| GOVERNMENT_AND_PUBLIC_SECTOR | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| REGIONAL_HOSTING_AND_LOCAL_CLOUD | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| ENTERPRISE_AND_CORPORATE | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| FOREIGN_OR_DUAL_USE_RISK | 0 | 0 | 0 | 0 | 0 | N/A | 0/0 |
| UNCLASSIFIED_OR_NO_METADATA | 2479 | 2674373 | 2315 | 717965756193213420257454592098304 | 593887354 | 0/2479; 0/2315 | 0/0 |

Unknown = 100% of E in both AF; zero classified does NOT prove no ISP, bank, public-sector, hosting, enterprise or foreign-use assignments. Protected address/block shares = 0 for the nonempty category and N/A for empty categories. All three exact protection intersections CORE, LOCAL_CLOUD, VERIFIED_SERVICE_OVERLAY = 0/0 addresses, because independent admission sources are subtracted. These measures cannot establish absence of other valuable services.

## F-048 sentinel intersection and category what-if

Panel frozen from pinned main, 22 rows (13 IPv4, 9 IPv6). No priority overlaps in current panel. IP-only profile: expected DIRECT requires full row coverage, expected PROXY requires no RU overlap, PRIVATE separately, OBSERVE not counted. Baseline binary TP/FP/FN/TN = 4/0/0/4, 2/0/0/2 per AF; precision, recall, F1 all 1, both families and overall. All 11 PRIVATE rows are outside RU; production full RU/PRIVATE intersection zero. Panel does not contain independent bank/government/telecom/BY/KZ strata yet.

| Stratum | Rows v4/v6 | Baseline direct state | E intersections v4/v6 |
|---|---:|---|---:|
| RU_CORE_SERVICES | 1/1 | FULL/FULL | 0/0 |
| RU_REGIONAL_AND_LOCAL_CLOUD | 1/1 | FULL/FULL | 0/0 |
| FOREIGN_AND_GLOBAL_SERVICES | 1/1 | NONE/NONE | 0/0 |
| GLOBAL_CDN_HARD_EXCLUDED | 1/1 | NONE/NONE | 0/0 |
| PRIVATE_AND_SPECIAL | 7/4 | NONE/NONE | 0/0 |
| DISPUTED_OBSERVE_ONLY | 2/1 | 1 FULL + 1 NONE / 1 FULL | 0/0 |

No effective panel entry intersects any category. The following rows are separate counterfactuals, not a combined omission. New false-PROXY and fixed false-DIRECT count affected entries AND changed addresses; for all rows both counts zero for each AF. All precision/recall/F1 deltas zero, both AF and overall (all remain 1). Protected CORE/cloud/overlay loss each 0/0.

| Category | Removed IPv4 addresses | Removed IPv6 /48 eq | New false-PROXY v4/v6 | Fixed false-DIRECT v4/v6 | Delta P/R/F1 | Disposition |
|---|---:|---:|---:|---:|---|---|
| ISP_AND_TELECOM_ACCESS | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| BANKS_AND_FINTECH | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| GOVERNMENT_AND_PUBLIC_SECTOR | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| REGIONAL_HOSTING_AND_LOCAL_CLOUD | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| ENTERPRISE_AND_CORPORATE | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| FOREIGN_OR_DUAL_USE_RISK | 0 | 0 | 0/0 | 0/0 | 0/0/0 | no candidates measured |
| UNCLASSIFIED_OR_NO_METADATA | 2674373 | 593887354 | 0/0 | 0/0 | 0/0/0 | NO_GO_UNKNOWN |

The last row quantifies the blind spot, **not** a recommendation or permission to remove unknown space. An unchanged tiny convenience panel despite losing 77.0686% of current IPv6 DIRECT is evidence of insufficient coverage of the evaluation frame, not evidence of zero practical False-PROXY risk. No demonstrated False-DIRECT benefit.

## Reproduction, limits and gates

Read-only Python tool accepts explicit frozen CIDR/TSV inputs, or authoritative-core published provenance adapter. Use same snapshot, extract the pinned registry/block/RIS bundles to a read-only input directory by the existing offline snapshot procedure; never download today's feeds in place of these. Verify release manifest digests and exact main/release before measuring. Retained raw Telegram file is in block/registry bundle as applicable; repository contents API did not expose it as a standalone file. Pass the official frozen Telegram input explicitly. For optional full BGP analysis supply a separately verified decoded global snapshot CIDR list (document collection scope/threshold); selected-origin file is default, not proof of global visibility. An absence even in a particular global snapshot is not proof of persistent non-announcement.

From repository root, with snapshot sidecars in SNAP and decoded block inputs in the same directory (adapt paths to actual extracted bundle; no production writes):
~~~sh
python3 .github/scripts/audit_v42_wave14a_exclusive_rir.py \
  --as-of 2026-12-11T18:08:49.226162Z \
  --production-direct "$SNAP/geoip_RU.dat" \
  --rir "$SNAP/geoip_RU_BY_KZ_rir_registered_prefixes.tsv" \
  --provenance "$SNAP/geoip_RU_v41_prefix_provenance.tsv" \
  --selected-origins "$SNAP/geoip_RU_BY_KZ_asn_bgp_prefixes.txt" \
  --regional-origins "$SNAP/geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt" \
  --company-policy .github/data/geoip_RU_company_asn_policy.tsv \
  --byoip .github/data/v41-reviewed-corporate-byoip.tsv \
  --research-state .github/data/v42-asn-research-state.json \
  --panel .github/eval/v42-ground-truth-panel.tsv \
  --mandatory-tagged "$SNAP/geoip_RU_blocked_ip_exact_and_legacy_hard.txt" \
  --telegram "$SNAP/telegram-official-cidrs.txt" \
  --effective-hard "$SNAP/geoip_RU_v41_blocked_ip_exclusions.txt" \
  --json-out /tmp/wave14a-new.json --md-out /tmp/wave14a-new.md
python3 -m py_compile .github/scripts/audit_v42_wave14a_exclusive_rir.py .github/scripts/test_audit_v42_wave14a_exclusive_rir.py
ruff check --select E722,F401,F541,B008,B023,B904,SIM115,PLW1510 .github/scripts/audit_v42_wave14a_exclusive_rir.py .github/scripts/test_audit_v42_wave14a_exclusive_rir.py
python3 -m unittest discover -s .github/scripts -p test_audit_v42_wave14a_exclusive_rir.py -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
~~~

Explicit mode instead of provenance adapter: repeat --non-rir for every independent decision CIDR input and supply --core, --local-cloud, --verified-service-overlay; --metadata prefix/category/provenance/verified_at TSV (explicit reviewed prefix scope, not a guessed holder label). Missing attribution of any RU address fails closed. Tool cannot independently prove completeness of a caller-omitted overlapping source; snapshot binding and inventory review are mandatory. It emits input hashes, exact decimal address strings/rational equivalents and aggregate JSON/Markdown only, refuses existing output paths, has no network/API/production mutation. JSON contains per-stratum/per-AF evaluator data and paired address changes. No workflow calls it.

### Step 2 (only after P7 and Wave 7A)

- Keep all existing DIRECT on this evidence. Protect ISP/mobile/access, banking/payment, public/educational/medical and local-cloud/service coverage once identified. Enterprises need destination-purpose proof, not a blanket cut.
- FOREIGN_OR_DUAL_USE_RISK is a possible targeted research queue, currently no measured exclusive candidates. Unknown remains fail-closed. RIR country, allocation status, ASN registration, selected/global BGP presence/absence, RPKI alone, or zero panel overlap never authorize removal.
- Need prefix-level reviewed RDAP allocation/assignment holder, geofeed/lease/tenant evidence and time binding, global multi-origin BGP/visibility including child prefixes, conservative sector inventory, independent bank/public-sector/telco/mobile/BY/KZ IPv4+IPv6 sentinels. P1–P7 must provide authorized exact service endpoints, matched RF/control evidence across independent access ASNs and time windows, per-AF DNS/SNI/TCP/TLS/HTTP and healthy controls, unknown on ambiguity, no generalization from host to supernet. Keep calibration separate from holdout. Wave 7A/P7 completion, pinned paired replay, zero protected loss and explicit measured False-DIRECT benefit with assessed False-PROXY cost required before proposing any per-category changes. No automatic registry or exclusion modification.

## Acceptance and rollback

- PASS: F-008 checked against pinned live main and F-048 present; matching production release/source commit and exact interval partition. Production run validates hard/DIRECT policy and exact client rule-set compilation/parity; quality report shows protected missing 0 for CORE, BYOIP, LOCAL_CLOUD and VERIFIED_SERVICE_OVERLAY in both AF.
- Independent API oracle: RU intersect PRIVATE = 0; RU intersect tagged mandatory portion = 0; RU intersect published effective hard mask = 0 for both AF. The frozen Actions candidate artifact also supplies the official Telegram list. Independent offline exact interval replay confirms RU intersect (tagged hard union official Telegram) = 0 in both AF, and independently confirms the published effective hard and PRIVATE intersections. DAT/SRS/MRS parity is confirmed by the production build; SRS/MRS not independently decoded in this oracle. PR-specific frozen parity still requires passive CI/replay. No false claim of fresh live build equality.
- Only three new diagnostic/test/report paths; no existing file edited, no production path invocation or change. Code-induced production delta is structurally zero for identical inputs; live source drift may still occur in passive CI. Client filenames and HOLD logic untouched (behavioral change N/A).
- Offline tests added (positive, negative, boundary, deterministic rendering); initial PR head workflow 48864019615 passed Python syntax for both new files and Ruff on the diagnostic script (workflow excludes test files from Ruff); corporate evidence workflow 48864019662 passed. Full suite and exact CLI-on-snapshot not executed by the independent oracle. Require passive CI or the exact offline commands above; verify Compare file scope and passive results in PR body. Never trigger production workflow manually, merge, or edit release/cdn.
- Rollback: close unmerged PR or revert its commits/squash commit through a new PR using git revert (git revert -m 1 for merge commit); no manual changes to release/cdn.
