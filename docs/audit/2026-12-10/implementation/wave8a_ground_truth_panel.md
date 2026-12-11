# Wave 8A — F-048: independent IP-only policy sentinel panel

## Status and isolation

Base main: f235e8a67d998a110d378bad9b8f6cd27c1d3932 (merged PR #132).
FINDINGS.tsv F-048 and REACHABILITY_AND_VALIDATION.md section "Метрики качества и эталонная выборка" require a frozen independent, stratified reference. Existing validate_v41_routing_matrix.py checks known fixtures and DAT/SRS parity but is not a statistical holdout or a paired confusion evaluator. This is a **starter policy sentinel panel, shadow only**, not a claim of measured nationwide RF quality or complete Stage 10 M01–06.

Four new files only. No workflow, source, policy, hold, client name or production registry changes. Panel is outside .github/data. No production task invokes the evaluator. No probe, DNS lookup, admission or publication is performed. Roll back with git revert of the Wave 8A commits (or the eventual squash commit), through a separate PR; no manual release/cdn changes.

## Panel methodology

Schema: entry_id, target_cidr, af, stratum, expected_route, scope, entity_name, provenance_source, verified_at, rationale; optional final priority column. Dates from date-only evidence are encoded at 00:00:00 UTC as a day marker, **not** an observation timestamp. Strict CIDR, AF, scope, ID, UTC and stratum/route validation. Overlapping rows are rejected unless strictly nested with an explicit higher child priority; subtract the child from parent effective scope (no double count). Equal ranges rejected. Freeze the panel before evaluating a candidate.

| Stratum | IPv4 | IPv6 | Evidence / limitations |
|---|---:|---:|---|
| RU_CORE_SERVICES | 1 | 1 | Official Yandex SmartCaptcha destination validation API (also audit SOURCES_AND_COVERAGE); not a bank/gov/telecom sample yet |
| RU_REGIONAL_AND_LOCAL_CLOUD | 1 | 1 | Exact NetCrafters assignment/geofeed/RIS/RPKI archival review and exact AS218750 RU assignment in policy; shared admission-evidence lineage, not independent RF test |
| FOREIGN_AND_GLOBAL_SERVICES | 1 | 1 | Official Telegram pinned feed and mandatory project exclusion; policy control, not measured blocking |
| GLOBAL_CDN_HARD_EXCLUDED | 1 | 1 | Official Cloudflare shared edge ranges and DENY_GEOIP_ONLY policy; not proof that every CDN tenant is unreachable. Review/split on a separately documented authorized exception |
| PRIVATE_AND_SPECIAL | 7 | 4 | IANA/RFC1918/3927/6598/5737/4291/4193/3849 independent standards |
| DISPUTED_OBSERVE_ONLY | 2 | 1 | VPC tenant scope, AU/covering-child origin ambiguity, AS218750 anycast; no forced route label |
| Total | 13 | 9 | 22 entries |

Source pointers are retained per row. The official Cloudflare and SmartCaptcha documentation was checked on 2026-12-11. Existing audit examples and reviewed assignments are used only where the underlying evidence supports the label; no inference from candidate DAT membership, no copying the routing fixture list, no guessed brand IPs. Some sentinels share lineage with existing policy inputs (Telegram, reviewed operator and assignment records); they measure conformance, not independent empirical holdout performance. Never infer an entire network from a host or from country/ASN alone.

For the next revision, freeze an independent service/sector inventory, seed by service/ASN ID independent of candidate coverage, add bank/payment, government, telco/mobile/fixed, education, non-web, BY/KZ, approved foreign and additional global controls, IPv6 and regional operator coverage. Keep disjoint calibration/holdout by organization, do not tune on holdout, maintain stable IDs, record sampling frame and probability if known, time/TTL, provenance lineage and label reviewer. After P1–P7 obtain authorized matched RF measurements across two independent access ASNs and two time windows, healthy controls, same AF, DNS/SNI/HTTP and matched foreign control for negative claims. Unknown or disputed is OBSERVE; retired endpoints and no AAAA separately documented, never counted as failures. Review stale evidence and freeze both versions for paired bridge. A service/control without reliable evidence stays absent or OBSERVE. No broad probing or production use.

## Evaluation contract

IP-only pinned policy profile: RU membership = predicted DIRECT; no RU membership = non-DIRECT for binary confusion. PRIVATE is evaluated separately; actual client domain-first PROXY/DIRECT rules, fallback, DNS and Geosite are not replayed. Thus no end-to-end client accuracy claim. HOST = one address, PREFIX = entire effective interval. A DIRECT row is TP only if fully covered, otherwise FN; a PROXY row is FP on any overlap, otherwise TN. Partial rows retain exact total/covered counts, decimal strings for IPv6. PRIVATE leak if any RU intersects expected PRIVATE; missing PRIVATE separately reported. Also compute full actual RU intersection PRIVATE outside panel. OBSERVE only NONE/PARTIAL/FULL. Unweighted per-row counts, stratified AF; numerator/denominator and null for undefined rates. FPR=FP/(FP+TN), FNR=FN/(FN+TP); also FP/(TP+FP) (audit M03). F1=2TP/(2TP+FP+FN). No national rate, no CI for this convenience/clustered sample; UNKNOWN RF evidence and statistical CI are NOT_MEASURED.

Paired changes compare exact set differences per entry, including partial-to-partial relocation (never cancel lost and added addresses). fixed_* means corrected addresses, not necessarily a fully fixed row. Gate NO_GO on new false DIRECT/PROXY, new missing PRIVATE or any current PRIVATE leak, including full RU/PRIVATE overlap. Exit 0 success, 1 regression with --fail-on-regression, 2 invalid input. Explicit opt-in CLI only; not a production gate. Reports deterministic, write only to new caller-selected output paths.

DAT uses the existing read-only protobuf parser and exact RU/PRIVATE categories. Pure IP text lists and sing-box decompiled version-1 single ip_cidr rule JSON require explicit PRIVATE companion. SRS decompile uses locally installed sing-box; no network/install. MRS can be evaluated as a trusted decoded CIDR text export using the project's pinned mihomo conversion, not raw MRS. For production artifact parity use existing routing matrix and MRS validator (not a substitute for them).

Examples (from repository root, with Python dependencies installed):
```sh
python3 .github/scripts/audit_v42_ground_truth.py --validate-panel
python3 .github/scripts/audit_v42_ground_truth.py --candidate /tmp/snapshot/geoip_RU.dat --json-out /tmp/ground.json --md-out /tmp/ground.md
python3 .github/scripts/audit_v42_ground_truth.py --baseline /tmp/base/geoip_RU.dat --candidate /tmp/candidate/geoip_RU.dat --fail-on-regression --json-out /tmp/paired.json --md-out /tmp/paired.md
python3 .github/scripts/audit_v42_ground_truth.py --candidate /tmp/ru.json --candidate-private /tmp/private.json
python3 -m py_compile .github/scripts/audit_v42_ground_truth.py .github/scripts/test_audit_v42_ground_truth.py
ruff check --select E722,F401,F541,B008,B023,B904,SIM115,PLW1510 .github/scripts/audit_v42_ground_truth.py .github/scripts/test_audit_v42_ground_truth.py
python3 -m unittest discover -s .github/scripts -p test_audit_v42_ground_truth.py -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
```

## Measured production baseline (2026-12-11)

Release commit add2d07225fe51fd4223d5453cb42afb73c2f435; schema 3 release manifest source_commit matches base main. Workflow run 48737740904 attempt 1; DAT blob 239e6a7c74ea73ac0fa7a5553e63a127f3895cfe, 179773 bytes; manifest DAT SHA-256 56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62 (manifest value, not independently recomputed). Production DAT was fetched and decoded **programmatically inside GitHub API execution**, not loaded into model context. Exact BigInt intervals against the frozen TSV; no raw ranges emitted. This is an independent oracle for the new Python tool, not an executed Python CLI report (API-only environment; CLI replay and lint/test execution require CI or local runner).

| Group | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| Overall | 22 | 4 | 0 | 0 | 4 | 4/4 | 4/4 | 8/8 | 0/4 | 0/4 |
| IPv4 | 13 | 2 | 0 | 0 | 2 | 2/2 | 2/2 | 4/4 | 0/2 | 0/2 |
| IPv6 | 9 | 2 | 0 | 0 | 2 | 2/2 | 2/2 | 4/4 | 0/2 | 0/2 |
| RU_CORE_SERVICES | 2 | 2 | 0 | 0 | 0 | 2/2 | 2/2 | 4/4 | N/A | 0/2 |
| RU_REGIONAL_AND_LOCAL_CLOUD | 2 | 2 | 0 | 0 | 0 | 2/2 | 2/2 | 4/4 | N/A | 0/2 |
| FOREIGN_AND_GLOBAL_SERVICES | 2 | 0 | 0 | 0 | 2 | N/A | N/A | N/A | 0/2 | N/A |
| GLOBAL_CDN_HARD_EXCLUDED | 2 | 0 | 0 | 0 | 2 | N/A | N/A | N/A | 0/2 | N/A |
| PRIVATE_AND_SPECIAL | 11 | 0 | 0 | 0 | 0 | N/A | N/A | N/A | N/A | N/A |
| DISPUTED_OBSERVE_ONLY | 3 | 0 | 0 | 0 | 0 | N/A | N/A | N/A | N/A | N/A |

Each of the four binary strata has exactly one corresponding correct IPv4 and IPv6 row. PRIVATE 11/11 complete, leak 0, missing 0 (IPv4 7/7, IPv6 4/4). OBSERVE: observe-vpc4 FULL, observe-ws4 NONE, observe-anycast6 FULL. No partial observations. All 8 binary labels correct, not a national estimate.

| Category | IPv4 CIDR | IPv4 addresses | IPv6 CIDR | IPv6 addresses |
|---|---:|---:|---:|---:|
| RU | 12023 | 51982268 | 2566 | 931592924575000302092059276214272 |
| PRIVATE | 21 | 592708862 | 130 | 4325545831231176725068219651071148031 |

Exact DAT RU/PRIVATE and DAT RU/effective published block mask intersections = 0 for both families (independent API oracle). Production build job 149822244805 reports successful hard gate, zero protected missing and exact SRS RU/PRIVATE and MRS RU parity; publish job 149825243354 successful. These are production baseline checks, not evidence that this PR's CI has finished. No independent SRS/MRS binary decode in API execution. Check production invariants on a pinned replay for any future candidate. No changes to production files implies zero code-induced coverage delta for identical inputs; a fresh live build can have unrelated source drift.

## Acceptance and remaining limits

- F-048 confirmed and base pinned; starter shadow evaluator and panel delivered. Full empirical measured ground truth remains pending independent RF/holdout expansion.
- New-file-only scope; confirm with GitHub Compare before PR.
- Offline unit tests added; local Python/Ruff/full suite and Python-on-snapshot replay not executed by GitHub API alone. Existing passive PR checks may cover syntax/lint/tests depending on path filters; record actual result, not inferred PASS.
- No workflow dispatch, no merge, no writes to main/release/cdn. Keep this evaluator manual/shadow.
