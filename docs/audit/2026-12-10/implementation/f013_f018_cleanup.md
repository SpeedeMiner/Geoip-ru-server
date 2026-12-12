# F-013 / F-018 — deferred P2 contracts and checks cleanup

## Baseline and scope

Base main: `648f95f77e91ebb9ca7f4ac0e977e5726e64195a` (tree `71b78d5ff17c4e3a7b3890bccfd810c81322ffed`). F-023 was merged as `fcf71bf8ec77c53f8ebd5b379ead91a99a76df30`; its first publication was blocked by source health. The subsequent F-043 main push [49005822557](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49005822557) completed build and publish successfully. Baseline candidate artifact: 16630193059, SHA-256 147db63ef9d17bd13af6be2729b7234908475d3899ba2d7a41a7867747d9701b (API metadata; archive not yet independently verified).

FINDINGS.tsv and implementation/p2_contracts_docs_cleanup.md (#135) were checked against this main. F-013 was deferred because the maintenance/review scheduler changes overlapped parallel work; F-018 because publisher workflow changes overlapped parallel work. Neither was fully closed. F-013 is specifically the inability to remove the final pin; shared-infra partition already accepts zero static pins when independently selected coverage is nonempty. F-018 is the branch-name-dependent historical PR checks inside the publisher.

F-013 commit: 3046db7be2cea1440a0285dc79783daf0192dc09. F-018 commit: d0b9e5e073ad42a978599e22b75b26b599f417ad. GitHub Compare of those commits against base: 10 scoped files, 2 commits ahead, 0 behind, no existing mode changes. This report is the only additional file. No registry data, Go builder, evaluation panel, publisher/promoter/verifier script, P1–P7, HOLD, source-independence logic, action version/pin, compiler checksum, or existing job permission was changed.

## F-013 — registry contract

- Exact header-only TSV is a valid intentional empty registry; missing file, wrong header, malformed TSV, noncanonical CIDR/date, invalid ASN, missing/blank reason, duplicate CIDR and default route remain errors.
- Shared structural parser used by build reader, review scheduler and maintenance. Maintenance validates original and proposed content before changing disk; removal of final pin still requires fixed-input and BGP-loss-resilience evidence.
- Existing static registry blob remains `56b9b4763031e45898a7e3c6f40e19f4be19265b`; two existing records unchanged. Consumers (extractor, overlay, shared infra, validators, advisory/LOO/dated reports and legacy tags) keep existing interface. Zero pins do not waive independent coverage checks.
- Contract boundary: existing `review_after` is a review deadline, not an expiry timestamp (GEOIP_RU_V41_POLICY.md). Existing lifecycle tests expect an overdue pin to be investigated and preserved on insufficient evidence. No automatic expiry or schema migration to add a provenance column is introduced in F-013; the existing reason/ASN/added_date/review_after contract is retained. Parser uses no wall clock; review keeps deterministic as_of. An expiry rejection policy or a separate mandatory provenance field needs an explicit policy decision and independent coverage proof. Static pins cannot bypass PRIVATE/hard exclusions: final mandatory masks and release validators are retained, with IPv4/IPv6 regression tests. A partially intersecting pin is carved rather than rejecting its entire entry, as before.

## F-018 — historical checks

The publisher no longer selects one-off experiments from GITHUB_HEAD_REF. Explicit manual read-only workflow v42-historical-audit.yml selects pr78, post70, post72, publication607, retired-feeds, go-extractor, shadow-parity, core-loo or shared-infra. Candidate run ID and manifest SHA-256 are required; candidate assets and source tree are verified. Historical artifact IDs and existing pins remain unchanged (post70 15947246757, post72 15981622868, publication607 16413206909; nonexpired at baseline inspection). Historical diagnostic outputs remain separate from the mandatory live build. Manual modes have not been executed; pinned historical parity and rollback execution are not yet proven. Manual workflow cannot publish. If historical assets or necessary replay inputs are unavailable, replay must fail, not assert parity.

Generic replay remains mandatory for PR builds with current inputs: the existing shell body is extracted into v41_snapshot_replay_gate.sh. It retains manifest verification, exact restore, explicit as-of, clean environment, network namespace and UID isolation, optional HOLD inputs on current PR replay, comparison of client artifacts and evidence. Current mode rejects non-PR events; historical modes reject non-manual events. Legacy compatibility and generic rollback implementation remain unchanged. Pinned post-PR68 Hydra audit is an active PR gate, not retired.

## Active gate matrix

Status below means retained by source inspection; exact candidate execution remains BLOCKED until passive CI evidence is available.

| Check | Script / workflow | Protects | Fail-closed behavior | Status |
| --- | --- | --- | --- | --- |
| Full Build / regression suite | geoip-v41.yml build | Python/Go regression, candidate production build | required job | Retained; BLOCKED |
| Lint | geoip-v41-lint.yml | syntax, Ruff, shell/YAML and Go checks | required lint | Retained; BLOCKED |
| Base and overlay validation | validate_v41_overlay.py / validate_v41_release_gate.py / geoip-v41.yml | RU/PRIVATE and mandatory exclusions, protected coverage | validation failure blocks | Retained; BLOCKED |
| Global Infrastructure Guard | v41_global_infrastructure_guard.py / release gate | non-RU infrastructure policy | existing policy and validation | Retained; BLOCKED |
| Official Telegram Gate | validate_v41_telegram.py | full official Telegram feed exclusion | validation failure blocks | Retained; BLOCKED |
| Corporate CDN evidence | v41-cdn-asn-evidence.yml | evidence and protected corporate coverage | required evidence job | Retained; BLOCKED |
| F-021 | v41_unobserved_ipv6_guard.py | unobserved IPv6 handling | existing policy, including degraded mode | Retained; BLOCKED |
| F-043 | Bind strict source health to candidate policy / geoip-v41.yml | critical sources and health | existing role-aware policy | Retained; BLOCKED |
| F-036/F-049 | v42_hold.py, v42_state_sync.py | HOLD <=48h, no renewal on repeat failure | existing fixed deadline and regressions | Retained; BLOCKED |
| F-023 | v42_asn_research.py, v42_asn_admission.py | independent evidence | existing admission rules | Retained; BLOCKED |
| Pinned Hydra post-PR68 | geoip-v41.yml | historical mandatory PR invariant | unchanged blocking step | Retained; BLOCKED |
| Absolute / prior release bounds | geoip-v41.yml | publication bounds | unchanged prepublication validation | Retained; BLOCKED |
| DAT / SRS / MRS compilation & verification | geoip-v41.yml | RU equality, PRIVATE DAT/SRS equality | compiler/validation failure blocks | Retained; BLOCKED |
| Isolated client checks | geoip-v41.yml | client behavior | existing gates | Retained; BLOCKED |
| OFFLINE_REPLAY_ISOLATION | v41_snapshot_replay_gate.sh (current) | same inputs, no live network, exact client compare | mandatory PR step; errors block | Retained; BLOCKED |
| PUBLICATION_STAGING_PREFLIGHT | geoip-v41.yml publish-preflight | actual candidate artifact, no writes | required job | Retained; BLOCKED |
| Historical audit | v42-historical-audit.yml | historical comparisons, not a production admission decision | explicit manual, no publication, missing evidence fails | Not executed |

## Tests and acceptance

Added parser positive/negative/boundary tests, review and final-pin maintenance tests (including denied evidence and malformed plan), shared-infra empty-pin and mandatory mask tests, trigger/mode/asset-ID regression and Bash syntax checks. Existing gates/tests preserved. Full pytest, py_compile, Ruff, ShellCheck, YAML validation and exact HEAD passive CI results are not claimed here before execution. See exact-HEAD PR checks for results. Local full source tree is not available; no local Git clone or production workflow dispatch.

Coverage expectation: zero with unchanged production registry and routing contracts. Actual delta: **BLOCKED / NOT MEASURED** until method A (all raw feeds including decompressed RIS match and exact interval comparison) or method C (independent base/head replays on one pinned snapshot with identical effective_as_of). Method B is not applicable to this change. No live-to-old comparison under source drift. Candidate internal invariants also require live Full Build evidence.

Rollback: git revert the eventual squash commit via a separate branch and PR, or revert these isolated commits in reverse order before merge. Never modify release/cdn directly. No merge authorized.


## Continuation — strict header-only contract and passive acceptance

The user resolved the #135 interim wording: only the exact schema header without rows is the canonical intentionally empty registry. Zero-byte, comment-only without a valid header, missing, incorrect schema and malformed rows are rejected. FINDINGS.tsv F-013 expressly requires removal of the artificial nonempty invariant, not a new expiry policy or provenance schema. Existing reason, ASN, added_date and review_after structural requirements are retained. The documented review_after is a review deadline (not automatic expiry); HOLD's separate 48-hour expiry remains mandatory and unchanged. Introducing new provenance columns or automatic static pin expiry is not supported by F-013. Full CLI verification remains pending.

Previous exact HEAD ed4b55094d5da2be9d2c3f2c56ed728594edb7df: Full Build 49010823815, lint 49010823819, corporate evidence 49010823883 and publish-preflight all succeeded; check-runs independently reconfirmed. Current candidate 16633655383, replay 16633575839, tools 16632524247 and production control 16630193059 exist and are nonexpired per API. The previous independent report records drift of Hydra and both decompressed RIS families; A inapplicable and B disallowed. The temporary PR-only acceptance workflow is authorized by the user and runs exact authenticated BASE/HEAD on the common control 16630193059, pinned manifest SHA-256 d514efa75b07001bd9a86055ef4593ae311c4047e90054f15e2f9174133a45ad, tools ZIP SHA-256 064abb3ca192736c2b9330e2119ce7b0f20de63da71ecf783a0937d40250e650. It also exercises isolated full CLI registry variants. Synthetic maintenance evidence statuses are explicitly fixtures, not actual operator evidence. Delta is NOT MEASURED until the independent replays succeed.

The historical audit is temporarily callable from the passive PR #156 only, with the actual candidate manifest hash emitted before upload by Full Build. Manual audit remains read-only. Historical diagnostic failures and missing evidence now fail closed rather than masking them; original pinned IDs and assertions retained. The nine matrix cases must actually run. Original production steps and publish/preflight remain unchanged except the temporary candidate manifest output/step and historical caller. Remove temporary acceptance infrastructure after evidence, revalidate the final HEAD and method C. Do not merge.


## Exact-HEAD acceptance and historical fixture correction

At HEAD `f727b1c54250b7ad4354764c57693f9ae2e93d19`, isolated acceptance 49015881253 completed successfully: all seven static CLI matrix scenarios plus method C. Header-only scheduler and full quality gates passed; the one-pin/maintenance experiment passed both evidence-denial fixtures and independent full quality gates, with 0 added/removed addresses in both families for this particular pin. Method C job 150765758487 / artifact 16634961426 measured all eight RU/PRIVATE address deltas zero on 16630193059, with isolated replay and 4/4 identical client binaries. Actual build 150770820473 and staging 150776840140 in run 49015881250 succeeded (1040 passed, 6 optional mihomo skips subsequently covered by the pinned 13-test stage; 1334 subtests; isolation and staging markers PASS), but the workflow overall failed because seven of nine historical jobs failed. PR78 report and #607 zero-diff passed. No overall historical PASS.

Root cause: post70/post72/go-extractor attempted to evaluate modern reviewed-service entries at historical review dates; shared-infra used a modern RIS bundle bound to a different corporate policy. Three shadow-related jobs also lacked pytest for a current regression module. The original successful runs were located for PR71/73/74/75/76/77/80. The correction pins the original historical comparison source commit per case and independently builds its Go tool from the checked Git object; exact historical policy data and review dates are retained. Current candidate replay remains on current source; #607 is unchanged. The old PR80 candidate (16058906667, original run 47815371800) is bound to its historical source tree and manifest, and the old-policy replay has its own restored RIS directory. The original PR77 candidate (16007899315, run 47696808314) and all eleven reference feeds are pinned to the original successful log URL, byte count and SHA-256 (job 146231536898); no rolling reference substitution. PR78 report is now also bound to the original candidate 16040614407 (run 47777561702). All downloads must fail closed on unavailable or changed bytes. Original post70 cross-policy hashes, #458 and #607 equality assertions, shadow and LOO logic, and shared A/B checks remain required. Historical tests use the original source as well as current hash-pinned pytest regressions; no production registry or gate changed. Exact new HEAD execution is pending and historical parity is still BLOCKED. This is reproduction of the historical experiments, not a claim that current production policy reproduces historical outputs.


## Completed acceptance on verified revision and final cleanup

Verified revision `1f858f2fa1a0bbb750dfe2dbf87ea1c2c54f7e37`, base `648f95f77e91ebb9ca7f4ac0e977e5726e64195a`: all four required exact-SHA checks, full workflow 49020856253, and isolated acceptance 49020856338 SUCCESS. F-013 seven full CLI cases passed; method C job 150781892387, aggregate artifact 16636054657 (SHA-256 644c9e81ba5ab8e7e1212e3cf48346c3ddcf9021605aac1fb5ab8db14502e89a), snapshot 16630193059 and tools 16632524247: eight zero RU/PRIVATE address deltas, four identical client files, RU∩PRIVATE=0 and RU∩hard=0 in both isolated replays. Header-only job 150781892391 and maintenance job 150781892222 passed scheduler, both full quality gates and evidence-gated last-pin removal (fixture delta 0/0 in IPv4 and IPv6; no production pin removal). Build 150784029635: 1042 passed, 6 skipped, 1355 subtests passed; no failures/errors. Staging 150788106338: PUBLICATION_STAGING_PREFLIGHT PASS v42. Candidate 16637685478, replay 16637301674.

Historical matrix 9/9 completed successfully on the verified revision, run 49020856253:
- PR78 150788106667: actual pinned PR78 report executed.
- Post70 150788106766: original legacy policy replay and exact client comparison.
- Post72 150788106781: legacy replay, PINNED_PRODUCTION_458_ZERO_DIFF PASS (4/4 binaries, 8/8 files).
- Publication607 150788106745: PINNED_PRODUCTION_607_ZERO_DIFF PASS (4/4, 8/8).
- Go extractor 150788106835: TestFrozenNormalized PASS and #458 equality.
- Shadow parity 150788106752: original legacy reference and normalized comparisons, artifact 16637659799.
- Retired feeds 150788106794: PINNED_RETIRED_REFERENCE_INPUTS PASS (11/11), original #458 and PR77 shadow, artifact 16638450767.
- Core/LOO 150788106817: original reference parity and frozen core/LOO diagnostic, artifact 16637708754.
- Shared infra 150788106704: original PR80 source and old policy replays, artifact 16637817461.

These historical experiments intentionally replay the original policy with its pinned historical inputs, not modern routing rules at old dates. Frozen legacy rollback was exercised by real legacy replay and reference comparisons, without altering repository variables or publication.

Cleanup restores manual-only historical triggers, removes the temporary historical caller/output/manifest step and PR-specific replay event allowance, and expands negative trigger regressions for all historical cases. The accepted historical command bodies, pinned inputs, hashes and assertions are unchanged. The temporary acceptance workflow is removed from the final tree. Final HEAD must still pass passive Full Build and a separate independent method C run explicitly authenticating its exact commit/tree (not the verifier's own source). The isolated read-only pull_request verifier on the immediate predecessor verifies the predetermined final cleanup tree and exact child HEAD through GitHub API before removal; no force push, no production workflow dispatch, no merge. Results and final SHA belong in PR description to avoid changing the validated tree.
