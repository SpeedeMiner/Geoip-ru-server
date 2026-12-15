# Project checkpoint log

Append-only recovery log for the Geoip-ru-server audit work. Keep each completed stage as a short, separate entry. Update the **Current state / resume from** block whenever work moves to a new stage.

## How to resume after an interruption

1. Read **Current state / resume from** first.
2. Verify the recorded branch head, PR state and latest workflow run in GitHub; do not assume a previously in-progress run is still in progress.
3. Continue from the stated next step. Do not redo completed stages unless new evidence invalidates them.
4. After each finished stage, append one compact entry with: UTC date, result, commit SHA(s), workflow run ID/URL and artifact SHA when applicable, plus the next step.
5. Keep the current-state block aligned with the latest verified state. Follow [AGENTS.md](../AGENTS.md); never infer acceptance from merge alone.


## Current state / resume from — 2026-12-14

Verified GitHub state 2026-12-14 UTC after the PR #192 merge and the initial Draft PR #193 checks. Recheck before resuming. The open-PR table below is the historical 09:42 UTC snapshot.

- **[Draft PR #193](https://github.com/SpeedeMiner/Geoip-ru-server/pull/193) (F-017, F-003, F-027, F-043):** current Go v42 fixture restore, offline candidate replay and Wave 0/15A passed on initial HEAD `3201926a3337db30da57788c063c2abc23ccecda`. The 4E implementation below changes the F-043-v2 execution path (R2 pending exact-head production-gate evidence). Full Python removal and stages 4F–4J remain open.

- Architecture: v42 Authoritative Core (`v42-authoritative-core`, `v42-normalized-v1`); v41 DAT/SRS/MRS client/publication contract unchanged. Go BGP index and Go Source Health default.
- `main`: `f0981ed7c2e130a9858a2308d4d73d00673740fa` ([#192](https://github.com/SpeedeMiner/Geoip-ru-server/pull/192)). The earlier release/CDN refs and publication below are historical.
- Published production: [push run 49253903394](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49253903394), success, source `ea72e2bab5cf43f158d743318a4df6e7215dcee8` (#182), 09:24:58–09:32:35 UTC; [snapshot 49253903394.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49253903394.1), manifest SHA-256 `caaaefff6d02c48db0d7c81ca1a42e83e3f76f2a20d266b9cef37a64b8590b2a`. PR-only replay/preflight skipped on push. Latest main [push 49257003860](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49257003860) in progress at snapshot; separate CAS run [49255272572](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49255272572) failed, follow-up #184 merged but operational verification pending.
- Latest observed production: [push run 49385230573](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49385230573), success on main `f0981ed7c2e130a9858a2308d4d73d00673740fa`; publish succeeded. [CAS run 49386527095](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49386527095) completed successfully on the same main SHA. Coverage counts below belong to the earlier publication.
- RU: 14,600 CIDRs (12,034 IPv4 / 2,566 IPv6), 51,997,628 IPv4 addresses. 275 corporate ASN, 6 service overlay ASN. Source Health integrity and routing-critical PASS, advisory DEGRADED (Antifilter ip.lst IPv4 semantic drift, 31.869794% loss). Published build/publish jobs successful. No new independent replay/coverage measurement.
- Active work: [FINDINGS.tsv](../docs/audit/2026-12-10/FINDINGS.tsv), [implementation evidence](../docs/audit/2026-12-10/implementation/), [policy](../docs/GEOIP_RU_V41_POLICY.md), [passport](../docs/Geoip-ru-server_v41_passport.md). Findings file remains historical.
- Resume: verify exact-head CI for the native 4E production entry point described below. Reconcile remaining Python consumers before deleting their shared validators and tests, then continue with CAS (4F), HOLD acquisition (4G), remaining production tools (4H), maintenance/discovery (4I), and Python removal (4J).

### Open PRs at snapshot (excluding journal update)

| PR | State | HEAD | Scope |
| --- | --- | --- | --- |
| [#172](https://github.com/SpeedeMiner/Geoip-ru-server/pull/172) | Draft | `d672b24691cd0be5794d9856bcf64ac76a38f058` | fix(audit): enforce fail-closed Wave 15A correctness and profiling evidence |
| [#169](https://github.com/SpeedeMiner/Geoip-ru-server/pull/169) | Open (not Draft) | `fa2a2b0a14ad77d3f525b7bce740795be74411af` | fix(discovery): rotate corporate WHOIS seeds and preserve deferred inverse lookups |
| [#168](https://github.com/SpeedeMiner/Geoip-ru-server/pull/168) | Draft | `62cc54d49200ef104b554e50eb4a291214b5d51b` | perf(v42): eliminate repeated eligible ASN union in shared infra partition |
| [#166](https://github.com/SpeedeMiner/Geoip-ru-server/pull/166) | Draft | `71857d083b548b3546349ee2f8ce6900d1a3e84b` | Wave 15D — завершить 14-дневный benchmark и подготовить управляемый cutover |
| [#165](https://github.com/SpeedeMiner/Geoip-ru-server/pull/165) | Draft | `ff7a647326b200f4b54eb681739def60bebdbaa3` | Wave 15C.2 — развести CI Production и еженедельный Discovery |
| [#164](https://github.com/SpeedeMiner/Geoip-ru-server/pull/164) | Draft | `87965d0af9552fa3df2cfe744da3c29c481b09b8` | Wave 15C.1 — добавить независимые Discovery-адаптеры и предфильтрацию |
| [#163](https://github.com/SpeedeMiner/Geoip-ru-server/pull/163) | Draft | `4575f64b2730a98a2454529b64aa9608b8e876f9` | Wave 15B.4 — привязать replay и staging к поколению Core |
| [#162](https://github.com/SpeedeMiner/Geoip-ru-server/pull/162) | Draft | `a8399994c596f8b338b7a1639365b90abf9909c1` | Wave 15B.3 — вывести DNS-derived Antifilter из обязательных Core-проверок |
| [#160](https://github.com/SpeedeMiner/Geoip-ru-server/pull/160) | Draft | `ffc548c9798c11949cdedcb0a8b440060f03b47d` | Wave 15B.1 — разделить каталоги источников и нормализацию Core |

### F-ID implementation inventory

Conservative observed-work index, not a new audit or a claim that merge closes an entire finding. All 52 original F-IDs appear once. Linked PRs contain detailed acceptance evidence. Update affected rows on new evidence; use PASS only with proof.

| F-ID | Observed disposition | PR evidence | Remaining scope |
| --- | --- | --- | --- |
| F-001, F-002, F-007 | Merged correction; not re-audited | [#135](https://github.com/SpeedeMiner/Geoip-ru-server/pull/135) | Reporting and rolling documentation |
| F-003 | Partial mitigation | [#136](https://github.com/SpeedeMiner/Geoip-ru-server/pull/136), [#167](https://github.com/SpeedeMiner/Geoip-ru-server/pull/167), [#171](https://github.com/SpeedeMiner/Geoip-ru-server/pull/171), [#173](https://github.com/SpeedeMiner/Geoip-ru-server/pull/173) | Tag guard/CAS; asset mutability remains |
| F-004, F-005 | Diagnostics/regression | [#118](https://github.com/SpeedeMiner/Geoip-ru-server/pull/118) | Schedule trend not rechecked |
| F-006, F-045, F-046 | Merged hardening; not re-audited | [#158](https://github.com/SpeedeMiner/Geoip-ru-server/pull/158) | Permissions and tool/action pins |
| F-008 | Diagnostic; NO-GO step 2 | [#146](https://github.com/SpeedeMiner/Geoip-ru-server/pull/146) | No policy approval |
| F-009, F-037 | Diagnostic | [#139](https://github.com/SpeedeMiner/Geoip-ru-server/pull/139) | MOAS/origin drift |
| F-010, F-011, F-012 | Diagnostic | [#148](https://github.com/SpeedeMiner/Geoip-ru-server/pull/148) | Service overlay/operator scope |
| F-013, F-018 | Merged correction; not re-audited | [#135](https://github.com/SpeedeMiner/Geoip-ru-server/pull/135), [#156](https://github.com/SpeedeMiner/Geoip-ru-server/pull/156) | Static overrides and legacy checks |
| F-014, F-026 | Diagnostic; NO-GO step 2 | [#138](https://github.com/SpeedeMiner/Geoip-ru-server/pull/138), [#157](https://github.com/SpeedeMiner/Geoip-ru-server/pull/157) | ipverse/IPv6 and peer sensitivity |
| F-015, F-016 | Not reassessed | — | No dedicated implementation verified |
| F-017 | Go replay, build and Source LOO merged; Wave 15A Go port pending | [#188](https://github.com/SpeedeMiner/Geoip-ru-server/pull/188), [#189](https://github.com/SpeedeMiner/Geoip-ru-server/pull/189), [#190](https://github.com/SpeedeMiner/Geoip-ru-server/pull/190), [#191](https://github.com/SpeedeMiner/Geoip-ru-server/pull/191), [#192](https://github.com/SpeedeMiner/Geoip-ru-server/pull/192) | Historical replay retired by owner; active Go migration pending exact-head acceptance. Wave 15B/C/D separate. Earlier diagnostic evidence: [#120](https://github.com/SpeedeMiner/Geoip-ru-server/pull/120), [#125](https://github.com/SpeedeMiner/Geoip-ru-server/pull/125), [#132](https://github.com/SpeedeMiner/Geoip-ru-server/pull/132), [#159](https://github.com/SpeedeMiner/Geoip-ru-server/pull/159), [#172](https://github.com/SpeedeMiner/Geoip-ru-server/pull/172) |
| F-019 | Merged correction; not re-audited | [#119](https://github.com/SpeedeMiner/Geoip-ru-server/pull/119) | Effective as-of |
| F-020 | Partial / offline contract | [#147](https://github.com/SpeedeMiner/Geoip-ru-server/pull/147) | Actual paired client/DNS acceptance remains |
| F-021 | Merged changes; not re-audited | [#125](https://github.com/SpeedeMiner/Geoip-ru-server/pull/125), [#131](https://github.com/SpeedeMiner/Geoip-ru-server/pull/131) | IPv6 guard/source validation |
| F-022 | Diagnostic | [#118](https://github.com/SpeedeMiner/Geoip-ru-server/pull/118), [#120](https://github.com/SpeedeMiner/Geoip-ru-server/pull/120), [#132](https://github.com/SpeedeMiner/Geoip-ru-server/pull/132) | Baseline and source LOO |
| F-023 | Merged correction; not re-audited | [#153](https://github.com/SpeedeMiner/Geoip-ru-server/pull/153) | Evidence independence |
| F-024 | Partial advisory | [#134](https://github.com/SpeedeMiner/Geoip-ru-server/pull/134), [#139](https://github.com/SpeedeMiner/Geoip-ru-server/pull/139) | ROV/origin diagnostics |
| F-025, F-028 | Advisory and WHOIS follow-up merged | [#124](https://github.com/SpeedeMiner/Geoip-ru-server/pull/124), [#169](https://github.com/SpeedeMiner/Geoip-ru-server/pull/169), [#179](https://github.com/SpeedeMiner/Geoip-ru-server/pull/179) | WHOIS #179 merged; #169 still open, no auto-admission implied |
| F-027 | Partial optimization merged | [#167](https://github.com/SpeedeMiner/Geoip-ru-server/pull/167), [#171](https://github.com/SpeedeMiner/Geoip-ru-server/pull/171), [#173](https://github.com/SpeedeMiner/Geoip-ru-server/pull/173), [#175](https://github.com/SpeedeMiner/Geoip-ru-server/pull/175), [#178](https://github.com/SpeedeMiner/Geoip-ru-server/pull/178), [#181](https://github.com/SpeedeMiner/Geoip-ru-server/pull/181), [#183](https://github.com/SpeedeMiner/Geoip-ru-server/pull/183), [#184](https://github.com/SpeedeMiner/Geoip-ru-server/pull/184) | Exact CAS transport and predecessor archive reuse, not blanket live fallback |
| F-029, F-030, F-039 | Merged correction; not re-audited | [#127](https://github.com/SpeedeMiner/Geoip-ru-server/pull/127) | Typed review/CDN/scope |
| F-031, F-032 | Merged evidence integration; not re-audited | [#129](https://github.com/SpeedeMiner/Geoip-ru-server/pull/129), [#150](https://github.com/SpeedeMiner/Geoip-ru-server/pull/150), [#151](https://github.com/SpeedeMiner/Geoip-ru-server/pull/151) | RF inbox and advisory; not national reachability proof |
| F-033, F-034 | Not reassessed | — | No dedicated implementation verified |
| F-035, F-038 | Partial advisory / safety | [#129](https://github.com/SpeedeMiner/Geoip-ru-server/pull/129), [#130](https://github.com/SpeedeMiner/Geoip-ru-server/pull/130), [#137](https://github.com/SpeedeMiner/Geoip-ru-server/pull/137), [#141](https://github.com/SpeedeMiner/Geoip-ru-server/pull/141), [#142](https://github.com/SpeedeMiner/Geoip-ru-server/pull/142), [#143](https://github.com/SpeedeMiner/Geoip-ru-server/pull/143), [#144](https://github.com/SpeedeMiner/Geoip-ru-server/pull/144), [#145](https://github.com/SpeedeMiner/Geoip-ru-server/pull/145), [#150](https://github.com/SpeedeMiner/Geoip-ru-server/pull/150), [#151](https://github.com/SpeedeMiner/Geoip-ru-server/pull/151) | Public evidence is not verified RF access-network ground truth |
| F-036, F-049 | Merged HOLD correction; not re-audited | [#119](https://github.com/SpeedeMiner/Geoip-ru-server/pull/119), [#152](https://github.com/SpeedeMiner/Geoip-ru-server/pull/152) | 48h and recovery; historical acceptance in #152 |
| F-040, F-041, F-047 | Merged corrections; not re-audited | [#121](https://github.com/SpeedeMiner/Geoip-ru-server/pull/121), [#122](https://github.com/SpeedeMiner/Geoip-ru-server/pull/122), [#123](https://github.com/SpeedeMiner/Geoip-ru-server/pull/123), [#136](https://github.com/SpeedeMiner/Geoip-ru-server/pull/136), [#170](https://github.com/SpeedeMiner/Geoip-ru-server/pull/170), [#182](https://github.com/SpeedeMiner/Geoip-ru-server/pull/182) | Generation reconciliation/tag identity/repair |
| F-042 | Not reassessed | — | No dedicated implementation verified |
| F-043 | Role-aware health merged; partial native v42 port in Draft | [#125](https://github.com/SpeedeMiner/Geoip-ru-server/pull/125), [#131](https://github.com/SpeedeMiner/Geoip-ru-server/pull/131), [#140](https://github.com/SpeedeMiner/Geoip-ru-server/pull/140), [#155](https://github.com/SpeedeMiner/Geoip-ru-server/pull/155), [#176](https://github.com/SpeedeMiner/Geoip-ru-server/pull/176), [#192](https://github.com/SpeedeMiner/Geoip-ru-server/pull/192), [#193](https://github.com/SpeedeMiner/Geoip-ru-server/pull/193) | Native availability, raw binding, semantic rows and publication decision matched the local oracle; exact-head CI and remaining input/orchestration port required |
| F-044 | Diagnostic / residual risk | [#149](https://github.com/SpeedeMiner/Geoip-ru-server/pull/149), [#167](https://github.com/SpeedeMiner/Geoip-ru-server/pull/167), [#178](https://github.com/SpeedeMiner/Geoip-ru-server/pull/178) | No unverified fallback |
| F-048 | Partial diagnostic | [#133](https://github.com/SpeedeMiner/Geoip-ru-server/pull/133), [#139](https://github.com/SpeedeMiner/Geoip-ru-server/pull/139), [#146](https://github.com/SpeedeMiner/Geoip-ru-server/pull/146), [#147](https://github.com/SpeedeMiner/Geoip-ru-server/pull/147) | Starter panel, not measured national reference |
| F-050 | Related infrastructure only | [#167](https://github.com/SpeedeMiner/Geoip-ru-server/pull/167), [#171](https://github.com/SpeedeMiner/Geoip-ru-server/pull/171), [#175](https://github.com/SpeedeMiner/Geoip-ru-server/pull/175) | Transport metrics, not full candidate telemetry |
| F-051, F-052 | Not reassessed | — | No calibrated holdout/pilot closure verified |

## Completed stage records

### 2026-11-10 — Production baseline / PR #3 — DONE

- PR #3 merged at `c71b5eff48f34b363ef2430ba6b5c41603f36126`; production workflow [run 42847404295](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42847404295) completed successfully.
- Release branch SHA: `099214e18590642a1ec37ae15cb5af8dce812cc9`; tag: [latest-geoip-client-v37](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/latest-geoip-client-v37).
- Published `geoip_RU.dat`: 951,279 bytes; SHA-256 `fc9900456cb8e69059257e7193f23e6ce5eec2aaf99de6e70ff9ec8547e3fea2`.
- PR #3 was audit-only; production binary hash did not change. Release publication and seven jsDelivr purge requests completed successfully.
- Resume point after this stage: continue review-only prefix work in PR #4; do not infer permission to merge PR #4 from the PR #3 approval.

### 2026-11-10 — Priority-origin scope and external spot checks — DONE

- PR #4 branch: `audit/prefix-review-current-p1-2026-11`. The 17 commits in the branch before journal creation, oldest to newest:
  `b3f6bf3`, `d6c27f9`, `e195946`, `1fee07d`, `fa95317`, `f842700`, `718e2b3`, `595fb7e`, `8e547b6`, `cd06c01`, `33ff205`, `4c22064`, `4493c40`, `249ea5a`, `4ad8297`, `4b6655b`, `aa28585`. Full commit messages and timestamps are available in [PR #4 commit history](https://github.com/SpeedeMiner/Geoip-ru-server/pull/4/commits).
- External spot-check ledger: 22 dated rows. The analyst worklist is 56 rows: 52 MOAS and four company-only; all rows remain REVIEW.
- Final scope distribution at the current code head: EXACT_ONLY=5, EXACT_AND_MORE_SPECIFIC=12, MORE_SPECIFIC_ONLY=5.
- Earlier CI [run 42851754704](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42851754704) passed on `1fee07de5fa6b6a52b7b3454c93ed4034e59a40b`; it predates the reconciliation builder and later `93.181.240.0/20` scope refinement, so it is not the final validation.
- Intermediate validation failures were corrected: run `42854477416` exposed a test-fixture RPKI mismatch (corrected in commit `4493c40`); run `42854592923` exposed comma-versus-pipe ASN normalization (corrected in commit `249ea5a`).

### 2026-11-10 — Persistent checkpoint log installed — DONE

- Added `.github/PROJECT_CHECKPOINTS.md` on the PR #4 branch in commit `c315b9d8b51224dd4935eba23fd60df4e36ed7d6`.
- Verified the file from GitHub and updated the PR description with the latest green CI run, artifact digests and a link to this log. The log-only change does not alter the code validated by run #81.
- Resume from the unresolved exact-NLRI refresh listed in the current-state block; append the next short record only after that stage is complete.

### 2026-11-10 — Archived-invalid exact-NLRI reconciliation — DONE

- Added deterministic reconciliation builder and tests: commits `fa95317` and `f842700`; added the 19-prefix assessment seed in `718e2b3`; subsequent validation and evidence refinements are recorded in the PR commit history.
- [CI run 42855140776](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42855140776) passed all 16 major workflow steps on `249ea5abafff9ccbbc2de65725c67fe23f3987e0`. Its artifact SHA-256 was `73a248dd906060b38e6532943720d8fbe90f73f6845e60bc76f1ebd1f78680bd`; it is superseded by the current artifact because the `93.181.240.0/20` NLRI scope was refined afterward.
- Current [CI run 42855998169](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42855998169) passed all 16 major steps on `aa2858573e7e3adc9be3a5e194f825f56569312c`. Current artifact and digests are recorded in the state block above.
- Final reconciliation classes: 12 `EXACT_ORIGIN_SET_CHANGED`; one `EXACT_MOAS_RPKI_STATUS_CHANGED` (`177.1.199.0/24`); one `EXACT_MOAS_INVALID_ORIGIN_REMAINS_UNCONFIRMED` (`93.181.240.0/20`); five `MORE_SPECIFIC_ONLY_NO_EXACT_VERDICT`.
- For `93.181.240.0/20`, current non-synchronous observations show AS13118 on exact /20 and AS12389 on child /21; older IPinfo evidence showed exact /20 MOAS. This cannot rule out a contemporaneous exact-prefix MOAS. Keep the AS12389 exact-origin discrepancy unresolved until synchronized full-RIB/VRP evidence exists.
- Resume point: perform synchronized refresh for the unresolved cases listed in the current-state block, then update the analyst assessment and run the full PR validation again.

---

## Append-only checkpoint template

Use one concise record per completed stage:

```text
### YYYY-MM-DD — <stage> — DONE
- Result: <what was completed; counts / validation outcome>.
- Commit(s): <short/full SHA(s)>.
- CI: <run ID + URL + conclusion>; artifact SHA-256: <digest, if any>.
- Resume from: <next concrete step>.
```


### 2026-11-10 — Refreshed exact-origin NLRI evidence — DONE

- Updated the external spot-check ledger in commit `bbfb59bb8b76ac5514d4fd1dfd8956f835a64ae8` using current prefix-level BGP/RPKI views.
- Exact parent routes now independently observed: `37.19.32.0/20` AS34267, `77.45.128.0/17` AS21017, `95.158.192.0/18` AS35125 and `213.154.160.0/19` AS31133. Their AS12389/AS20632 children remain separate more-specific NLRI.
- `94.131.190.0/23` remains child-only: checked sources show `.190/24` and `.191/24` from AS215013/AS219109 with valid ROAs, but no exact /23 verdict. This is not treated as proof of global withdrawal.
- `93.181.240.0/20` remains an unresolved exact-origin discrepancy: the current AS13118 inventory shows exact /20 with valid ROA; AS12389 is shown on child /21; older IPinfo data showed an exact MOAS. Sources are not a synchronized full RIB/VRP set.

### 2026-11-10 — CI scope and reconciliation assertions refreshed — DONE

- Updated the analyst assessment seed in commit `e004cde88b5592f9f125f5d5acc84358dc0b4c8a`: four former child-only cases now have exact parent origin evidence and remain `STATUS=REVIEW`.
- Updated workflow relation/count assertions in commit `7eccd1034d63f2dc46d63ae1d5a500ee5c70d94f`: exact scope counts expected 5/16/1; reconciliation classes expected 16/1/1/1; exact-scope rows 18 and more-specific-only rows 1.
- CI has not yet been rerun on this refreshed head. Resume from the workflow validation run and artifact review, not from the earlier run #81.


### 2026-11-10 — Exact-origin refresh validated — DONE

- Updated external exact-NLRI observations in commit `bbfb59bb8b76ac5514d4fd1dfd8956f835a64ae8`, assessment seed in `e004cde88b5592f9f125f5d5acc84358dc0b4c8a`, and CI expectations in `7eccd1034d63f2dc46d63ae1d5a500ee5c70d94f`; checkpoint update commit: `cbfbb95a05bcba2aa969e294bb8e2826f837bc2c`.
- [CI run #88](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42861407313) passed all 16 major steps on `cbfbb95a05bcba2aa969e294bb8e2826f837bc2c`.
- Artifact SHA-256: `fa807251ab1b4391d3476520a2af99f79fb22eed3d47aafc3404719e9c2e6076`; reconciliation TSV SHA-256: `5c32120202a37557e58d42efccb85564226e56185f2888c133e4247507379a29`. Counts verified: scope 5/16/1; reconciliation classes 16/1/1/1; 19 rows all REVIEW; worklist 56 rows all REVIEW.
- Resume from: run validation on this journal-updated head, update PR description, perform final checks, then mark ready and merge PR #4 under the user's conditional approval. Verify the production release and purge after merging.


### 2026-11-10 — Refreshed scope, reconciliation and checkpoint validation — DONE

- External exact-NLRI evidence update: `bbfb59bb8b76ac5514d4fd1dfd8956f835a64ae8`; assessment seed update: `e004cde88b5592f9f125f5d5acc84358dc0b4c8a`; expected-scope validator update: `7eccd1034d63f2dc46d63ae1d5a500ee5c70d94f`; checkpoint state update: `cbfbb95a05bcba2aa969e294bb8e2826f837bc2c`; journal-validation workflow update: `7d79847f2c8aedbbee7af8b9b100a73a797e6130`.
- [CI run #90](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42862087573) passed all 17 steps on `7d79847f2c8aedbbee7af8b9b100a73a797e6130`. The workflow now validates this journal and is triggered by journal changes.
- Artifact SHA-256: `d3784c542395039838b34dd585cdb6e43aac76c07a345b6dc1c2465409d958c3`; reconciliation TSV SHA-256: `5c32120202a37557e58d42efccb85564226e56185f2888c133e4247507379a29`; worklist TSV SHA-256: `403f7c4245b51f5a3b7764da090fba7cc484324da1d7387b8f5006dadd5e3b54`.
- Output checks: scope 5/16/1; reconciliation classes 16/1/1/1; 19 reconciliation rows and 56 worklist rows, all REVIEW.
- Resume from: rerun full validation on the journal checkpoint commit, then final PR readiness checks and merge; verify production workflow/release/purge afterward.


### 2026-11-10 — PR #4 merged and v37 production publication verified — DONE

- PR #4 merged successfully at `226214fde6100818bfe8c4d214c330027a593ea3`; user-authorized merge used expected head `b0fae825dd43c6c1f0757d327eea5c87bbf5f6ce`.
- Final audit validation [run #91](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42862618510) passed all 17 steps; 19 reconciliation rows and 56 worklist rows remained REVIEW.
- Post-merge production [run #29](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/42863173174) passed all 10 main steps and published the v37 release. Release branch SHA: `d4a5de9de898ca5c2f10f0308e04c3c0c3484c25`.
- New `geoip_RU.dat`: 950,909 bytes, SHA-256 `cbe460b3c352dcf33f055e488f15e15caccfb6487e71e0e3ea81d508cda9bad1`; all seven jsDelivr purge requests succeeded for CF and FY.
- The new build differs from prior v37 by -7 IPv4 addresses / -37 RU CIDRs; provenance identifies the changed Antifilter `ip.lst` snapshot as the changed recorded input. No production builder or company allowlist changed in PR #4.
- Resume from: future requested audit work; PR #4 and its post-merge v37 publication are complete.

### 2026-12-08 — GeoIP v42 stabilization (PR #94–#100) — DONE

- Result: Corporate registry expanded to 234 ASNs (PR #94); README updated (PR #95); unified Global Guard `v41_global_guard.py` and `AS59692` 6 `/24` `excluded_prefixes` applied (PR #96); read-only `v42-quality-audit.yml` added and refined with WHOIS ORG/MNT discovery, >100 generic `mnt-by` filter, 50-candidate enrichment cap, 4-worker parallelization, 25m ASN budget, progress every 10 ASNs, and checkpoints every 20 ASNs (PR #97–#100).
- Production baseline: [run 48039325241](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48039325241) on `73881ec5a19f8b7be94b1054f3d3b5ca7fbcd8f7`; `release` SHA `dfcee8e4bf69ac16d012e41401ab7c38d24db0fe`, `cdn` SHA `752ef90414281ec36f983ad603b766a7531919c9`, tag `geoip-v41-snapshot-48039325241.1`.
- Verified code head (`main`): `f8437b11613dbb92ae91a1209417fe432c78b2ec`.

### 2026-12-08 — Post-PR #100 Quality Audit & v42 documentation finalization — DONE

- Result: Control Quality Audit [run 48045603787](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48045603787) on `f8437b11613dbb92ae91a1209417fe432c78b2ec` completed in 5m12s (vs 9m53s in `48039336460`), monitoring 240/240 ASNs with 0 unavailable sources, 48 `NEW` discovery candidates (cursor `10 -> 20`), 47/47 DNS/BGP 100% Recall/Precision/Specificity, and `ADVISORY` review schedule (`DUE_SOON=6` legacy retention).
- Documentation updated: `docs/Geoip-ru-server_v41_passport.md` (final v42 architecture Mermaid diagram & metrics), `docs/GEOIP_RU_V41_POLICY.md`, `docs/V42_QUALITY_AUTOMATION.md`, `docs/README.md`, `README.md`, `docs/V41_ROLLING_RELEASE_NOTES.md`, and `.github/PROJECT_CHECKPOINTS.md` (docs-only PR with `[skip ci]`, no production build or release).
- Resume from: operational monitoring and weekly Quality Audit (`v42-quality-audit.yml`).

### 2026-12-08 — Documentation reorganization and historical archive — DONE

- Result: Reorganized `docs/` by moving 91 historical research reports, journals, and JSON/TSV evidence files into `docs/archive/` (`v38/`, `v39/`, `v41/{asn,bgp,cdn,ipv6,reachability,integration,journals}/`) via `git mv`, creating `docs/archive/README.md`, updating `docs/README.md`, and keeping 15 active/operational/workflow-dependent files at top-level `docs/`.
- Integrity: Zero files deleted; 48/48 JSON/TSV evidence files verified byte-for-byte identical (SHA-256); 0 broken relative links; production policy, code, workflows, `release` (`dfcee8e4bf69ac16d012e41401ab7c38d24db0fe`), and `cdn` (`752ef90414281ec36f983ad603b766a7531919c9`) unchanged; no production build or release triggered (`[skip ci]`).
- Resume from: operational monitoring and weekly Quality Audit (`v42-quality-audit.yml`).


### 2026-12-08 — Antifilter ip.lst policy verification & 63-host review archival — DONE

- Result: Verified that `prepare_blocked_sources_v41.py` already classifies valid host entries from `antifilter-ip.lst` and `antifilter-ipresolve.lst` as `resolver-only` (`resolved_accepted`), while `antifilter-subnet.lst` (bounded), `reviewed-rkn-ip-record`, and `runetfreedom-static-telegram` enter `exact_accepted` (`hard`). Confirmed zero programmatic, legacy, test, or offline-replay dependencies on `.github/data/v41-reviewed-ip-list-hosts.txt` (`HISTORICAL_ONLY`, 63 unique IPv4 `/32`, SHA-256 `785969affbac3d2a55744fc37db8a193b9db93439acfaf186af2b46c93554029`).
- Archived via `git mv`: `docs/V41_REVIEWED_IP_LIST_HOSTS.md` -> `docs/archive/v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md` and `.github/data/v41-reviewed-ip-list-hosts.txt` -> `docs/archive/v41/bgp/v41-reviewed-ip-list-hosts.txt` (byte-for-byte identical); updated historical warning, `docs/README.md`, and `docs/archive/README.md`.
- Policy & integrity: Zero changes to production policy, classification code, active IP categories, or workflows; no production build or release triggered (`[skip ci]`).
- Resume from: operational monitoring and weekly Quality Audit (`v42-quality-audit.yml`).


### 2026-12-08 — GeoIP v42 Autonomous Stabilization (PR A #113, PR B #114, PR C #115, PR D) — DONE

- Result: Hardened admission lifecycle, `AUTO_ADMISSION_TOKEN` preflight, and bounded Production Health retries (PR A `2a8dad9`); hardened `v42-findings-v2` lifecycle, categorized hard-overlap validation, `AS24638` PeeringDB `Content` reclassification, and 7-file `v42-maintenance-state` sync (PR B `1e5577f`); completed 10-registry `v42_review_schedule.py`, `v42_maintenance_actions.py`, immutable file guards, and `v42-daily-maintenance.yml` (PR C `be4992f`); fixed `--due-recheck` `hard_nets`/`exclusion_layers` mismatch, executed controlled live verifications (`48118700693`, `48118929411`, `48122089484`, `48122305180`), and updated all 8 active docs (PR D).
- Resume from: routine autonomous maintenance mode across all 5 scheduled workflows without further architecture expansion.

### 2026-12-14 — Reconcile audit records through #178 — DONE (metadata inventory only)

- 2026-12-10 UTC — merged: [#118](https://github.com/SpeedeMiner/Geoip-ru-server/pull/118) (feat(audit): add Wave 0 baseline diagnostics, due-queue regression test and source LOO tool); [#119](https://github.com/SpeedeMiner/Geoip-ru-server/pull/119) (fix(v42): enforce deterministic effective_as_of and 48h HOLD retention bounds); [#120](https://github.com/SpeedeMiner/Geoip-ru-server/pull/120) (chore(audit): run read-only Wave 0 source LOO workflow and record baseline results); [#121](https://github.com/SpeedeMiner/Geoip-ru-server/pull/121) (fix(v41): add idempotent publication generation reconciliation and tag validation); [#122](https://github.com/SpeedeMiner/Geoip-ru-server/pull/122) (fix(v41): tolerate delayed snapshot release readback); [#123](https://github.com/SpeedeMiner/Geoip-ru-server/pull/123) (fix(v41): separate rolling asset reconciliation from public visibility); [#124](https://github.com/SpeedeMiner/Geoip-ru-server/pull/124) (feat(v42): add independent incremental prefix discovery and net-new value gating); [#125](https://github.com/SpeedeMiner/Geoip-ru-server/pull/125) (fix(v42): add semantic source health checks, explicit IPv6 guard status and advisory isolation); [#126](https://github.com/SpeedeMiner/Geoip-ru-server/pull/126) (fix(ci): ensure merge-base resolution in geoip-v41 changes job); [#127](https://github.com/SpeedeMiner/Geoip-ru-server/pull/127) (fix(v42): enforce typed review evidence, strict CDN validation and host/prefix scope); [#128](https://github.com/SpeedeMiner/Geoip-ru-server/pull/128) (fix(publication): fetch previous upstream archive from immutable snapshot); [#129](https://github.com/SpeedeMiner/Geoip-ru-server/pull/129) (feat(v42): integrate signed RF evidence inbox with vantage independence and probe safety).
- 2026-12-11 UTC — merged: [#130](https://github.com/SpeedeMiner/Geoip-ru-server/pull/130) (feat(v42): add isolated public Globalping reachability diagnostics); [#131](https://github.com/SpeedeMiner/Geoip-ru-server/pull/131) (fix(v42): complete semantic source health validation across all mandatory inputs); [#132](https://github.com/SpeedeMiner/Geoip-ru-server/pull/132) (chore(audit): isolate remaining raw sources in Wave 7C LOO and finalize F-017 decision); [#133](https://github.com/SpeedeMiner/Geoip-ru-server/pull/133) (feat(audit): add independent ground truth evaluation panel and regression metrics); [#134](https://github.com/SpeedeMiner/Geoip-ru-server/pull/134) (feat(audit): add RFC 6811 IPv4/IPv6 RPKI/ROV advisory validator); [#135](https://github.com/SpeedeMiner/Geoip-ru-server/pull/135) (chore(v42): align contracts, reporting, empty static overrides and legacy checks inventory); [#136](https://github.com/SpeedeMiner/Geoip-ru-server/pull/136) (fix(v41): enforce immutable snapshot tags and verify rolling release ruleset compatibility); [#137](https://github.com/SpeedeMiner/Geoip-ru-server/pull/137) (feat(v42): collect multi-ASN public VPN reachability diagnostics); [#138](https://github.com/SpeedeMiner/Geoip-ru-server/pull/138) (chore(audit): add Wave 11 read-only diagnostics for ipverse freshness and IPv6 segmentation); [#139](https://github.com/SpeedeMiner/Geoip-ru-server/pull/139) (chore(audit): add Wave 12 read-only diagnostics for MOAS classification and regional origin drift); [#140](https://github.com/SpeedeMiner/Geoip-ru-server/pull/140) (fix(source-health): avoid false publication block for safely excluded broad RIS prefixes); [#141](https://github.com/SpeedeMiner/Geoip-ru-server/pull/141) (docs(v42): screen public residential VPN sources for P3); [#142](https://github.com/SpeedeMiner/Geoip-ru-server/pull/142) (feat(v42): extend approved public Globalping service diagnostics (P4)); [#143](https://github.com/SpeedeMiner/Geoip-ru-server/pull/143) (feat(v42): external public reachability evidence (P5 advisory)); [#144](https://github.com/SpeedeMiner/Geoip-ru-server/pull/144) (feat(v42): integrate Cheburcheck public list advisory and live API smoke); [#145](https://github.com/SpeedeMiner/Geoip-ru-server/pull/145) (feat(v42): add RKN Test public domain advisory); [#147](https://github.com/SpeedeMiner/Geoip-ru-server/pull/147) (chore(audit): add cross-repo compatibility contract tests for Geosite-ru-light); [#148](https://github.com/SpeedeMiner/Geoip-ru-server/pull/148) (chore(audit): add Wave 13 read-only diagnostics for service overlay ASNs, renewal and operator records).
- 2026-12-12 UTC — merged: [#146](https://github.com/SpeedeMiner/Geoip-ru-server/pull/146) (chore(audit): add Wave 14A read-only diagnostics for exclusive regional RIR networks); [#149](https://github.com/SpeedeMiner/Geoip-ru-server/pull/149) (chore(audit): add Wave 10B read-only source failure audit and F-044 recommendation); [#150](https://github.com/SpeedeMiner/Geoip-ru-server/pull/150) (feat(v42): correlate public multi-vantage evidence offline (P6)); [#151](https://github.com/SpeedeMiner/Geoip-ru-server/pull/151) (feat(v42): automate isolated public reachability review (P7)); [#152](https://github.com/SpeedeMiner/Geoip-ru-server/pull/152) (fix(v42): enforce 48h HOLD state and fixed-input recovery CLI (Wave 7A)); [#153](https://github.com/SpeedeMiner/Geoip-ru-server/pull/153) (fix(v42): enforce evidence source independence and equivalence-class quorum deduplication); [#155](https://github.com/SpeedeMiner/Geoip-ru-server/pull/155) (fix(v42): split F-043 source health into routing-critical and advisory gates); [#156](https://github.com/SpeedeMiner/Geoip-ru-server/pull/156) (fix(v42): close deferred F-013 static overrides contract and F-018 legacy checks cleanup).
- 2026-12-13 UTC — merged: [#157](https://github.com/SpeedeMiner/Geoip-ru-server/pull/157) (feat(audit): make Wave 11 BGP peer sensitivity reproducible offline); [#158](https://github.com/SpeedeMiner/Geoip-ru-server/pull/158) (chore(ci): harden workflows with least-privilege permissions, SHA pinning and binary checksums (F-006, F-045, F-046)); [#159](https://github.com/SpeedeMiner/Geoip-ru-server/pull/159) (Wave 15A — добавить воспроизводимый runner матрицы A–L); [#167](https://github.com/SpeedeMiner/Geoip-ru-server/pull/167) (feat(v42): isolated locked-inputs CAS for historical replay); [#171](https://github.com/SpeedeMiner/Geoip-ru-server/pull/171) (chore(cas): bootstrap exact historical snapshot before Wave 15B (#160)); [#173](https://github.com/SpeedeMiner/Geoip-ru-server/pull/173) (fix(cas): remove anonymous REST dependency for public tag lookup); [#174](https://github.com/SpeedeMiner/Geoip-ru-server/pull/174) (Run GeoIP CI in parallel and reuse the Go BGP index for Global Shadow); [#176](https://github.com/SpeedeMiner/Geoip-ru-server/pull/176) (perf(v42): перенести Source Health и RISwhois на Go).
- 2026-12-14 UTC — merged: [#170](https://github.com/SpeedeMiner/Geoip-ru-server/pull/170) (perf(v42): accelerate source health, snapshot publication and CDN delivery); [#175](https://github.com/SpeedeMiner/Geoip-ru-server/pull/175) (feat(v42): automatically seed historical CAS after verified publication); [#177](https://github.com/SpeedeMiner/Geoip-ru-server/pull/177) (Speed up GeoIP v42 MOAS, policy intervals, and source downloads); [#178](https://github.com/SpeedeMiner/Geoip-ru-server/pull/178) (R1: reuse public CAS for verified predecessor archives (F-027)).
- Closed without merge: [#161](https://github.com/SpeedeMiner/Geoip-ru-server/pull/161), [#154](https://github.com/SpeedeMiner/Geoip-ru-server/pull/154). Do not treat them as main.
- Production confirmation: [49235616934](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49235616934). No independent re-acceptance of each historical PR or all 52 findings.

### 2026-12-14 — Reconcile intervening main updates before #180 integration (R0)

- Main advanced five non-overlapping commits: [#179](https://github.com/SpeedeMiner/Geoip-ru-server/pull/179) WHOIS sweeps/backlog; [#181](https://github.com/SpeedeMiner/Geoip-ru-server/pull/181) verified CAS dispatch; [#183](https://github.com/SpeedeMiner/Geoip-ru-server/pull/183) bounded CAS evidence retry; [#182](https://github.com/SpeedeMiner/Geoip-ru-server/pull/182) CDN stale-byte repair; [#184](https://github.com/SpeedeMiner/Geoip-ru-server/pull/184) exact publication log transport. See the current-state snapshot for production and unresolved CAS operational verification.
- #180 initial HEAD `f4ce782f7937aab70217b5f6c1d3f65b243e1f1c`: [lint](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49241123407), [CAS regression](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49241123473), [corporate evidence](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49241123299) success; [build workflow](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49241123317) success with docs-only build/preflight skipped. New synchronized HEAD requires its own CI. Next: verify exact HEAD and authorized squash merge, record result in PR. Coverage impact N/A (documentation only).

### 2026-12-14 — F-017 Unified Go data plane checkpoint

- Verified base `e542c6941060998b20a00d3ee9b9fb69f25aae78` ([#188](https://github.com/SpeedeMiner/Geoip-ru-server/pull/188)). Advisory computation only. The existing builder entry point registers two diagnostic commands. The production policy evaluator, gating and v41 publication contract retain their existing paths. #160 normalization and Wave 15B/C/D remain separate. Coverage impact N/A for production.
- [Historical timings](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49292952475) and [isolated timings](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49295821261). A pre-change Python cProfile sample on generated dual-stack inputs took 24.0 s for four computations. Interval normalization and conversion back to CIDRs took 12.0 s and 6.9 s cumulative, respectively.
- Local generated dual-stack fixture with 21 variations, including two combinations. Bidirectional exact parity for P01–P12, mandatory, and gain/loss. Python wall/CPU 19.05/19.00 s, peak RSS 127.8 MiB. Go with 1/2 effective workers measured 0.337/0.321 s wall, 0.349/0.358 s CPU, 54.7/55.7 MiB RSS. Requests for 3 and 4 workers were capped at 2 by the available CPU. Go took 5–9 ms to read operands, 0.8–2.8 ms for baseline, 26–51 ms wall for the variations including comparison, and 270–367 ms for independent reference loading. The fixture used one process per run, 621,531 operand bytes and 22,806,599 private reference bytes. Historical replay and raw-input preparation are outside this measurement. Go 1.26.10 normal and race suites and the 16 existing Source LOO Python tests passed against source retrieved from the pinned base with the proposed changes.
- `policy-shadow` and `source-loo` read the same pinned operand TSV (`operand<TAB>CIDR`, or `-` for an empty operand). An optional pinned Python TSV uses `case<TAB>stage<TAB>CIDR`. The existing diagnostic workflow builds these privately from validated materialized inputs and an independent Python run. It binds exact stage and gain/loss differences, with no upload of the TSVs. The Wave 15A matrix retains 47 cases. Test and CI head evidence will be recorded on the PR.
- BLOCKED for the full migration. The Go path consumes verified HOLD and BGP/RIS/RIR-derived operands. Direct indexed/raw ingestion, counterfactual preparation for the remaining source cases, equivalent data-error statuses and a full fixed-snapshot performance comparison remain open. On the diagnostic report, `not_implemented` cases carry no delta. Reuse the original raw isolation and exact input bindings when adding the remaining cases.

### 2026-12-14 — F-017 PR 3/4: Production geoip-ctl build & 3-snapshot parity (Draft PR)

- Base: fd9519b66c95742d8f872c1f6b408c379b899f2 (PR #191 merged); branch: eat/v42-go-production-build.
- Scope: Implemented internal/policy/{build.go,compat_reports.go,compat_manifest_helpers.go} and internal/emit/{dat,srs,mrs,manifest,parity}.go, added geoip-ctl build (with --verify-parity-against) and erify-golden (--artifacts-sha256, --build-manifest), switched .github/workflows/geoip-v41.yml default V42_BUILD_ENGINE=go (preserving python rollback and python-vs-go-build-ab mode), and added isolated 3-snapshot uild-parity-ab matrix to .github/workflows/v42-audit-source-loo.yml. Zero changes to go.mod, go.sum, 	estdata/golden/, .github/scripts/*.py, wave15a-baseline, or PR #160 files.
- Local Windows Native A/B parity (3 snapshots: 47549538380.1, 48506923416.1, 49033687449.1): 8/8 client artifact byte parity (EXACT MATCH, Python == Go Run 1 == Go Run 2), Double-Run 11/11 (including geoip_RU_v41_manifest.json), bidirectional SymDiff(IPv4)=0 & SymDiff(IPv6)=0 across all 13 stages (P01–P12 + mandatory). Core snapshots 48506923416.1 and 49033687449.1 also match published Linux release assets 8/8 and pass erify-golden (51 rows, 8 files, 13 stages).
- Local Windows perf: Python build ~19.99–20.24 s / ~577–578 MiB Peak WS vs geoip-ctl build (with parity check) ~2.57–2.67 s / ~348–351 MiB Peak WS (~7.57x–7.83x speedup, ~39% RAM reduction).
- Local downstream validators on 48506923416.1 and 49033687449.1: 6/6 PASS unmodified (alidate_v41_telegram.py, alidate_v41_publication_bounds.py, alidate_v41_base_artifacts.py, alidate_v41_overlay.py, alidate_v41_release_gate.py, alidate_v41_routing_matrix.py).
- Next: Linux CI verification on exact Draft PR HEAD (Full Build, F-043-v2, Wave 15A 47/47, uild-parity-ab 3-snapshot matrix, go test -race). Python scripts and wave15a-baseline remain intact until PR 4/4.

### 2026-12-14 UTC — Merge reconciliation through PR #192

- GitHub API and first-parent history agree. Merged after the 09:42 UTC snapshot: [#180](https://github.com/SpeedeMiner/Geoip-ru-server/pull/180) journal (`82c9bfe`), [#187](https://github.com/SpeedeMiner/Geoip-ru-server/pull/187) predecessor binding (`ba7a722`), [#186](https://github.com/SpeedeMiner/Geoip-ru-server/pull/186) closed-on-error Wave 15A aggregate (`249d789`), [#188](https://github.com/SpeedeMiner/Geoip-ru-server/pull/188) 8 shards and shared baseline (`e542c69`), [#189](https://github.com/SpeedeMiner/Geoip-ru-server/pull/189) Go Policy/LOO shadow (`35a6ba0`).
- Historical pull_request workflow runs reported success on the recorded HEADs for [#180](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49257631442), [#187](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49261903669), [#186](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49264310806), [#188](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49295821261) and [#189](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49316883739). Individual skipped steps were not assessed in this preflight.
- [#190](https://github.com/SpeedeMiner/Geoip-ru-server/pull/190) merged R0/F-017 frozen Source LOO evidence; test/reference details in PR. Tested PR HEAD `87193c0389edcd55fcc1d93ce7e4c9d9cee72eec`; merge `489161d759ff3e1bebff09c6895a3b1bbe16b4bf`. No production coverage change in scope. [#191](https://github.com/SpeedeMiner/Geoip-ru-server/pull/191) merged R0/F-017 native Go replay; tested HEAD `50993a16017017b3cb7d3232fa5ec0f152590ce4`, merge `afd9519b66c95742d8f872c1f6b408c379b899f2`; [exact-head A/B](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49347843613) checked zero IPv4/IPv6 SymDiff for both pinned v42 replays.
- [#192](https://github.com/SpeedeMiner/Geoip-ru-server/pull/192) R2/F-017 Go build cutover. Base `afd9519b66c95742d8f872c1f6b408c379b899f2`; tested HEAD `aea973e2bec39424cd971bf7b607856e785e4a69`; merge `f0981ed7c2e130a9858a2308d4d73d00673740fa`. Exact-head [Full Build](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382676346), [Wave 15A and 3 build A/B](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382677225), [lint/vet/race](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382676357), [corporate evidence](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382676421) and [CAS regression](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382676467) succeeded. Production delta on tested HEAD: IPv4 +0/-0; IPv6 +0/-0; PRIVATE equal. [Merged-head push](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49385230573) published successfully; pull-request-only replay and staging jobs were skipped on push.

### 2026-12-14 UTC — PR 4/4 preflight — historical legacy replay BLOCKED

- F-017, F-003, F-027, F-043; R1 planned, R0 preflight. Base and checked source `f0981ed7c2e130a9858a2308d4d73d00673740fa`. No PR 4/4 implementation or CI HEAD. #160 remains a Draft. Golden tree equals #190, and required Go packages and subcommands are available. Corporate registry and policy each contain 275 unique ASNs; the 179-ASN registry is historical (`90dfa91bcffa693eaa1e8909ee65d44ecca3e55f`).
- All three pinned historical `source_sha` scripts require Python. Checked local release manifests and all eight client/checksum files against the Git-pinned Wave 15A fixture digests. Go interval comparison of the saved #192 native outputs to the historical release artifacts gave 8/8 and zero RU/PRIVATE IPv4/IPv6 delta for `48506923416.1` and `49033687449.1`. Existing Go CLI `verify-golden` passed 51 rows each against saved reports.
- `47549538380.1` (legacy 2026-12-05, source `db70c62c7d3057a4979ae4d8b6d36242d54ea7eb`) gave 2/8; RU IPv4 +5001/-1510315, net -1505314; RU IPv6 +158473249990003279995533787136/-275556878665334304077308676276224, net -275398405415344300797313142489088; PRIVATE delta zero. This compares preserved outputs, not a fresh historical execution. #192's 8/8 build A/B compared two v42 builds on the oldest fixture and independently passed the original historical runner. The [CI artifacts](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49382677225#artifacts) retain reports, but no reusable historical workspace. Published client files alone do not supply the replay intermediates needed by the scenarios.
- PR 4/4 IPv4/IPv6 production impact N/A (preflight only). Phase A is incomplete; Phase B, case timings and rebalance are pending. Next: produce and verify an immutable legacy baseline from an isolated Linux historical replay, with source tree, inputs, output hashes and both SymDiffs recorded; finish Go ports and A/B before deleting Python.

### 2026-12-14 UTC — PR 4/4 current Go v42 verification

- Scope change: the owner retired historical Python replay, pre-v42 parity and the three-fixture Python/Go A/B workflow. No frozen historical workspaces were captured. F-017/F-003/F-027/F-043, R1; base `f0981ed7c2e130a9858a2308d4d73d00673740fa`. This record supersedes the historical-only blocker above.
- Current Go snapshot restore matched 32 offline inputs/files per v42 fixture against the previously verified local restore, preserving the resolver alias hard link. Fresh Windows Go replay and Wave 0 golden: 51/51 per fixture. Wave 15A: 16/16 in three serial trials. Median Windows estimates after fixture-affine LPT: 155.78–196.14 ms per shard, 25.91% spread; Linux bootstrap and shard timings remain to be measured.
- Allowed scope: production assembly now selects Go v42, removed old v38/v39 and historical-audit workflows, and switched corporate CDN ASN JSON evidence validation and offline replay to Go. Same-input reference coverage for saved v42 builds: RU and PRIVATE IPv4/IPv6 zero delta, 8/8. No new publication or merge.
- Remaining: authoritative production F-043-v2 still uses its current validator while native materialized-source thresholds are evaluated. Locked Inputs restore covers local verified release payloads; CAS index/transport/seed, HOLD acquisition, source download and other production Python validators still require migration. Exact-head CI and Linux namespace execution pending. See the active Wave 15A matrix in configs.

### 2026-12-14 UTC — PR #193, 4E partial native Source Health

- F-043-v2, R2 pending full equivalence. Base `f0981ed7c2e130a9858a2308d4d73d00673740fa`; GitHub confirmed it remains `main` and found no later merged PR to reconcile. Historical tested HEAD `3201926a3337db30da57788c063c2abc23ccecda`: [Full Build](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49393199627) including offline replay/staging, [Wave 0/15A](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49393199258), [lint/race](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49393199534), [corporate evidence](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49393200358) and [CAS regression](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49393199361) passed. Publish, CAS dispatch/acceptance/seed/verify and other non-applicable jobs were skipped.
- Both historical Linux Wave artifacts confirm 8/8 client files, RU and PRIVATE IPv4/IPv6 +0/-0 and RU/PRIVATE disjointness. All 8 shard reports were available (16 cases, 155.00–231.29 ms summed per shard, excluding bootstrap). Keep the existing allocation for this Source Health change. Updated-HEAD coverage and CI are recorded on [PR #193](https://github.com/SpeedeMiner/Geoip-ru-server/pull/193).
- Draft implementation: reuse the Go health worker for SHA-256/size binding, IANA/W1ZARDZ/V2Fly raw checks, availability thresholds, sentinel/RIS and assignment rows, predecessor/last-healthy baseline and publication decisions. Native Windows Go vet, both modules' tests, worker race, and Python oracle/regression tests passed. Matched 22 availability and 714 semantic rows across the two frozen raw generations with regenerated, same-input Go replay origin records. Publication decision matched (integrity/routing PASS, advisory DEGRADED). Synthetic cases covered 50% availability, sentinel binding, RIS evidence, blocked/advisory decisions, recovered baselines, and digest rejection.
- Coverage for this change: no direct client-generation change; exact-head IPv4/IPv6 acceptance depends on passive PR CI. No merge or publication. Keep F-043 open. Finish the remaining native RIS archive and Telegram/selected-origin/materialized input readers and manifest binding integration before moving to CAS. No changes to the immutable fixtures or historical findings.

### 2026-12-14 UTC — PR #193, 4E policy-bound native RIS restore

- F-043-v2, R2; base `f0981ed7c2e130a9858a2308d4d73d00673740fa`, prior tested PR HEAD `c5ed3cae378898c3bfe284eae17ffa993d8237df`. Exact new HEAD and passive CI recorded in [PR #193](https://github.com/SpeedeMiner/Geoip-ru-server/pull/193). Previous HEAD's results apply only to that SHA.
- The Source Health production path reuses native `geoip-ctl restore-ris` to bind the bundle digest, available families and exact source metadata to build policy. A mismatched policy fails before exposing files. Predecessor health rejects missing or ambiguously cased evidence fields. Go race/vet, native archive negatives, Bash syntax and exact local A/B on the two pinned raw corpora passed (22 availability and 714 semantic rows). Linux preflight and client coverage require exact-head CI. Telegram/derived input preparation, request orchestration and manifest bind/check remain in Python. No production publication or CAS write.

### 2026-12-15 UTC — PR #193, 4E native orchestration and manifest binding

- F-043-v2, R2. Base `f0981ed7c2e130a9858a2308d4d73d00673740fa`. The owner accepted the prior HEAD `14920e12804c37f1dcf586aa54bf44bc99760181` with five successful workflows, golden 102/102, Wave 16/16 and zero IPv4/IPv6 SymDiff. There were no later merged PRs to reconcile. [Prior Exact-HEAD Full Build](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49399366904) · [Prior Wave](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49399366787)
- The strict production path now calls `geoip-ctl source-health` for Telegram/derived inputs, Go worker requests and manifest bind/check. The pre-overlay discrepancy was confined to the text encoding of one IPv4-mapped IPv6 prefix in the Windows oracle fixture. All 15,424 canonical rows matched and the gate uses the existing Go producer's digest encoding. The original hex-form fixture was rejected by the new gate. Local A/B using the producer's canonical candidate digest matched the complete report (714 semantic rows) and all other manifest fields. Native check of the freshly bound manifest, targeted Go tests and Bash syntax passed.
- Exact new HEAD and passive CI are tracked in [Draft PR #193](https://github.com/SpeedeMiner/Geoip-ru-server/pull/193). Client coverage on the new HEAD remains to be verified. The modified production entry point has no Python fallback. Shared Python validators still have live consumers outside the migrated path. Reconcile those consumers before removing the corresponding modules and tests. No production publication or merge.
