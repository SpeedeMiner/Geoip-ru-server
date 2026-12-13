# F-006 / F-045 / F-046 — CI and supply-chain hardening

**Status: DRAFT / BLOCKED.** This is an implementation checkpoint, not final acceptance. Base main `0a4f95401e1d6e9137ca343aa674691dc6b46a4f`, tree `e47585bd7b4ed7195d6688ac5517130afd80a044`. PR #156 (F-013/F-018) merged at `620f8f10ef1dd1dc55d2ec912d4fb3e0f61e9b81`; automatic production run [49033687449](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49033687449) marked publication VERIFIED. The subsequent main PR #157 was also published by automatic push run [49077941601](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49077941601), publish job 150969311812, with successful VERIFIED step. No manual production workflow or main/release/cdn write is authorized.

FINDINGS.tsv was read at the base. The tree contains 21 workflow YAML files, no local composite actions, 263 script blobs. All workflows inventoried; full script-content inventory remains pending (targeted searches are not exhaustive). Architecture v42 Authoritative Core and v41 public names are unchanged by intent; exact interval equality is NOT yet measured. The trusted Python --fixed-input-evidence interface mentioned in the Wave 7A report is outside this task; do not alter HOLD/recovery or publish logic.

## 1. Action registry

All remaining external action occurrences are rewritten to the following verified commits, with inline version comments. Workflow names omit the .yml suffix. Version verification: GitHub REST GET /repos/{owner}/{repo}/releases/latest, GET /repos/{owner}/{repo}/commits/{tag} (commit, not annotated tag object), and action.yml at exact commit SHA, using: node24. Compared old/new action.yml input/output names for changed actions: no removed inputs or outputs. This is static compatibility evidence only; runtime CI and artifact readback remain pending. Old SHA values are from base, old version labels only where independently resolved.

| Workflow | Action | Before | After (version + commit SHA) | Verification |
|---|---|---|---|---|
| compare-v34-v41 | actions/checkout | v4.2.2 / `11bd71901bbe5b1630ceea73d27597364c9af683` (Node 20) | v7.0.1 / `3d3c42e5aac5ba805825da76410c181273ba90b1` | [tag commit](https://api.github.com/repos/actions/checkout/commits/v7.0.1) |
| All other workflows using checkout (all except v41-cdn-asn-evidence and compare-v34-v41) | actions/checkout | same v7.0.1 SHA | v7.0.1 / `3d3c42e5aac5ba805825da76410c181273ba90b1` | [tag commit](https://api.github.com/repos/actions/checkout/commits/v7.0.1) |
| geoip-v38-legacy, geoip-v39, geoip-v41-lint, geoip-v41, v42-audit-source-loo, v42-historical-audit | actions/setup-go | `0778a10ce47b5d450cf60fb94fafad4330008a35` (Node 24; exact old tag not established) | v7.1.0 / `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` verified, then removed from all six workflows in favor of direct SHA-256-verified Go 1.26.10 installation | [tag commit](https://api.github.com/repos/actions/setup-go/commits/v7.1.0) |
| geoip-v41, v42-historical-audit, v42-quality-audit | actions/cache | same v6.1.0 SHA | v6.1.0 / `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | [tag commit](https://api.github.com/repos/actions/cache/commits/v6.1.0) |
| compare-v34-v41, geoip-v38-legacy, geoip-v39, v41-cdn-asn-evidence, v42-asn-auto-admission, v42-daily-maintenance, v42-production-health, v42-quality-audit | actions/upload-artifact | v4.6.2 / `ea165f8d65b6e75b540449e92b4886f43607fa02` (Node 20) | v7.0.2 / `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | [tag commit](https://api.github.com/repos/actions/upload-artifact/commits/v7.0.2) |
| geoip-v41, prefix-audit-validation, v41-client-dns-validation, v41-ru-vpn-exact-probe, v42-audit-source-loo, v42-external-public-reachability, v42-historical-audit, v42-public-cheburcheck, v42-public-globalping, v42-public-reachability-review, v42-public-rkn-test | actions/upload-artifact | same v7.0.2 SHA | v7.0.2 / `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | [tag commit](https://api.github.com/repos/actions/upload-artifact/commits/v7.0.2) |
| geoip-v41, prefix-audit-validation, v42-historical-audit, v42-quality-audit, v42-production-health | actions/download-artifact | same v8.0.2 SHA | v8.0.2 / `9000827ccba6bdab643e8b6fd33ac0654aef8333` | [tag commit](https://api.github.com/repos/actions/download-artifact/commits/v8.0.2) |
| geoip-v41 | softprops/action-gh-release | `efb35369e0ad2afab669f228072c1b0d510eae64` (Node 24; exact old tag not established) | v3.0.6 / `76df9a0d4636bcedaa4271df5a97749b18adabf5` | [tag commit](https://api.github.com/repos/softprops/action-gh-release/commits/v3.0.6) |

## 2. Job permission matrix — checkpoint, not closure of F-045

All 21 workflows have explicit read-only/empty top-level permissions and all jobs have explicit job-level permissions. Production writer scopes remain unchanged; the quality audit and health monitor now separate compute from writer jobs. Abbreviations: C=contents, A=actions, P=pull-requests, I=issues; R=read, W=write. The two remaining managed workflows now have explicit token preflight, read-only compute, reconstructed PR writer and state-only persistence. F-045 acceptance still requires final CI and review of the data handoffs; scheduled production writer jobs have not been executed manually.

| Workflow | Job | Permissions | Reason |
|---|---|---|---|
| compare-v34-v41 | exact-coverage | C:R | Read code/data, compare |
| geoip-v38-legacy | build | C:R | Legacy build |
| geoip-v39 | build | C:R | Legacy build |
| geoip-v41-cdn-repair | repair | C:W | Existing main-fenced CDN repair |
| geoip-v41-lint | lint | C:R | Checkout, lint, tests |
| geoip-v41 | changes | C:R A:R | Existing run/pending inspection |
| geoip-v41 | build | C:R A:R | Candidate, historical replay artifacts |
| geoip-v41 | publish-preflight | C:R | No-write staging |
| geoip-v41 | publish | C:W A:R | Existing release/snapshot/rolling/ref publication, candidate retrieval |
| geoip-v41 | repair-generation | C:W A:R | Existing generation repair |
| prefix-audit-validation | python-audit | C:R | Read/validate |
| v41-cdn-asn-evidence | evidence | C:R | Evidence retrieval |
| v41-client-dns-validation | isolated-clients | C:R | Client fixture tests |
| v41-ru-vpn-exact-probe | measure | C:R | Advisory measurement |
| v42-asn-auto-admission | admission-authorization | C:R | Main-gated token preflight; only authorization result crosses boundary |
| v42-asn-auto-admission | asn-auto-admission | C:R P:R | Read-only research, reconciliation, local plan/gates |
| v42-asn-auto-admission | publish-managed-pr | C:R | Existing AUTO_ADMISSION_TOKEN only in publishing step, independently reconstructed registry changes |
| v42-asn-auto-admission | persist-managed-state | C:W | Allowlisted research state only |
| v42-audit-source-loo | source-loo | C:R | Diagnostic replay |
| v42-daily-maintenance | admission-authorization | C:R | Main-gated token preflight |
| v42-daily-maintenance | daily-maintenance | C:R P:R | Read-only reconciliation, due findings/review, local plan/gates; RF evidence keys remain main-gated |
| v42-daily-maintenance | publish-managed-pr | C:R | Existing AUTO_ADMISSION_TOKEN only for validated, independently reconstructed maintenance plan |
| v42-daily-maintenance | persist-managed-state | C:W | Allowlisted research/findings/review/maintenance state |
| v42-external-public-reachability | tests | C:R | Offline tests |
| v42-external-public-reachability | diagnose | C:R | Advisory diagnostics |
| v42-historical-audit | audit | C:R A:R | Historical artifacts |
| v42-production-health | health-check | C:R A:R I:R | Read-only inspection |
| v42-production-health | recover-health | C:R A:W | Verified same-run handoff, live generation and retry recheck, fixed recovery dispatch |
| v42-production-health | alert-health | C:R I:W | Verified handoff and live labeled issue reconciliation |
| v42-production-health | persist-health-state | C:W | Verified health state only |
| v42-public-cheburcheck | smoke | C:R | Tests |
| v42-public-cheburcheck | diagnose | C:R | Advisory diagnostics |
| v42-public-globalping | diagnose | C:R | Advisory diagnostics |
| v42-public-reachability-review | offline-tests | C:R | Tests |
| v42-public-reachability-review | diagnose | C:R A:R | Advisory review and history artifacts |
| v42-public-rkn-test | tests | C:R | Offline tests |
| v42-public-rkn-test | diagnose | C:R | Advisory diagnostics |
| v42-quality-audit | quality-audit | C:R | Audit and baseline computation |
| v42-quality-audit | persist-quality-state | C:W | Allowlisted same-run state artifact only |

No existing production writer scope, release tag rule, publication fence or validation body intentionally changed. The admission token preflight, existing lease and match-head checks, and RF evidence key contract are retained at this checkpoint; move them only after a validated data-only handoff is designed. In particular ASN publish assumes the locally applied registry diff when base is unchanged; a clean writer checkout needs independent reconstruction/validation rather than blindly copying code or arbitrary registry files.

## 3. External tool registry

Exact Linux x86_64 release digests verified from official GitHub release asset metadata via GET /repos/{owner}/{repo}/releases/tags/{tag}; PyYAML wheels verified from official PyPI release-file checksum entries. All existing compiler/client versions preserved. The common installer verifies digest format, platform, downloaded bytes and cache bytes, deletes failed download/cache, and rejects unknown tools or platform without fallback. Ruff now uses the pinned official release binary instead of an unhashed pip install. Tests and lint use isolated Python venvs and --require-hashes --no-deps --only-binary=:all: plus pip check; existing seven requirements pins are retained (base production actually installed them with --require-hashes). New PyYAML lock allows the three verified glibc x86_64 CPython wheels, no sdist fallback.

| Tool | Version/platform | SHA-256 | Source / status |
|---|---|---|---|
| sing-box | 1.13.12 Linux AMD64 tar.gz | `1540533adb3df24f5ad5f14b5c7ca3dbc2401b10a1c1eb278fcadcada47ec6c4` | [official release](https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.13.12) |
| mihomo | v1.19.34 Linux AMD64 compatible gz | `2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06` | [official release](https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.34) |
| Xray | v26.7.28 Linux AMD64 zip | `8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40` | [official release](https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.7.28) |
| Ruff | 0.17.6 Linux GNU x86_64 tar.gz | `94b33791f48cd54ab35ad673a443a5c001d3e6d87effeaba9899070b700d45f3` | [official release](https://api.github.com/repos/astral-sh/ruff/releases/tags/0.17.6) |
| PyYAML | 6.0.3 CPython 3.12 manylinux x86_64 | `ba1cc08a7ccde2d2ec775841541641e4548226580ab850948cbfda66a1befcdc` | [official PyPI files](https://pypi.org/project/PyYAML/6.0.3/#files) |
| PyYAML | 6.0.3 CPython 3.13 manylinux x86_64 | `0f29edc409a6392443abf94b9cf89ce99889a1dd5376d94316ae5145dfedd5d6` | same official files |
| PyYAML | 6.0.3 CPython 3.14 manylinux x86_64 | `c458b6d084f9b935061bc36216e8a69a7e293a2f1e68bf956dcd9e6cbcd143f5` | same official files |
| pytest stack | 7 existing exact wheel pins | see requirements-ci-tests.txt | Existing lock retained; base production hash install succeeded |
| Go SDK | 1.26.10 Linux x64 official actions/go-versions archive | `e671dcb75494e54486d2d0f25923432f74eaa5f6cbe6d916d4a7a3b6c4f6bfd9` | [official asset](https://api.github.com/repos/actions/go-versions/releases/tags/1.26.10-39437851726); Direct installation via pinned registry and SHA-256 before tar extraction, no runner toolcache or bundled setup script; exact Go version checked. Prior setup-go auto-cache removed. |
| ShellCheck, jq, curl, git, gh, Python, pip, actionlint if present | Hosted runner toolchain | runner-provisioned | Documented limitation: moving image, no independent binary digest lock; lint emits image/tool versions |
| openvpn, iproute2, iptables, slirp4netns | VPN probe apt packages | Ubuntu signed archive metadata | Existing apt-get update/install --no-install-recommends; not version-locked; advisory probe only, no source change |
| Local Go builder | Go 1.26.10 / go.sum | compiled locally | Existing -mod=readonly and GOTOOLCHAIN=local; source and go.sum untouched |

Base production runner image: ubuntu-26.04, version 20261129.15.1, from job 150966197289. Go version go1.26.10 linux/amd64. These are historical base observations, not candidate runtime proof. Hosted runner image remains moving; exact Go SDK verification is implemented; no tool digest has been invented.

## 4. Acceptance / rollback

| Check | Evidence / next step | Status |
|---|---|---|
| F-ID recheck and base VERIFIED | Exact base and automatic push run above | PASS |
| Separate branch and allowed scope | Branch created from verified base; final Compare still required on exact PR HEAD | BLOCKED |
| 40-hex actions and version comments | Verified registry, static offline test added; all 21 workflows inspected | BLOCKED pending CI |
| F-045 writer isolation | All four compute/writer splits implemented; exact final CI and scheduled-path proof pending | BLOCKED |
| Binary verification | Five direct tools centralized; Go SDK now digest-verified; full script inventory pending | BLOCKED |
| Positive/negative/boundary tests | New offline unittest for YAML/action/permission policies, mocked curl, bad cache/digest/platform, bad wheel and writer handoffs | BLOCKED pending execution on exact tree |
| py_compile, Ruff, ShellCheck, YAML, actionlint if available, pytest | Passive CI required; no skips counted as successful | BLOCKED |
| Full Build, HOLD, OFFLINE_REPLAY_ISOLATION, PUBLICATION_STAGING_PREFLIGHT, corporate/Telegram/global guards | Existing gates retained, exact HEAD run required | BLOCKED |
| Interval delta | Method A first; if inputs drift, method C base/head independent replay on same snapshot and effective_as_of. Method B forbidden for this scope. No interval delta measured | BLOCKED |
| Rollback | Revert final squash commit with git revert in a separate branch through a PR; no direct writes to main/release/cdn; for draft, revert individual branch commits if needed | N/A until merge |
| Merge | No authorization; do not merge or manually dispatch production | N/A |

All PASS claims are limited to actually observed preconditions. This report must be updated with exact candidate CI and interval evidence before final acceptance. No F-ID is closed by this checkpoint.

## Implementation checkpoint — code HEAD `3fb944fe27eb2b0d9d3708284ae3c0f91f20c652`

- Original CI on 9c7b7abdaca71d23c3e3e621d5c5065e89921f31: 5 failures. Root cause in installer was missing digest parameter at three calls to v41_verify_compiler. The verifier itself was not bypassed. Full Build 49080603819 failed on four new download regressions. Fix 26d64363d7b9a7ffd24d72b43eca8d23d1024958 passes the digest explicitly and adds nounset negative regression; Go SDK now comes from a verified official release, with exact previous version unchanged.
- ad7770a086f30159fa84ccd7bbd37157787ee3a9 isolates weekly quality state writer. 3fb944fe27eb2b0d9d3708284ae3c0f91f20c652 isolates health inspection/recovery/alert/state, with exact artifact IDs, manifest SHA, run/attempt/source binding, bounded data-only inventory, fresh main-only writer jobs, live recovery generation/retry checks and issue replanning. Failed handoffs block writers. Partial checkpoint persistence is preserved after recovery attempts when the verified handoff is available; incomplete pre-analysis does not authorize writes. Non-main manual runs no longer receive writer privileges in these two workflows. These are intentional fail-closed permission-boundary decisions, not changes to production routing logic. No scheduled or manual production write path was exercised by this PR.
- Actual lint on code HEAD 3fb944fe27eb2b0d9d3708284ae3c0f91f20c652: [49082049131](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49082049131), job 150979058805 SUCCESS. All workflow YAML parses, Python compile, ShellCheck, Ruff, Go formatting/vet/tests PASS. Supply-chain suite 15 tests PASS; CDN client links 5 PASS; publication candidate verifier 14 PASS. actionlint not installed (N/A, not PASS). Runner image ubuntu26 20261129.15.1, Python 3.14.4, Go 1.26.10 linux/amd64. Seven additional passive workflows SUCCESS; Full Build 49082049116 pending, source LOO 49082049073 in progress at observation. No acceptance of Full Build or method A/C yet.
- GitHub Compare base 0a4f95401e1d6e9137ca343aa674691dc6b46a4f → code HEAD 3fb944fe27eb2b0d9d3708284ae3c0f91f20c652: 26 files, all within permitted scope. Remaining F-045: daily maintenance and ASN admission; compute currently uses AUTO_ADMISSION_TOKEN for preflight. Admission writer must reconstruct the exact locally applied registry plan at the trusted base before using scoped credential (do not copy arbitrary producer code or diffs). Maintenance writer must independently reconstruct the plan from reports and bind it to the base before publish. Full script inventory, final CI and exact coverage delta remain BLOCKED. The remaining two workflow splits are implemented in the later checkpoint below. Report edits create a new HEAD; code-HEAD evidence above does not imply PASS on a later SHA.

## Managed writer isolation and frozen-input comparison checkpoint

- Commit c6a941fbd1c59323ac9373f77f26dbecf2341f82 implements the remaining F-045 splits. AUTO_ADMISSION_TOKEN is excluded from both compute jobs, available only to separate main-gated authorization preflight and the final publisher step after independent reconstruction. Existing RF evidence key use remains main-gated. Both compute jobs retain the original research/reconciliation and pre-PR validation gates. Publishers receive exact artifact IDs, bounded allowlisted JSON, manifest and file SHA-256, same run/attempt/revision provenance. No artifact code is executed. ASN writer reconstructs from pre-plan state using the existing planner and compares the selected ASNs, evidence fingerprint, caps and exact registry file hashes; maintenance writer reconstructs from findings and review reports and compares touched files, plan fingerprint and exact replacement content/diffs. The publisher wrapper rejects a changed base inside the existing fetch boundary, retaining the existing force-with-lease and match-head safeguards. Separate state writer has contents:write only. Non-main/manual dry runs cannot write. Incomplete, stale or rejected reconstruction does not authorize PR creation or state persistence from a possibly invalid pending plan. This fail-closed choice can defer otherwise usable state until the next successful run. No admission/policy/state algorithm was modified.
- Lint at c6a941fbd1c59323ac9373f77f26dbecf2341f82: [49088915039](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49088915039), job 151000716178, SUCCESS, 17 supply-chain tests + 5 CDN link tests + 14 publication verifier tests. Commit 642d04b18bc084f0dbc103fc352427e70c762ae7 adds actual workflow heredoc reconstruction tests on copied registry fixtures, tampered digest/replacement/base/fingerprint rejection and mocked stale-base publisher fetch guard. Their exact-head execution remains to be verified. No real writes or credential use in these tests.
- Prior exact PR HEAD 900a862c05041e21be466b5dbca6e322f690419e: 10/10 passive workflows SUCCESS, Full Build 49082295468 (build job 150993501575: 1059 passed, 6 skipped, 1425 subtests, 0 failures/errors; OFFLINE_REPLAY_ISOLATION: PASS), staging job 150997631763 PUBLICATION_STAGING_PREFLIGHT: PASS. These are historical checkpoint results, not final HEAD acceptance.
- Method A checked actual ZIP bytes locally, no raw feeds in model context: production candidate artifact 16661616011 (run 49077941601), SHA-256 ebd6e0099065bacc27421a8a07b596288a60fb730e978744e8c16097538b83a2, and prior PR candidate artifact 16664149480 (run 49082295468), SHA-256 ee2c87e4897566fc5f15f17133ca541d8c5b4e08d8d16e9b9af6d4885131b513. SHA-256 of 30 raw input representations compared, including both compressed and decompressed RISwhois files, upstream/block/registry archive members and direct raw IPverse/pinned input files. 24 identical, 6 changed: antifilter-ip.lst, antifilter-ipsum.lst, RIS IPv4 and IPv6 compressed and decompressed. No unmatched file names. Thus A unavailable for that checkpoint; B prohibited. No direct production/PR interval delta calculated on drifting inputs. Final HEAD feed comparison still required.
- Method C control: production artifact 16661616011 above, exact manifest SHA-256 095bfb1509d8ec3f92b4626f2e54b3379457e1662d8f668c357653e78df7679e; manifest source commit 0a4f95401e1d6e9137ca343aa674691dc6b46a4f, review_as_of 2026-12-13. Pinned tools from verified prior PR run 49082295468 artifact 16664069250 ZIP SHA-256 cb3cdb2b21f220060908150df8904c959a964cf76d66349aca194062991f3e0f. All three archives were downloaded through the GitHub API successfully. Independent exact BASE/HEAD replays, all interval deltas, named HOLD regression and final live Full Build still BLOCKED until actual results. A temporary pull_request-only read-only acceptance verifier is used solely to measure the final tree, then removed; no production workflow is dispatched.
