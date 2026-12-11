# P2 contracts, reporting and legacy checks inventory

Base: `c2137c663090cc2eb16bc8524b28c7f585410c19` (main, 2026-12-11). Control release observed via API: `7a5fe7bfe14f01ae4fad8dabc9cb4e64a1e7601e`, marker `geoip-v41-snapshot-48753683443.1`. Rolling Git tag was `4338b53b5de528519031c9eca213560f3e99151c`. No binary or raw input downloads. The historical audit fixture is `geoip-v41-snapshot-48360861968.1` (EVIDENCE §4: Hydra raw 36747/6710, admitted 0/0). These are observations, not a fresh independent replay.

| ID | Status in this PR | Evidence at base and remediation |
| --- | --- | --- |
| F-001 | FIXED (pending CI) | overlay 1413–1418 counted effective rather than raw and always described legacy. Explicit profile, raw/effective counts and eligible/admitted interval coverage; no routing changes. |
| F-002 | FIXED (pending CI) | overlay 1504–1513/1582 and validator 324 required true despite advisory-only. Preserve names and schema; correct flag per profile and validate report counters. Consumers of historical manifests must use role/profile; old v42 true was not evidence of admission. |
| F-007 | FIXED (docs) | rolling Git ref differs from release; publisher verifies rolling assets against promoted commit; README/replay now distinguish rolling asset URL, Git ref, release, snapshot and CDN. No publisher edits. |
| F-013 | DEFERRED (file locked by parallel PR) | Parser 12–36 and maintenance 682–686 reject empty registry. Further mandatory conflict: v42_review_schedule.py 58–65 lists static overrides in NON_EMPTY_MANDATORY_REGISTRIES, and 1560–1604 marks 0-byte/comment-only as CORRUPTED_FILE and header-only as INCOMPLETE_REGISTRY. This locked file must change together with the parser and maintenance to avoid false mandatory failures. Shared partition 43–47 already permits empty static set if selected origins remain nonempty. All F-013 changes reverted within this PR; no partial activation. |
| F-018 | DEFERRED (file locked by parallel PR) | workflow migration/cleanup requires .github/workflows/geoip-v41.yml (denylist). Inventory delivered; no gate disabled, no workflow or historical script removed. |

## Required checks and trigger matrix

GitHub API branches/main returned required contexts `build`, `lint`, `evidence`, `publish-preflight` (GitHub Actions app 15368). All ACTIVE_REQUIRED. Source workflow lines below are at base; names are exact branch guards. The publisher has PR, push main, schedule 03:45 UTC, workflow_dispatch triggers (lines 4–38). PR build and full offline replay use current candidate; publish-preflight is PR-only/read-only; publish requires main and non-PR (1824–1834). Normal PR must not invoke production publication. PR base branches: main, hardening/v41-release-integrity, policy/v41-1-service-and-regional, policy/v41-2-legacy-host-reclassification. Manual inputs: V42_BGP_INDEX_ENGINE (go/python), reviewed_geoip_sha256, reviewed_block_feeds_sha256, snapshot_version, repair_identity and repair_nonce; latter two reserved for production health repair. Legacy/Python rollback remains supported; default v42/Go (51–53). No trigger modifications.

| Check or guard (base lines) | Status | Inputs / disposition |
| --- | --- | --- |
| build, lint, evidence, publish-preflight | ACTIVE_REQUIRED | Branch protection; keep names, workflows and dependencies. |
| Full offline snapshot replay current + retained result (1367–1556, 1607+) | ACTIVE_REQUIRED | Current retained archives, pinned manifest/SHA, replay environment, non-root isolated network namespace, all four binaries and checksums. |
| Production hard/priority/PRIVATE, parity, bounds, source health, publication staging | ACTIVE_REQUIRED | Current candidate, hard evidence, manifest, compiled client files. No changes. |
| PR78 BGP/exact Antifilter report (574) | LEGACY_CANDIDATE | feat/v42-authoritative-core-policy only; historical report. |
| Pinned post-PR68 Hydra audit (1092–1163) | ACTIVE_REQUIRED | Every PR, blocking step in build; release a5cba14ce896872c00c4399727e34b910a2dc1d0, source db70c62c7d3057a4979ae4d8b6d36242d54ea7eb, snapshot geoip-v41-snapshot-47549538380.1, provider scope 810914d3ea8e90d3a051d548e82d2622406c288e. Retained archives, manifest/DAT, provenance, RIS bundle and origin sidecars; checks no non-Hydra carve. Historical fixture, but currently active gate; do not disable. |
| post70 download (1327) | LEGACY_CANDIDATE | feat/v41-advisory-dupes-ipv6-ris-diag, feat/v42-stage2-3-shadow-parity, feat/v42-stage4-switch-and-core-loo-audit; run 47553974455 artifact 15947246757. |
| post72 / #458 download (1337, 1376, 1382, 1501–1511) | LEGACY_CANDIDATE | feat/v42-prune-zero-loo-sources, feat/v41-hardening-gates-cdn-ci, feat/v42-stage1-go-extractor, feat/v42-stage2-3-shadow-parity, feat/v42-stage4-switch-and-core-loo-audit; run 47634844021 artifact 15981622868; stage1 additionally normalized tests and TestFrozenNormalized. |
| publication607 download and replay (1347, 1375, 1512–1518) | LEGACY_CANDIDATE | fix/v41-rolling-readback; run 48560730619 artifact 16413206909; digest mismatch error, four binaries/eight files. |
| Retired feeds (1358, 1541–1553) | LEGACY_CANDIDATE | feat/v42-prune-zero-loo-sources; reference profile and provenance; shadow comparison only. |
| post70 cross-policy fixture / historical A/B (1467+) | LEGACY_CANDIDATE | feat/v42-stage2-3-shadow-parity, feat/v42-stage4-switch-and-core-loo-audit; prior v41 replay run 47650062181. |
| shared-infra historical A/B (1521–1539) | LEGACY_CANDIDATE | feat/v42-shared-infra-classification-only; old source 95b6b8428019bfc306b0bd86ed070e7ef4abee1d, current retained inputs. |
| Shadow parity and artifact (1541, 1596) | LEGACY_CANDIDATE | prune-zero-loo, stage2-3, stage4 exact branches; frozen Go reference test binary; current/post70/post72 reports. |
| Frozen #458 core/LOO and upload (1559, 1577) | LEGACY_CANDIDATE | stage4 exact branch, diagnostic continue-on-error; normalized frozen input. |
| v42_legacy_compat.py reconstruct/contract/check_contract/run | ACTIVE_REQUIRED | Virtual baseline and current binding; historical/reference path useful for parity; not removable by name. |
| replay_v41_offline.sh legacy mode (27–131, 159–204) | ACTIVE_REQUIRED | Explicit environment, pinned date, offline network namespace, legacy rollback; v42 is default but this path is not proven obsolete. |
| v38/v39 production publication | SUPERSEDED | v41 sole publisher per workflow comment; legacy manual workflows not removed. |

LEGACY_CANDIDATE means branch-scoped historical check, not permission to remove it. Moving these checks to a manual audit workflow requires an unlocked publisher, trigger-matrix regression, frozen artifact availability, current replay/rollback parity and branch-protection verification. No claim of such migration here.

## Acceptance

No production registry, client filename, publishing script, workflow, HOLD/effective_as_of, HOST/PREFIX or hard exclusion logic edited. Static registry, parser and maintenance/review code all remain byte-identical to base. F-013 must be addressed atomically in a later unlocked PR, including empty/comment-only/header-only and malformed/missing regression tests across builder, review and maintenance. Expected production coverage delta is zero; actual independent frozen-input before/after DAT/SRS/MRS, PRIVATE and mandatory hard intersections remain to be verified. API-only work; tests added but syntax/lint/full suite pending passive CI or local offline run. Commands from .github/scripts:

```sh
python3 -m py_compile build_v41_overlay.py validate_v41_overlay.py test_v41_hydra_coverage.py
python3 -m unittest -v test_v41_hydra_coverage test_build_v41_overlay test_v41_static_overrides test_v42_shared_infra test_v42_pr_c_maintenance_and_review
ruff check .
```

Rollback: revert the eventual squash commit in a separate PR; never manually alter release/cdn. No merge or manual production workflow in this task.
