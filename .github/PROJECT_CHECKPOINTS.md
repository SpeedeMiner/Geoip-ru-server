# Project checkpoint log

Append-only recovery log for the Geoip-ru-server audit work. Keep each completed stage as a short, separate entry. Update the **Current state / resume from** block whenever work moves to a new stage.

## How to resume after an interruption

1. Read **Current state / resume from** first.
2. Verify the recorded branch head, PR state and latest workflow run in GitHub; do not assume a previously in-progress run is still in progress.
3. Continue from the stated next step. Do not redo completed stages unless new evidence invalidates them.
4. After each finished stage, append one compact entry with: UTC date, result, commit SHA(s), workflow run ID/URL and artifact SHA when applicable, plus the next step.
5. Keep the current-state block aligned with the latest verified state.


## Current state / resume from — 2026-12-08

- **Project:** Geoip-ru-server; production mode `V42_PIPELINE_MODE=v42` (`V42_BGP_INDEX_ENGINE=go`), rolling release tag `latest-geoip-client-v41`.
- **Verified code head (`main`):** PR #107 (`52c6fce`), PR #108 (`0eb6e32`), PR #109 (`b7d9f3e`), PR #110 (`f8b0e57`), PR #112 (`4102e86`), PR #113 (PR A `2a8dad9`), PR #114 (PR B `1e5577f`), PR #115 (PR C `be4992f`), followed by PR D (`--due-recheck` integration fix + live verification + docs).
- **Autonomous Maintenance status:** `allow_auto_merge: true`, `main` branch protection (`build`, `lint`, `evidence`, `publish-preflight` required with `strict: true`, `enforce_admins: true`), and `AUTO_ADMISSION_TOKEN` preflight verified (`token_ok: true` in live runs). Persistent state (7 JSON files) synced to `v42-maintenance-state`.
- **Published `release` & `cdn`:** `release` SHA `02780d96ba49756a1502887ae55c16c8b255e61b`; `cdn` SHA `752ef90414281ec36f983ad603b766a7531919c9` (4 client binaries + `geoip_RU.mrs.sha256sum`, synced with `release`).
- **Latest production workflow:** [run `48114674711`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48114674711) (`source_commit`: `be4992f18cbe271bbee56e4d08ae069defff92c1`), snapshot [`geoip-v41-snapshot-48114674711.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48114674711.1) (`2026-12-08T17:11:12Z`).
- **Control snapshot metrics (`48114674711.1`):** 51,965,372 RU IPv4 addresses; `geoip_RU.dat` 179,531 B (`0db828bfef71a1217d2f65ec143b5290e6c88b0fb93085d680bd6987caf86186`); `geoip_RU.srs` 64,674 B; `geoip_PRIVATE.srs` 228 B; `geoip_RU.mrs` 75,106 B.
- **Corporate & overlay registries:** 275 corporate ASNs (234 prior + 41 auto-admitted in PR #106: 36 `CORE_CORPORATE`, 4 `SHARED_INFRA`, 1 `LOCAL_CLOUD`) + 6 `VERIFIED_SERVICE_OVERLAY` ASNs; 7 inactive ASNs from the 48-candidate queue remain in `INACTIVE_MONITORING` in `.github/data/v42-asn-research-state.json`.
- **Protective mechanisms:** Hard Policy Gate (0/0 loss across `CORE_CORPORATE`, `LOCAL_CLOUD`, `VERIFIED_SERVICE_OVERLAY`), unified Global Guard (`v41_global_guard.py` + `AS714` ban), Unobserved Non-Regional IPv6 Guard, Golden Routing Fixtures (36 scenarios / 88 routes), Telegram & `PRIVATE` absolute precedence, DAT/SRS/MRS format parity.
- **Recent milestones (PR #94–#100):** PR #94 (234 corporate ASNs), PR #95 (README update), PR #96 (unified Global Guard & `AS59692` 6 `/24` `excluded_prefixes`), PR #97 (v42 Quality Audit automation), PR #98 (dynamic RIPEstat WHOIS ORG/MNT discovery), PR #99 (generic `mnt-by` >100 filter & 50-candidate enrichment cap), PR #100 (4-worker ASN audit parallelization, 25m budget, progress every 10 ASNs, checkpoints every 20 ASNs).
- **Latest Quality Audit:** [run `48045603787`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48045603787) on `f8437b11613dbb92ae91a1209417fe432c78b2ec` completed in **5m12s** (down from 9m53s in `48039336460`): 240/240 ASNs monitored (`REVIEW_REQUIRED`, 13 alerts, 0 unavailable), discovery `PASS` (cursor `10 -> 20` of 118 groups, 48 `NEW` candidates), DNS/BGP `PASS` (47/47 domains, 100% IPv4/IPv6 Recall/Precision/Specificity, 0 FP/FN), Review Schedule `ADVISORY` (`DUE_SOON=6` legacy retention, `OVERDUE=0`), baseline `FOUND`.
- **Active documentation:** [Passport & Architecture](../docs/Geoip-ru-server_v41_passport.md), [Policy v42](../docs/GEOIP_RU_V41_POLICY.md), [Quality Automation](../docs/V42_QUALITY_AUTOMATION.md), [Docs Index](../docs/README.md), [README](../README.md).
- **Historical archive:** [`docs/archive/`](../docs/archive/README.md) (`v38/`, `v39/`, `v41/{asn,bgp,cdn,ipv6,reachability,integration,journals}/`; 91 archived files with preserved JSON/TSV SHA-256 digests). Historical studies and evidence are not active policy and must only be used as provenance/context for specific decisions.
- **Agent reading order:** 1) `PROJECT_CHECKPOINTS.md` -> 2) Passport & Active Policy v42 -> 3) Operational guides (`V42_QUALITY_AUTOMATION.md`, `V41_CDN_CACHE_REFRESH.md`, `V41_RELEASE_HARDENING.md`) -> 4) `docs/archive/` only when checking historical evidence.
- **Upcoming review dates:** `2026-12-17` (`v41-legacy-retention.tsv`, advisory-only in v42, no auto-return to production); `2027-02-16` (Yandex Turkey `AS212066` in `v41-static-overrides.tsv`).
- **Known limitations:** 47-domain DNS/BGP control sample does not measure global GeoIP accuracy; ASN discovery enriches at most 50 candidates per rotated slice; 13 monitoring alerts require manual triage only when actionable; `AS59692` exclusions apply only to its service overlay entry.
- **Resume from:** v42 autonomous maintenance stabilization (PR A #113, PR B #114, PR C #115, PR D) is complete. The project is in routine autonomous maintenance mode (`geoip-v41.yml` 03:45 UTC, `v42-production-health.yml` 04:30 UTC, `v42-daily-maintenance.yml` 05:15 UTC, `v42-quality-audit.yml` Sun 03:17 UTC, `v42-asn-auto-admission.yml` Sun 04:45 UTC) without initiating further architecture expansion. Always verify live GitHub `main`, `release`, `cdn`, `v42-maintenance-state`, and latest workflow runs before starting any new task.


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
