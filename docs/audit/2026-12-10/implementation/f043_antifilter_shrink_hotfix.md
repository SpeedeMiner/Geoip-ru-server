# F-043 — Antifilter IPv4 source-health calibration

## Incident (2026-12-12)
Base main: `fcf71bf8ec77c53f8ebd5b379ead91a99a76df30` (F-023, PR #153).
Automatic push [run 48976552044](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48976552044), build job 150639271266 succeeded; [publish job 150641097519](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48976552044/job/150641097519) failed at Verify independent publication bounds against prior release. F-043: one of 714 semantic rows required review, `antifilter-ip.lst` IPv4, `EXCESSIVE_LOSS` -> `MANDATORY_SEMANTIC_DRIFT`, exit 1. All 22 mandatory byte rows passed. Antifilter remains mandatory.

| Metric | Prior | Candidate |
| --- | ---: | ---: |
| Unique IPv4 addresses | 36373 | 32871 |
| Records | 36373 | 32871 |
| Bytes | 512583 | 463437 |

Gross removed 4832 (13.284% of prior), added 1330, net -3502 (9.628%); the earlier source record-count guard returned ok. Owner classification: LEGITIMATE_UPSTREAM_SHRINK; the publish log independently confirms aggregate counts and interval delta, not upstream intent. The actual publish coverage bounds reported IPv4 RU before=after=51997372, IPv6 before=after=931592924575000302092059276214272, added=removed=0 in both families and private_changed=false. Candidate DAT SHA256 0e1c7de3567dac8f1b485888656b81f8ca12938ff8dd2649b7c3b1c19dec75e5. This is historical incident evidence, not a comparison of the new PR's inputs/outputs.

## Calibration
The failing check is gross interval removal greater than 10% of the previous union per family, not a byte minimum or net record loss. There is no existing active-source baseline override; the pinned legacy rollback reference applies only to retired sources. Change the ceiling to 14% **only** for `antifilter-ip.lst`, IPv4, prior union and record count both 36373. Integer arithmetic gives maximum 5092 removed (260 above the observed 4832); 5093 blocks. When a new baseline of 32871 is published, the 10% guard automatically applies again. This is a count-bound transitional calibration, not a cryptographic identification of the predecessor; if a future inventory has exactly the same two counts the narrow ceiling also applies. All other source/family/baseline loss ceilings remain exactly 10%, and the change does not suppress errors or introduce warnings. Byte floor, mandatory provenance and binding, strict block parsing, AF checks, duplicates, broad prefixes, record collapse, excessive expansion, pinned/protected segments and sentinel checks are unchanged. No network admission, exclusion or publication mechanism changed. Precedent: PR #140, f043_ris_overbroad_hotfix.md (narrow F-043 exception, preserve independent checks).

## Regression and acceptance
Added production-shaped synthetic host inventory (exact observed gross/net counts), maximum passing / first failing loss, severe truncation, other-source isolation, ordinary next baseline, required-source and empty/invalid/duplicate/wrong-AF/broad input tests, plus byte-loss fail-closed test. Synthetic fixture is not the real Antifilter feed. Full syntax/Ruff/pytest and passive Full Build, offline isolation, staging preflight and candidate invariant checks pending on exact PR HEAD. No local full checkout available through connector; no claim of passing unexecuted tests. PR coverage delta pending A first, then C if drift (not advisory). No direct comparison across drifted feeds as proof of PR parity. Keep draft if blocked. No merge or manual production workflow.

Rollback: branch from then-current main; `git revert <merged-hotfix-sha>` in a separate rollback PR, with passive checks. No writes to release/cdn, no manual production run. Reversion may restore the false-positive publication block.
