# Wave 0 — baseline diagnostics (F-004, F-005, F-022)

## Scope and pinned baseline

- Observed 2026-12-10 UTC, repository SpeedeMiner/Geoip-ru-server.
- Base main: 9b5cabb08a437fe19655b6dbdd9cd4d03691d276 (verified via Git refs).
- Release: f312207b18909b7de300fb54932c6278b71be80b.
- Immutable snapshot: geoip-v41-snapshot-48506923416.1, tag resolves to that release commit.
- Published 2026-12-10T08:47:27Z. Release manifest source_commit equals base main; policy manifest review_as_of is 2026-12-10 and source_profile is v42-authoritative-core.
- Pinned geoip_RU.dat SHA-256: 4bdcff183610795e0399238bf6412db1dc520fa3c1b21e30eee8c1a9f2aa9e22 (179679 bytes), from geoip_RU_v41_release_manifest.json at the release SHA.
- Only diagnostic code, tests and audit documentation are changed. No production registry, workflow, builder or client artifact is changed. Expected production coverage delta: exactly zero; actual DAT/SRS/MRS parity still requires replay. HOLD logic and client filenames are unchanged by scope.

GitHub evidence: [main commit](https://github.com/SpeedeMiner/Geoip-ru-server/commit/9b5cabb08a437fe19655b6dbdd9cd4d03691d276), [release commit](https://github.com/SpeedeMiner/Geoip-ru-server/commit/f312207b18909b7de300fb54932c6278b71be80b), [snapshot](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48506923416.1), [release manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/f312207b18909b7de300fb54932c6278b71be80b/geoip_RU_v41_release_manifest.json).

## F-004 — scheduled build lag

Confirmed against live main and the cron in every sampled run's head SHA (12 distinct commits): 45 3 * * * (03:45 UTC). API: GET /repos/SpeedeMiner/Geoip-ru-server/actions/runs?event=schedule&per_page=100; total_count=35, all returned on the first page. Workflow ID 415899074, .github/workflows/geoip-v41.yml. Filter this workflow only; older v37/pure-RU workflows and daily maintenance/health are not comparable. All 26 sampled runs were attempt 1; created_at and run_started_at match. The available comparable series spans 2026-11-13 to 2026-12-09 (27 UTC dates); it cannot support a 30–90-day same-workflow series because the workflow was created 2026-11-12. No extrapolation to earlier workflows.

Use run_started_at minus the latest preceding scheduled 03:45 UTC boundary. Percentiles use nearest rank (sorted lag[ceil(p*n)-1]), seconds, without removing failures. This measures observed workflow start lag, not per-job runner wait, release publication time, or snapshot age. GitHub does not provide an original intended cron timestamp in these run responses; an event delayed across midnight is ambiguous.

| Statistic | Latest preceding cron (26) | Excluding ambiguous run (25) |
|---|---:|---:|
| p50 | 31865 s / 08:51:05 | 31865 s / 08:51:05 |
| p95 | 65599 s / 18:13:19 | 49058 s / 13:37:38 |
| max | 84204 s / 23:23:24 | 65599 s / 18:13:19 |
| min | 3872 s / 01:04:32 | 3872 s / 01:04:32 |

- 25 successes, 1 failure (run 46754709995 on 2026-12-01).
- Run 47025315325 started 2026-12-03 03:08:24 UTC, before that day's cron. Assigned to 2026-12-02 in the primary method, but this assignment is not proven. Under that method, 2026-12-03 has no matched run; under calendar-date matching 2026-12-02 has no observed start. Do not claim a confirmed dropped cron event.
- No scheduled run for December 10 was visible when sampled; that cycle was still open, not counted as a missing completed cycle. The latest snapshot publication is recorded separately above; a push build must not be mistaken for a scheduled start.
- Reproduce individual calculations using [wave0_schedule_lag.tsv](wave0_schedule_lag.tsv). The API response contains no source data; rows are run metadata only.

Conclusion: ordinary start lag is substantial. Health/freshness must distinguish scheduled-start lag, time since successful publish, and overdue completed cycles; this wave changes no monitor threshold or workflow.

## F-005 — actual due-job CLI

Historical TypeError is already fixed in v42_findings.run_due_findings_recheck (accepts hard_nets and coverage_sets). test_v42_findings_p1 already has a direct positive handler test. The real daily workflow calls v42_asn_audit.py --due-recheck, not the narrower v42_findings.py CLI. The added test invokes v42_asn_audit.main with temporary DAT, exact and union hard files, actual state persistence, actual coverage and exclusion readers, a fixed clock and mocked registry/network boundary.

Cases: due IPv4 hard exclusion absent in RU -> EXPECTED; due IPv6 hard exclusion leaked into RU -> POLICY_VIOLATION and PENDING_PR; exactly due timestamp is selected; future timestamp and max-items boundary remain untouched. Assert the real CLI summary, attempt counts, no last_error, and persisted state. No production fix is needed.

## F-022 — materialized source LOO

Existing audit_v42_core_and_loo.py is a pinned exploratory model with its own scenario assembly; overlapping new_after_policy counters do not measure exact marginal DIRECT. The new diagnostic calls the actual build_v42_policy.main -> v42_legacy_compat -> build_v41_overlay.main and captures its observer P01/P08/P09/P10/P11/P12. It deliberately does not duplicate routing precedence. The full run must reproduce the pinned DAT SHA-256 and pass mandatory/guard invariants; scenarios stop at the real final-policy observer, before post-policy publication-oriented reporting.

Each scenario starts in a fresh temporary copy of the same prepared replay workspace and restores module hooks, environment, argv and working directory. Originals are read-only; no production workflow, Git, network or publish call is made by this tool. Run in an offline namespace as recommended below. Source neutralization uses scoped loader wrappers: independent regional/core/cloud/static decisions, reviewed admission inputs, advisory material, mandatory/external exclusion provenance, geographic masks, global and unobserved IPv6 guards. Exact hard rows retain other source tags when one tag is omitted. Full and active masks are both checked; gains overlapping full mandatory or PRIVATE masks are unsafe counterfactuals, not proposed changes.

Output is compact JSON with sorted source IDs, separate IPv4/IPv6 counts for loss, gain, intersection (minimal CIDRs, merged exact interval count, exact address count as a decimal string), PRIVATE and mask deltas, active and baseline-mask intersections, file sizes, elapsed seconds and Python tracemalloc peak bytes. No raw IP list is emitted. Memory excludes native allocation/RSS and subprocesses; time/peak includes scratch copy and audit instrumentation, not a prediction of network savings. Advisory candidate yield is separately measured over normalized admitted-category candidates, excluding existing RU and other normalized advisory candidates.

Important limits:
- This is LOO at validated materialized-input boundaries, **not complete raw-source re-extraction**. ipverse, RIS, individual RIR files, the individual IANA/PRIVATE components, raw resolver candidates and historical advisory components shared by preprocessing are explicitly marked not_isolated; retired sources are marked retired. Do not interpret these as zero delta. The raw source isolation gate remains open for later work. RIR-decision omission keeps RIR guard evidence; guard-layer omission is not raw-feed omission.
- Full run executes normal production builder with Python BGP reference engine and validates pinned DAT digest. Counterfactuals intentionally stop at P12 because publication assertions may prohibit an intentionally removed protected route. Failures before P12 (e.g. retention gate) are reported as error, never zero. The output checks exact active and fixed masks; it is not a release authorization or proof of safe pruning.
- Missing files and guard skip status are visible; all sources sharing a file have non-additive byte counts. Raw input integrity and cross-format parity require the pinned offline replay first.
- No actual production LOO or offline replay was performed in the API-only session. No production delta values are claimed. Local synthetic tests and CI results must be verified before merge; further raw-feed isolation and pinned measurement remain required before source pruning (Waves 1/3).

## Local execution (Linux/bash or WSL)

Use the Wave 0 branch checkout with the pinned baseline commit available in local Git and the pinned toolchain from the baseline workflow. Download the versioned snapshot assets (not rolling aliases) into INPUTS, set SOURCE_REPO to the local repository, WORK to a new absolute workspace outside inputs/source, and OFFLINE_TOOLS to the absolute directory containing verified pinned Go builder, sing-box and mihomo. Set REPLAY_ENV to an absolute scratch filename outside WORK. All commands below are local; do not invoke a GitHub workflow.

Obtain manifest from pinned release Git object (not from untrusted download), restore inputs, and verify/extract RIS:

~~~bash
git show f312207b18909b7de300fb54932c6278b71be80b:geoip_RU_v41_release_manifest.json > "$MANIFEST" && MANIFEST_SHA256="$(sha256sum "$MANIFEST" | cut -d' ' -f1)" && python3 .github/scripts/verify_v41_snapshot_replay.py --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" restore-inputs --inputs "$INPUTS" --source-repo "$SOURCE_REPO" --output "$WORK" && cp -a .github "$WORK/" && PYTHONPATH=.github/scripts python3 -c 'import sys; from pathlib import Path; from v41_riswhois import verify_bundle; p=Path(sys.argv[1]); verify_bundle(p/"v41-riswhois-inputs.tar.gz",p/"ris")' "$WORK"
~~~

Prepare the NUL-delimited replay environment using the existing workflow env (requires PyYAML, pinned toolchain checksums, no shell evaluation of values):

~~~bash
python3 -c 'import sys,yaml; from pathlib import Path; e=yaml.safe_load(Path(".github/workflows/geoip-v41.yml").read_text())["env"]; e.update(V42_PIPELINE_MODE="v42",V42_BGP_INDEX_ENGINE="python",RETENTION_TABLE=".github/data/v41-temporary-release-retention.tsv",OFFLINE_RIS=str(Path(sys.argv[1]).resolve()/"ris"),OFFLINE_TOOLS=str(Path(sys.argv[2]).resolve()),V41_REVIEW_AS_OF="2026-12-10",PATH="/usr/bin:/bin"); Path(sys.argv[3]).write_bytes(b"".join((k+"="+str(v)+"\0").encode() for k,v in sorted(e.items())))' "$WORK" "$OFFLINE_TOOLS" "$REPLAY_ENV"
~~~

Run the real offline replay under the original non-root user in an isolated network namespace and compare all client files:

~~~bash
(cd "$OFFLINE_TOOLS" && sha256sum -c SHA256SUMS) && parent_netns="$(readlink /proc/self/ns/net)" && uid="$(id -u)" && gid="$(id -g)" && (cd "$WORK" && sudo unshare --net -- setpriv --reuid="$uid" --regid="$gid" --init-groups --no-new-privs -- /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh "$REPLAY_ENV" "$uid" "$parent_netns") && python3 .github/scripts/verify_v41_snapshot_replay.py --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" compare-client --replay "$WORK"
~~~

Syntax and full unit regression:

~~~bash
python3 -m py_compile .github/scripts/audit_v42_source_loo.py .github/scripts/test_audit_v42_source_loo.py .github/scripts/test_v42_stage_b_findings.py && python3 -m unittest discover -s .github/scripts -p 'test_*.py'
~~~

LOO on the completed, verified workspace (all supported scenarios; run from the Wave 0 checkout, offline network namespace recommended):

~~~bash
sudo unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs -- python3 .github/scripts/audit_v42_source_loo.py --root "$WORK" --expected-dat-sha256 4bdcff183610795e0399238bf6412db1dc520fa3c1b21e30eee8c1a9f2aa9e22 --review-as-of 2026-12-10 > wave0-source-loo.json
~~~

PowerShell (offline replay itself requires Linux/WSL; use a prepared local WORK workspace and isolate network independently):

~~~powershell
python -m py_compile .github/scripts/audit_v42_source_loo.py .github/scripts/test_audit_v42_source_loo.py .github/scripts/test_v42_stage_b_findings.py; if ($LASTEXITCODE -eq 0) { python -m unittest discover -s .github/scripts -p 'test_*.py' }
python .github/scripts/audit_v42_source_loo.py --root "$WORK" --expected-dat-sha256 4bdcff183610795e0399238bf6412db1dc520fa3c1b21e30eee8c1a9f2aa9e22 --review-as-of 2026-12-10 | Set-Content -Encoding utf8 wave0-source-loo.json
~~~

The LOO exit code is nonzero for a failed scenario or active invariant violation. Intentionally unsafe omissions are quantified against fixed baseline masks, never applied. Inspect error/not_isolated/retired and guard status, loss/gain/PRIVATE parity; do not treat a zero exit as a pruning approval. Report artifacts are local and should contain only compact aggregates.

## Revert and acceptance

Before merging: inspect API compare, review passive PR CI, run pinned offline replay and the LOO command. F-004 measurements are API-derived; F-005 and F-022 code are added but local Python test execution/full replay was unavailable because the local environment could not resolve api.github.com. CI is the remaining automated execution environment; do not label its results PASS until observed. No raw-source or production-parity claim is made.

Rollback: close the unmerged PR; if subsequently merged by the maintainer, use git revert of the merge/squash commit via a new PR (for a merge commit use git revert -m 1). No manual release/cdn actions are needed. No production workflow was manually dispatched.
