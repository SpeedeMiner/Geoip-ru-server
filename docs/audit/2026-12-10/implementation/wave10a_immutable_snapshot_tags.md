# Wave 10A — F-003: immutable snapshot tags / mutable rolling release

## Pinned read-only evidence (2026-12-11)

- Base main: `c2137c663090cc2eb16bc8524b28c7f585410c19`; release: `a80826a6268aa5e70922baeb1ffabcfc6bb3fd41`; cdn: `38dfc6c69ebba85be72bab662a47099c57d18d90`.
- Control production snapshot: `geoip-v41-snapshot-48746017638.1`, manifest schema 3, Git manifest blob `0d1d6fad2315580d1d0af1130dcec302099f4eb8`, run `48746017638`, source `0b7a954c99f4ba1eca1a0332b638b877863a2342`. At the pinned release, RU summary: 14,589 CIDRs, 51,982,268 IPv4 addresses, 931592924575000302092059276214272 IPv6 addresses. This is a baseline summary, not an interval comparison.
- GET /rulesets?includes_parents=true returned []; GET /branches/main reported protected and required build, lint, evidence, publish-preflight. release and cdn reported protected=false. Full GET /branches/{branch}/protection returned 403; legacy /tags/protection and /immutable-releases were not exposed by the connector. This is not proof of the absence of other administrative policies.
- GET /releases/tags/geoip-v41-snapshot-48360861968.1 and /releases/tags/latest-geoip-client-v41: immutable=false, draft=false, target_commitish=main. target_commitish is not the actual tag target; use Git refs.
- GET /git/matching-refs/tags/geoip-v41-snapshot-: 107 refs; GET /git/matching-refs/tags/v41.: v41.3. GET /git/ref/tags/v41: 404. Actual rolling tag is latest-geoip-client-v41 (then SHA 4338b53b5de528519031c9eca213560f3e99151c). The rolling asset inventory is updated by the pinned softprops action; promote_v41_release.sh CAS-updates the release **branch**, not the rolling tag.
- F-003: server-side snapshot protection not present in the observed rulesets; script also allowed filling missing assets of an already published snapshot via the existing Wave 2 reconciler. Keep draft recovery, reject published incomplete/extra/mismatched assets. Preserve F-040, F-041 and F-047 generation/manifest/tree/manual-tag checks. Stage exports verified SNAPSHOT_SHA; release wrapper verifies that exact ref before writes and after reconciliation. Snapshot ref creation uses ordinary non-forced tag push, atomic with the absent-pending branch lease. No workflow changes. No changes to production coverage logic, clients, rolling URL or CDN.

## Owner-only ruleset specification (not applied by this PR)

Automatic publisher accepts positive decimal run ID (1–20 digits) and attempt (1–10 digits) with no leading zero, `geoip-v41-snapshot-RUN.ATTEMPT`. Manual publisher accepts `v41.N`, N=0 or 1–999999 with no leading zero, from workflow_dispatch (or the original pending transaction). Protect the entire reserved flat namespaces, including invalid names: GitHub fnmatch is a glob, not the publisher regex. Explicitly exclude both v41 and latest-geoip-client-v41; neither intersects either include prefix. Branch refs cannot match a tag-target ruleset. Do not add creation restriction, do not add bypass actors (including Actions/admins); creation must remain allowed. Restrict updates covers all movements, including fast-forward; non_fast_forward alone is insufficient.

Save this exact JSON as `snapshot-ruleset.json` (initially disabled):

```json
{
  "name": "Immutable GeoIP v41 snapshots",
  "target": "tag",
  "enforcement": "disabled",
  "bypass_actors": [],
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/geoip-v41-snapshot-*", "refs/tags/v41.*"],
      "exclude": ["refs/tags/v41", "refs/tags/latest-geoip-client-v41"]
    }
  },
  "rules": [{"type": "update"}, {"type": "deletion"}]
}
```

Keep current main branch protection. Do not add update/deletion/creation restrictions to release, cdn or v41-publication-pending: release uses a direct-child CAS, CDN is updated independently, pending is created and removed by CAS. Any separate branch policy is a different change and must preserve those operations. Do not enable repository-wide immutable releases: the rolling release needs replaceable assets. Tag rulesets protect refs, not Release API assets or notes. Even GitHub immutable releases allow editing release notes/title. The production shell entrypoint prevents its own mutation of a published snapshot and verifies existing digests. Do not invoke the internal `v41_publication_generation.py reconcile-snapshot` CLI directly: the immutable boundary is enforced by `publish_v41_snapshot_release.sh` because the helper is outside this wave’s authorized scope. Repository code search found no other caller. A separate privileged actor could still modify release assets or race the read/write boundary. This is a documented residual server-side asset risk; never trust rollback by tag alone, verify pinned SHA and manifest/checksums. No claim of immutable=true or absolute protection of assets.

References: [REST rulesets](https://docs.github.com/en/rest/repos/rules), [fnmatch targeting](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository), [update/deletion rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets), [release editing](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository).

## Owner verification before enabling

Use a **disposable separate repository** with two distinct commits, no other rules, and a test actor with contents write permission and no bypass. Never run the following ref writes against production. Use the same ruleset JSON there, activating it before the tests. Owner uses administration-write credentials for ruleset setup; use a non-bypass contents-write actor for ref tests (also test a workflow GITHUB_TOKEN with contents: write in the disposable repo if available).

```bash
set -euo pipefail
PROD=SpeedeMiner/Geoip-ru-server
: "${TEST_REPO:?set owner/disposable-repo}"
: "${OLD:?first test commit SHA}"
: "${NEW:?distinct second test commit SHA}"
[[ "$TEST_REPO" != "$PROD" && "$OLD" != "$NEW" ]]
jq '.enforcement="active"' snapshot-ruleset.json | gh api --method POST "repos/$TEST_REPO/rulesets" --input -
# All creates allowed, both actual and hypothetical rolling refs included.
for tag in geoip-v41-snapshot-123.1 v41.3 v41 latest-geoip-client-v41; do
  gh api --method POST "repos/$TEST_REPO/git/refs" -f ref="refs/tags/$tag" -f sha="$OLD"
done
for tag in v41 latest-geoip-client-v41; do
  gh api --method PATCH "repos/$TEST_REPO/git/refs/tags/$tag" -f sha="$NEW" -F force=true
  [[ "$(gh api "repos/$TEST_REPO/git/ref/tags/$tag" --jq .object.sha)" == "$NEW" ]]
done
for tag in geoip-v41-snapshot-123.1 v41.3; do
  if gh api --method PATCH "repos/$TEST_REPO/git/refs/tags/$tag" -f sha="$NEW" -F force=true; then
    echo "FAIL: snapshot moved"; exit 1
  fi
  if gh api --method DELETE "repos/$TEST_REPO/git/refs/tags/$tag"; then
    echo "FAIL: snapshot deleted"; exit 1
  fi
  [[ "$(gh api "repos/$TEST_REPO/git/ref/tags/$tag" --jq .object.sha)" == "$OLD" ]]
done
```

Require rule-specific rejection (GH013 or GitHub API ruleset violation, not auth/404/network), and confirm rolling ref updates and asset replacement succeed in the disposable repo (create a test rolling release, upload a tiny fixture then upload changed bytes using --clobber, download/compare). Also verify fresh snapshot creation and an actual non-forced atomic snapshot/pending push, release direct-child CAS, pending CAS deletion, CDN update on test refs; do not run a production workflow manually. A successful pattern test is not a server test.

After PR merge and disposable tests, owner first re-reads rulesets/branch protection and immutable-releases setting; save the current configuration. Create disabled ruleset, inspect returned object, then activate only this ruleset:

```bash
PROD=SpeedeMiner/Geoip-ru-server
gh api "repos/$PROD/rulesets?includes_parents=true"
gh api "repos/$PROD/immutable-releases" # requires appropriate owner permission
ID=$(gh api --method POST "repos/$PROD/rulesets" --input snapshot-ruleset.json --jq .id)
gh api "repos/$PROD/rulesets/$ID"
jq '.enforcement="active"' snapshot-ruleset.json | gh api --method PUT "repos/$PROD/rulesets/$ID" --input -
gh api "repos/$PROD/rulesets/$ID"
```

Do not probe negative updates/deletions against real production tags: unexpected success would damage history. Observe the next normal scheduled generation, exact refs/manifest, rolling readback and CDN verification; if GH013 or publication failure occurs, stop, inspect Rule Insights and preserve the pending generation. Owner can disable only this ruleset quickly, preserving the configuration:

```bash
jq '.enforcement="disabled"' snapshot-ruleset.json | gh api --method PUT "repos/$PROD/rulesets/$ID" --input -
gh api "repos/$PROD/rulesets/$ID"
```

Rollback code via git revert of the merged PR commit in a new PR, never by moving any published snapshot or touching release/cdn manually. Resume original pending generation through normal supported process; never overwrite a broken snapshot.

## Acceptance

Offline regression: `python3 -m unittest discover -s .github/scripts -p 'test_v41_publication_workflow.py' -v`; full suite `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`; `bash -n .github/scripts/publish_v41_git_refs.sh && bash -n .github/scripts/publish_v41_snapshot_release.sh`; `shellcheck .github/scripts/publish_v41_git_refs.sh .github/scripts/publish_v41_snapshot_release.sh`; `python3 -m py_compile .github/scripts/test_v41_publication_workflow.py`. PR CI and independent production interval/delta comparison still required. Server settings untouched, disposable server tests not executed by this PR. F-003 script guard implemented, tag enforcement pending owner activation, asset risk explicitly remains. Expected coverage delta zero by scope, not measured.
