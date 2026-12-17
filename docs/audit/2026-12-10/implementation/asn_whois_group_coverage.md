# ASN discovery: WHOIS coverage within a corporate group

The experiments and measured figures below describe the original contribution in PR #169 by @gritsakdj-art. The final section describes the follow-up algorithm; the historical figures are not results for the follow-up.

**Offline reproduction, not a production coverage estimate.** On [922b0c7](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/scripts/v42_asn_audit.py#L465-L498), the fallback rotates groups, but selects the lowest ASN in each group on every visit. If another member has a distinct RIPE organisation, candidates reachable only through that organisation are invisible to this path. [The fallback](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/scripts/v42_asn_audit.py#L627-L638) runs when no inline handles are found.

## Reproduce from the repository root

Only the group label of AS65002 changes. The higher ASN is inserted first to rule out input order. Both cases have six invocations, one group lookup per invocation, fixed successful responses and fresh, separate state directories. State persists between invocations within each case. `max_research=0` isolates discovery: inspect the durable queue, not the researched candidate count.

```bash
PYTHONPATH=.github/scripts python3 -B - <<'PY'
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
from v42_asn_audit import BoundedHttpClient, discover_candidate_asns

org = {'AS65001': 'ORG-A1-RIPE', 'AS65002': 'ORG-B2-RIPE'}
related = {'ORG-A1-RIPE': 'AS65201', 'ORG-B2-RIPE': 'AS65202'}

for second_group in ('A', 'B'):
    registry = {
        65002: {'group': second_group, 'entity': 'Beta', 'evidence': ''},
        65001: {'group': 'A', 'entity': 'Alpha', 'evidence': ''},
    }
    visits = []

    def fetch(url, timeout):
        request = urlsplit(url)
        query = parse_qs(request.query)
        if request.path.endswith('/whois/data.json'):
            seed = query['resource'][0]
            visits.append(seed)
            data = {'data': {'records': [[{'key': 'org', 'value': org[seed]}]]}}
        elif request.path == '/search.json':
            candidate = related[query['query-string'][0]]
            key = {'attribute': [{'value': candidate}]}
            data = {'objects': {'object': [{'primary-key': key}]}}
        else:
            raise AssertionError(request.path)
        return json.dumps(data).encode()

    client = BoundedHttpClient(fetcher=fetch, min_interval=0, max_retries=0)
    with TemporaryDirectory() as tmp:
        state = Path(tmp) / 'research.json'
        for _ in range(6):
            report = discover_candidate_asns(
                company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                client=client, research_state_path=state, max_queries=2, max_research=0,
            )
            assert report['status'] == 'PASS' and report['queried_handles'] == 1, report
        queued = sorted(json.loads(state.read_text())['candidates'])
        print(second_group, visits, queued)
        if second_group == 'B':
            assert queued == ['65201', '65202'], 'control failed'
PY
```

## Observed at the pinned revision

| Group of AS65002 | WHOIS seeds over six runs | Unique queued candidates |
| --- | --- | --- |
| A (same) | AS65001 × 6 | AS65201 |
| B (separate) | AS65001, AS65002 alternating × 3 | AS65201, AS65202 |

`PASS` here describes successful queries, not exhaustive discovery. Increasing the number of group rotations cannot change a fixed representative. This does **not** show missing production routes, missing monitoring of registered ASNs, or failure of other discovery paths.

A regression criterion for a future change: visit both members in a bounded number of group visits without raising the per-run query limit, retain the separate-group control, and keep candidate discovery independent of admission. Check persistence across restarts and registry membership changes before adopting a rotation strategy.

## After rotating the representative on each complete group sweep

The same command now alternates AS65001 and AS65002 in both cases. Both queue AS65201 and AS65202, with six WHOIS and six inverse lookups per case. The change reuses `discovery_cursor_meta.cycle_generation` and accounts for a wrap inside a slice. Old cursors without generation start at sweep zero. Interrupted inverse lookups do not advance the WHOIS sweep.

With a stable roster of G groups and an unchanged budget of B groups per invocation, a group of N members needs at most N complete sweeps to select each member. Registry edits can shift positions; coverage bounds apply again once the roster stabilizes. Selection does not guarantee a successful response, a distinct handle, or admission. Existing inverse lookup limits still apply.

Offline scaling check: use the [275-entry registry](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/data/geoip_RU_company_asns.tsv) with a mock returning empty WHOIS records, `max_queries=20`, `max_research=0`, and persistent local state. Over 220 calls (157 groups, largest group 14), all 275 ASNs were selected at least once at 10 WHOIS lookups per call. This measures seed rotation only, not live discovery recall or elapsed time.

## Separate bottleneck: inverse lookup budget (offline stress case)

Selecting a seed does not guarantee that its ORG is queried. The [fallback at 922b0c7](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/scripts/v42_asn_audit.py#L633-L638) sorts handles and takes the first `max_queries`. The group cursor does not track the remaining handles. This also applies after representative rotation. To isolate this effect, use ten single-member groups, one distinct candidate per ORG, and empty MNT results. Vary only the number of distinct maintainers per seed. No live requests or admissions.

```bash
PYTHONPATH=.github/scripts python3 -B - <<'PY'
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
from v42_asn_audit import BoundedHttpClient, discover_candidate_asns

registry = {65000+i: {'group': str(i), 'entity': 'Fixture', 'evidence': ''} for i in range(10)}
for maintainers in ('A', 'AB'):
    def fetch(url, timeout):
        query = parse_qs(urlsplit(url).query)
        if 'resource' in query:
            i = int(query['resource'][0][2:]) - 65000
            records = [{'key': 'org', 'value': f'ORG-X{i}-RIPE'}]
            records.extend({'key': 'mnt-by', 'value': f'{m}{i}-MNT'} for m in maintainers)
            return json.dumps({'data': {'records': [records]}}).encode()
        handle = query['query-string'][0]
        queried.add(handle)
        objects = []
        if handle.startswith('ORG-X'):
            objects.append({'primary-key': {'attribute': [{'value': 'AS6520' + handle[5]}]}})
        return json.dumps({'objects': {'object': objects}}).encode()

    with TemporaryDirectory() as tmp:
        queried = set()
        state = Path(tmp) / 'state.json'
        for _ in range(6):
            report = discover_candidate_asns(
                company_registry=registry, overlay_registry={}, global_guard_asns=frozenset(),
                client=BoundedHttpClient(fetcher=fetch, max_retries=0, min_interval=0),
                research_state_path=state, max_queries=20, max_research=0,
            )
            assert report['queried_handles'] == 20
        print(maintainers, report['status'], sum(h.startswith('ORG-') for h in queried),
              len(json.loads(state.read_text())['candidates']))
PY
```

Observed on `a248f9a`: one maintainer → `PASS`, 10 ORGs, 10 queued candidates; two maintainers → `PASS`, 0 ORGs, 0 queued candidates. In the latter case the 20 MNT identifiers always sort before the 10 ORGs. No request fails, so retries do not capture the omitted work. This is not loss of previously queued candidates. A future fix should give **both** types eventual service, not just reverse the sort order.

With the 275-entry roster above and two synthetic A/B maintainers plus one synthetic ORG per ASN, each keyed by ASN, the first visits to all groups and all seed ASNs completed on calls 16 and 216 respectively. After 220 calls only 550/825 unique handles had received inverse lookups (0/275 ORGs). These are adversarial mock responses, not a measured rate of missing production data.

## After persisting inverse lookup overflow

With a persistent `research_state_path`, retain unattempted WHOIS-derived handles as versioned `deferred` entries. Reserve up to half the inverse slots for previously unseen handles, then consume pending work oldest first, then fill unused slots. Failed attempts rejoin behind untried handles of the same age. A one-slot budget gives pending work priority. A shared handle is queried once per invocation. `deferred_handles` tracks unattempted backlog separately from candidate count and source failures. Without persisted state the backlog cannot survive a restart.

Both small cases above now queue 10/10 candidates. Over 220 calls with the same synthetic 275-ASN fixture, 20 distinct inverse lookups per call reached all 825 identifiers by call 216, including all 275 ORGs. There were still 404 deferred repeat lookups after call 220. First coverage is not freshness: sustained arrivals above the budget do not guarantee bounded delay. This test measures logical lookups, not HTTP retries, newly discovered production ASNs, or the cost of downstream research.

## Queue latency under sustained load (baseline `f6a0834`)

Use the same 275-ASN registry and persistent state. On each selected ASN `a`, return `A{a}-MNT`, `B{a}-MNT` and `ORG-X{a}-RIPE`; all inverse lookups succeed with no candidates. For churn use `{a}-{call_number}` in place of `{a}` and a fresh state. Start a timer in units of discovery calls when a handle first enters the pending set; a duplicate does not reset it. Stop on inverse lookup, including same-call hits (delay 0); a later observation restarts the timer. Use nearest-rank p95 of serviced items, excluding unfinished work. Assert 20 distinct inverse requests per call.

| Fixture | Calls | Unique queried | Pending at end | Peak pending | p95 / max delay | Oldest pending age |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Fixed | 220 | 825 | 404 | 438 | 22 / 23 | 17 |
| Fixed | 440 | 825 | 326 | 447 | 22 / 23 | 21 |
| Churn | 60 | 1,200 | 600 | 600 | 27 / 30 | 29 |

The fixed run reached all 825 identifiers by call 216. The churn run added 30 unique identifiers per call while serving 20: the old implementation retained even identifiers replaced in subsequent WHOIS results. FIFO alone cannot guarantee freshness. This is not a live observation or a bound on delays. Distinguish retired identifiers from successful lookups; never treat a failed WHOIS fetch as proof of withdrawal.

## Registry changes and replacement observations

Pending WHOIS lookups now carry `whois_seeds` (ASN string → corporate group). Remove the individual binding if its seed leaves the registry, changes group, or a new WHOIS result for that seed contains usable identifiers but no longer lists this one. A timeout or empty response alone is not a replacement. Shared handles remain eligible through their surviving seeds. In inline mode only explicitly listed handles remain eligible. Legacy pending entries without a seed binding require fresh confirmation before use. Versioned `superseded` markers distinguish retirement from successful lookup and prevent older snapshots from restoring obsolete work. This does not reclassify previously researched candidates.

Repeating the 60-call churn fixture: 1,800 arrivals = 1,200 queried + 289 superseded + 311 pending (peak 316). Completed p95 / max delay: 16 / 16 calls; oldest pending: 15. On the fixed 440-call fixture all counts and delays above were unchanged. The pending queue and historical state size are distinct: markers remain in history. No hard wall-clock expiry or bound on state growth is implied.

### Upgrading queued retries

When an older WHOIS retry only names groups, `whois_unchecked` tracks which original members have not yet returned usable identifiers. This is **not** a source binding. A timeout, empty response or unrelated group visit does not consume a retry or authorize an inverse lookup. `awaiting_whois_confirmation` counts waiting handles. A fresh observation can confirm a handle; otherwise it retires once every relevant member has been checked or has left the group. If a source stays unavailable, confirmation can remain pending indefinitely. No additional requests are scheduled for migration.

## Follow-up: full ASN sweep and mixed registries

The revised rotation interleaves members across groups and visits each eligible ASN once per sweep. At 275 seeds and 10 WHOIS queries per call, a stable roster needs at most 28 completed discovery calls to select every ASN, compared with the original 216-call synthetic result. This is a scheduling bound, not a measured live recall or latency. It assumes completed slices, stable registry and nonzero budget. Legacy group cursors restart at the first seed; later registry edits resume at a surviving anchor where possible. Inline evidence suppresses WHOIS only for that ASN, not for other groups. Pending lookups retain surviving ASN/group bindings; adding an inline handle elsewhere cannot retire unrelated WHOIS work. The report exposes pending/retry counts, history size and oldest pending timestamp. There is still no guaranteed queue latency under overload. Admission policy is unchanged; no production gain is asserted.
