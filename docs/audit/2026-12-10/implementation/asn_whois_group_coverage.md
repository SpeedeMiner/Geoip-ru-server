# ASN discovery: WHOIS coverage within a corporate group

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
