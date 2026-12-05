#!/usr/bin/env python3
"""Daily advisory RIPEstat comparison for curated corporate origins.

Network failures are unknown, never evidence that a route is absent. This
script never admits or withdraws routes. The JSON retains normalized RIS
observations and the exact ipverse archive digest for later investigation.
"""
import argparse
import concurrent.futures
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

from check_v41_bgp_observations import compare, get_ris, read_ipverse, window_status


def core_asns(path):
    with path.open(encoding='utf-8', newline='') as stream:
        rows = csv.DictReader(stream, delimiter='\t')
        if not {'ASN', 'EXCEPTION_CLASS'} <= set(rows.fieldnames or []):
            raise ValueError('invalid corporate ASN policy header')
        result = []
        for row in rows:
            if row['EXCEPTION_CLASS'] == 'CORE_CORPORATE':
                text = row['ASN']
                if not text.startswith('AS') or not text[2:].isdigit():
                    raise ValueError('invalid core ASN')
                result.append(int(text[2:]))
    if not result or len(set(result)) != len(result):
        raise ValueError('empty or duplicate core ASN selection')
    return sorted(result)


def crosscheck(asn, observed, start, end):
    try:
        ris, metadata = get_ris(asn, start, end)
        normalized = {f'ipv{family}': sorted(str(n) for n in ris[family]) for family in (4, 6)}
        record = {'status': window_status(metadata, start, end), 'ris_window': metadata,
                  'ris_prefixes': normalized}
        if asn not in observed:
            record.update(status='unknown', reason='ASN absent from ipverse snapshot')
        else:
            record.update(compare(observed[asn], ris))
        return record
    except Exception as exc:
        return {'status': 'unknown', 'reason_type': type(exc).__name__, 'reason': str(exc)}


def run(policy, archive, output, summary):
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(hours=24)
    asns = core_asns(policy)
    observed = read_ipverse(archive, set(asns))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {asn: pool.submit(crosscheck, asn, observed, start, end) for asn in asns}
        results = {f'AS{asn}': futures[asn].result() for asn in asns}
    digest = hashlib.sha256()
    with archive.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    document = {'generated_at': end.isoformat(), 'query_start': start.isoformat(),
                'query_end': end.isoformat(), 'ipverse_sha256': digest.hexdigest(),
                'policy_sha256': hashlib.sha256(policy.read_bytes()).hexdigest(),
                'min_peers_seeing': 1, 'asns': results}
    output.write_text(json.dumps(document, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    unknown = [asn for asn, row in results.items() if row['status'] != 'ok']
    differences = [asn for asn, row in results.items() if any(
        int(row.get(f'ipv{family}', {}).get('ris_only_addresses', 0)) for family in (4, 6))]
    text = ('## Corporate RIPE RIS (advisory)\n\n'
            f'Checked: {len(asns)}; unknown or partial: {len(unknown)}; '
            f'RIS-only candidates: {len(differences)} ASNs. No routing changes.\n\n'
            f'Unknown/partial: {", ".join(unknown) or "none"}\n\n'
            f'RIS-only candidates: {", ".join(differences) or "none"}\n')
    if summary:
        with summary.open('a', encoding='utf-8') as stream:
            stream.write(text)
    print(text)
    if unknown:
        print('::warning::Corporate RIPE RIS has unknown or partial observations')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--summary', type=Path)
    args = parser.parse_args()
    run(args.policy, args.archive, args.output, args.summary)


if __name__ == '__main__':
    main()
