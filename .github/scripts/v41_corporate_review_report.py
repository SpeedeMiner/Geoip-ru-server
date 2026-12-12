#!/usr/bin/env python3
"""Report dated review evidence and routing-table fragmentation; never alters routes."""
import argparse
import csv
from datetime import date, datetime, timezone
import ipaddress
import json
from pathlib import Path

import build_v41_overlay as b
from v41_static_overrides import read_overrides
from v41_reviewed_ipv6_admission import read_reviewed_ipv6_admission
from check_v41_bgp_observations import read_ipverse
from prepare_blocked_sources_v41 import read_feed, MIN_HOST_FEED_APPROVED
from v41_corporate_byoip import read_registry as read_byoip


def overlap(net, others):
    return b.interval_size(b.intersect(b.intervals([net], net.version), b.intervals(others, net.version)))


def coverage(net, others):
    return overlap(net, others) == net.num_addresses


def fragmentation(networks):
    result = {}
    for version in (4, 6):
        nets = [n for n in networks if n.version == version]
        small = sum(1 for n in nets if version == 4 and 24 <= n.prefixlen <= 32)
        result[f'ipv{version}'] = {'cidrs': len(nets)}
        if version == 4:
            result['ipv4'].update(prefixes_24_to_32=small,
                                   share_24_to_32=small / len(nets) if nets else 0.0)
    return result


def collect(overrides, retention, origins, rir, hard, ru, today, byoip=None):
    rows = {}
    for prefix, row in overrides.items():
        rows[prefix] = {'prefix': prefix, 'asn': row['asn'],
                        'sources': {'static': row['review_after']}}
    with retention.open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream, delimiter='\t')
        if reader.fieldnames != ['prefix', 'previous_release', 'review_on']:
            raise ValueError('unexpected retention schema')
        for row in reader:
            prefix = str(ipaddress.ip_network(row['prefix'], strict=True))
            date.fromisoformat(row['review_on'])
            rows.setdefault(prefix, {'prefix': prefix, 'asn': None, 'sources': {}})['sources']['retention'] = row['review_on']
    for net, evidence in (byoip or {}).items():
        prefix = str(net)
        row = rows.setdefault(prefix, {'prefix': prefix, 'asn': None, 'sources': {}})
        row['sources']['corporate_byoip'] = evidence['review_after']
        row['byoip_company'] = evidence['company']
    for row in rows.values():
        net = ipaddress.ip_network(row['prefix'], strict=True)
        days = min((date.fromisoformat(value) - today).days for value in row['sources'].values())
        row.update(days_to_review=days, due_status='due' if days <= 0 else ('soon' if days <= 7 else 'later'),
                   selected_origin_or_static_cover=coverage(net, origins),
                   rir_cover=coverage(net, rir), hard_overlap_addresses=overlap(net, hard),
                   final_ru_cover=coverage(net, ru))
    return list(rows.values())



def fresh_dns_feed(path, name, *, minimum=MIN_HOST_FEED_APPROVED):
    if path is None:
        return None
    try:
        values, lines, invalid = read_feed(path, name)
        networks = {ipaddress.ip_network(value, strict=True) for value in values}
        hosts = {net for net in networks if net.prefixlen == net.max_prefixlen}
        return hosts if len(hosts) >= minimum and invalid <= max(10, int(lines * 0.001)) else None
    except (OSError, ValueError):
        return None


def allow_negative(policy_path, expected_digest, feed):
    """Only the independently recorded strict-build digest authorizes absence."""
    from hashlib import sha256
    from validate_v41_source_health import IP
    if not policy_path or not expected_digest or not feed:
        return False
    try:
        raw = policy_path.read_bytes()
        if sha256(raw).hexdigest() != expected_digest:
            return False
        policy = json.loads(raw)
        report = policy["source_health"]
        item = report["advisory_baselines"][IP]
        return (report["contract"] == "F-043-v2" and report["publication_allowed"] is True
                and report["predecessor_release_sha"] == policy["predecessor_release_sha"]
                and report["integrity_status"] == report["routing_critical_status"] == "PASS"
                and report["advisory_status"] == "PASS" and report["degraded_sources"] == []
                and item["last_observed_sha256"] == item["last_healthy_sha256"] == sha256(feed.read_bytes()).hexdigest())
    except (ValueError, OSError, KeyError, TypeError):
        return False


def dns_conflict(net, feeds, negative_allowed=False):
    per_source = {name: ("unknown" if networks is None else ("active" if overlap(net, networks) else "inactive"))
                  for name, networks in feeds.items()}
    if not negative_allowed and per_source.get("ip.lst") == "inactive":
        per_source["ip.lst"] = "unknown"
    status = ("active" if "active" in per_source.values() else
              "unknown" if "unknown" in per_source.values() else "inactive")
    return status, per_source

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('overrides', 'retention', 'origins', 'rir', 'hard', 'core', 'geoip', 'geographic_ipv4', 'geographic_ipv6', 'output'):
        p.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    p.add_argument('--previous-geoip', type=Path)
    p.add_argument('--archive', type=Path)
    p.add_argument('--ip-list', type=Path)
    p.add_argument('--ipresolve', type=Path)
    p.add_argument('--policy-sha256')
    p.add_argument('--policy-manifest', type=Path)
    p.add_argument('--corporate-byoip', type=Path, default=Path(__file__).resolve().parent.parent / 'data/v41-reviewed-corporate-byoip.tsv')
    p.add_argument('--summary', type=Path)
    a = p.parse_args()
    current = b.parse_geoip_dat(a.geoip)['RU']
    origins = b.parse_cidr_file(a.origins)[0]
    regions, _ = b.parse_rir_tsv(a.rir)
    rir = b.union_networks(*regions.values())
    hard = b.parse_cidr_file(a.hard)[0]
    today = datetime.now(timezone.utc).date()
    rows = collect(read_overrides(a.overrides), a.retention, origins, rir, hard, current, today, read_byoip(a.corporate_byoip))
    if a.archive:
        wanted = {int(row["asn"][2:]) for row in rows if row["asn"]}
        observed = read_ipverse(a.archive, wanted)
        for row in rows:
            if row["asn"]:
                asn = int(row["asn"][2:])
                net = ipaddress.ip_network(row["prefix"])
                row["ipverse_exact_origin"] = ("observed" if asn in observed and coverage(net, observed[asn][net.version]) else "not_observed")
            else:
                row["ipverse_exact_origin"] = "unknown_no_asn"
            row["hard_conflict_status"] = "active" if row["hard_overlap_addresses"] else "inactive"
            row["policy_result"] = "fully_direct" if row["final_ru_cover"] else "not_fully_direct"
    negative = allow_negative(a.policy_manifest, a.policy_sha256, a.ip_list)
    dns_feeds = {"ip.lst": fresh_dns_feed(a.ip_list, "ip.lst"),
                 "ipresolve.lst": fresh_dns_feed(a.ipresolve, "ipresolve.lst")}
    for row in rows:
        net = ipaddress.ip_network(row["prefix"], strict=True)
        row["dns_conflict_status"], row["dns_conflict_sources"] = dns_conflict(net, dns_feeds, negative)
    core = b.parse_cidr_file(a.core, allow_hosts=False)[0]
    private = b.parse_geoip_dat(a.geoip)['PRIVATE']
    geo = set(b.parse_regional_admission_exclusions(a.geographic_ipv4)) | set(read_reviewed_ipv6_admission(a.geographic_ipv6))
    core_loss = {}
    for family in (4, 6):
        expected = b.subtract(b.intervals(core, family), b.intervals(private, family))
        lost = b.subtract(expected, b.intervals(current, family))
        core_iv = b.intervals(core, family)
        core_loss[f'ipv{family}'] = {'hard_overlap_addresses': str(b.interval_size(b.intersect(core_iv, b.intervals(hard, family)))),
            'geographic_overlap_addresses': str(b.interval_size(b.intersect(core_iv, b.intervals(geo, family)))),
            'missing_addresses': str(b.interval_size(lost)),
            'missing_cidrs': sorted(str(n) for n in b.networks_from_intervals(lost, family))}
    document = {'date_utc': today.isoformat(), 'review': rows, 'core_missing_from_ru': core_loss,
                'fragmentation': fragmentation(current),
                'notes': 'Origin coverage includes static pins and selected ASN union, not proof of current BGP or this exact ASN. RIR coverage is RU/BY/KZ inventory only.'}
    if a.policy_manifest:
        try:
            policy = json.loads(a.policy_manifest.read_bytes())
            document["corporate_priority_conflicts"] = policy["corporate_priority_conflicts"]
        except (ValueError, OSError, KeyError, TypeError):
            document["corporate_priority_conflicts"] = "unknown"
    if a.previous_geoip:
        document['previous_fragmentation'] = fragmentation(b.parse_geoip_dat(a.previous_geoip)['RU'])
        document['cidr_delta'] = {fam: document['fragmentation'][fam]['cidrs'] - document['previous_fragmentation'][fam]['cidrs'] for fam in ('ipv4', 'ipv6')}
    a.output.write_text(json.dumps(document, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    lines = ['## Dated route reviews and fragmentation', '',
             f"IPv4 CIDRs: {document['fragmentation']['ipv4']['cidrs']}; /24–/32: {document['fragmentation']['ipv4']['prefixes_24_to_32']} ({document['fragmentation']['ipv4']['share_24_to_32']:.2%}). IPv6 CIDRs: {document['fragmentation']['ipv6']['cidrs']}."]
    if 'cidr_delta' in document:
        before = document['previous_fragmentation']['ipv4']
        after = document['fragmentation']['ipv4']
        lines.append(f"CIDR delta vs previous release: IPv4={document['cidr_delta']['ipv4']:+}, IPv6={document['cidr_delta']['ipv6']:+}; /24–/32 share={before['share_24_to_32']:.2%} → {after['share_24_to_32']:.2%}.")
    else:
        lines.append('Previous verified release unavailable; fragmentation delta unknown.')
    lines.append(f"CORE address-space missing from RU after PRIVATE: IPv4={core_loss['ipv4']['missing_addresses']}, IPv6={core_loss['ipv6']['missing_addresses']}. See artifact for exact prefixes.")
    if 'corporate_priority_conflicts' in document:
        lines.append('### Corporate priority conflicts (mandatory exclusions retain priority)')
        for family, labels in document['corporate_priority_conflicts'].items():
            for label, result in labels.items():
                if int(result['addresses']):
                    cidrs = result['cidrs']
                    lines.append(f"- {family} {label}: {result['addresses']} addresses; CIDRs: {', '.join(cidrs[:100])}" + (f"; {len(cidrs)-100} more in manifest" if len(cidrs) > 100 else ''))
    for family, values in core_loss.items():
        lines.append(f"{family} CORE overlaps: hard={values['hard_overlap_addresses']}, geographic={values['geographic_overlap_addresses']} addresses.")
    for row in rows:
        if row['due_status'] != 'later':
            lines.append(f"- {row['prefix']}: {row['due_status']}; dates={row['sources']}; selected-origin coverage={row['selected_origin_or_static_cover']}; exact ASN BGP={row.get('ipverse_exact_origin', 'unknown')}; RIR coverage={row['rir_cover']}; DNS conflict={row.get('dns_conflict_status', 'unknown')} {row.get('dns_conflict_sources', {})}; hard conflict={row.get('hard_conflict_status', 'unknown')}; hard overlap addresses={row['hard_overlap_addresses']}; policy result={row.get('policy_result', 'unknown')}")
    lines.append('Selected-origin/static union and regional RIR coverage do not prove ownership or exact-origin attribution. No routes changed.')
    text = '\n'.join(lines) + '\n'
    print(text)
    if a.summary:
        with a.summary.open('a', encoding='utf-8') as stream:
            stream.write(text)


if __name__ == '__main__':
    main()
