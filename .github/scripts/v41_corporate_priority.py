"""Address-space primitives for corporate priority policy.

These pure functions do not alter publication. Callers must bind the source
registries to the snapshot and enforce the returned masks independently.
"""
from __future__ import annotations
import ipaddress
import re
from pathlib import Path
from build_company_asn_prefix_classes_v41 import read_company_registry, read_policy
import build_v41_overlay as builder

MANDATORY_TAGS = {"reviewed-rkn-ip-record", "runetfreedom-static-telegram"}

def read_mandatory(path, telegram):
    result = set(telegram)
    for n, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        prefix, sep, provenance = line.partition("#")
        if not sep or not provenance.strip().startswith("sources="):
            raise ValueError(f"hard input row {n}: missing source provenance")
        tags = set(provenance.strip()[len("sources="):].split(","))
        if not tags or not tags <= {"reviewed-rkn-ip-record", "runetfreedom-static-telegram", "antifilter-subnet.lst"}:
            raise ValueError(f"hard input row {n}: invalid source provenance")
        if tags & MANDATORY_TAGS:
            result.add(ipaddress.ip_network(prefix.strip(), strict=True))
    return result



def local_cloud_prefixes(origins):
    root = Path(__file__).resolve().parent.parent / "data"
    registry = read_company_registry(root / "geoip_RU_company_asns.tsv")
    policy = read_policy(root / "geoip_RU_company_asn_policy.tsv", registry)
    selected = {asn for asn, row in policy.items() if row["class"] == "SHARED_INFRA" and "LOCAL_CLOUD" in row["note"].split("; ")}
    if not selected:
        raise ValueError("no LOCAL_CLOUD entries in policy")
    result = set()
    for line in origins.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        prefix, sep, provenance = line.partition("#")
        if not sep:
            raise ValueError("selected-origin record missing ASN provenance")
        asns = {int(x) for x in re.findall(r"\bAS(\d+)\b", provenance)}
        if not asns:
            raise ValueError("selected-origin record missing ASN")
        if asns & selected:
            result.add(ipaddress.ip_network(prefix.strip(), strict=True))
    return result

def compute_masks(core, byoip, private, mandatory, external, geography, local_cloud=()):
    """Protect corporate addresses from external/geographic masks.

PRIVATE and mandatory (Telegram and reviewed exact exclusions) remain
higher-priority. Conflicts are reported even where a mandatory mask wins.
"""
    corporate = set(core) | set(byoip)
    external_effective = builder.subtract_networks(external, corporate | set(local_cloud))
    geographic_effective = builder.subtract_networks(geography, corporate)
    conflicts = {}
    for family in (4, 6):
        company = builder.intervals(corporate, family)
        record = {}
        for label, source in (('private', private), ('mandatory', mandatory),
                              ('external', external), ('geography', geography)):
            intersections = builder.intersect(company, builder.intervals(source, family))
            record[label] = {'addresses': str(builder.interval_size(intersections)),
                             'cidrs': sorted(str(n) for n in builder.networks_from_intervals(intersections, family))}
        local = builder.intersect(builder.intervals(local_cloud, family), builder.intervals(external, family))
        record["local_cloud_external"] = {"addresses": str(builder.interval_size(local)),
                                          "cidrs": sorted(str(n) for n in builder.networks_from_intervals(local, family))}
        conflicts[f'ipv{family}'] = record
    return {'corporate': corporate, 'external_effective': external_effective,
            'geography_effective': geographic_effective, 'mandatory': set(mandatory),
            'private': set(private), 'conflicts': conflicts}


def apply_to_direct(preblock, masks):
    return set(builder.collapse(builder.subtract_networks(
        set(preblock) | masks['corporate'], masks['private'], masks['mandatory'],
        masks['external_effective'], masks['geography_effective'])))
