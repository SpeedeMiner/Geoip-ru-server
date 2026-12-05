"""Address-space primitives for corporate priority policy.

These pure functions do not alter publication. Callers must bind the source
registries to the snapshot and enforce the returned masks independently.
"""
from __future__ import annotations
import build_v41_overlay as builder


def compute_masks(core, byoip, private, mandatory, external, geography):
    """Protect corporate addresses from external/geographic masks.

PRIVATE and mandatory (Telegram and reviewed exact exclusions) remain
higher-priority. Conflicts are reported even where a mandatory mask wins.
"""
    corporate = set(core) | set(byoip)
    external_effective = builder.subtract_networks(external, corporate)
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
        conflicts[f'ipv{family}'] = record
    return {'corporate': corporate, 'external_effective': external_effective,
            'geography_effective': geographic_effective, 'mandatory': set(mandatory),
            'private': set(private), 'conflicts': conflicts}


def apply_to_direct(preblock, masks):
    return set(builder.collapse(builder.subtract_networks(
        set(preblock) | masks['corporate'], masks['private'], masks['mandatory'],
        masks['external_effective'], masks['geography_effective'])))
