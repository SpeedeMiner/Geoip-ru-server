"""Reconstruct v37 in memory. No intermediate protobuf file is required."""
import itertools
import os

import build_v41_overlay as policy
from v42_geoip_admission import admitted, classify, read_prefixes
from v42_normalized_inputs import NormalizedInputs


def overlap(left, right):
    result = set()
    for version in (4, 6):
        common = policy.intersect(policy.intervals(left, version), policy.intervals(right, version))
        result.update(policy.networks_from_intervals(common, version))
    return result


def quorum(groups, rir, advisory=True):
    votes = [groups["grimbird"], groups["davoyan"]]
    if not advisory:
        votes[0] = votes[0] | groups["digne"]
        votes.append(groups["golukon"])
    result = overlap(set.union(*votes), rir)
    for a, b in itertools.combinations(votes, 2):
        result.update(overlap(a, b))
    return result


def reconstruct(groups, private, asn, rir, blocked, *, advisory=True, single_pass=False):
    trusted = groups["trusted"]
    extra = policy.subtract_networks(quorum(groups, rir, advisory), trusted, asn, private)
    before = policy.subtract_networks(trusted | asn | extra, private)
    base = before if single_pass else policy.subtract_networks(before, blocked)
    return {"P01": private, "P02": trusted, "P03": extra, "P04": asn,
            "P05": before, "P06": base, "rir": rir, "legacy": blocked}


def run(observe, *, single_pass=False):
    reader = NormalizedInputs("normalized")
    advisory = os.environ["V41_ADVISORY_DUPES"] == "1"
    groups = admitted(reader, advisory)
    stages = reconstruct(groups, set(reader.private()),
                         read_prefixes(os.environ["RU_PREFIX_INPUT"]),
                         read_prefixes(os.environ["RIR_PREFIX_INPUT"]),
                         read_prefixes(os.environ["BLOCKED_IP_INPUT"], blocked=True),
                         advisory=advisory, single_pass=single_pass)
    observe(stages)
    base = {"RU": stages["P06"], "PRIVATE": stages["P01"]}
    geo = {}
    for source, category in reader.index:
        if classify(source, category, True) in {"trusted", "grimbird", "davoyan"}:
            filename = {"loyalsoldier": "loyalsoldier-ru.dat",
                        "loyalsoldier-by": "loyalsoldier-by.dat"}.get(source, source + "-geoip.dat")
            label = f"base-input:{filename}:{category.upper()}"
            geo.setdefault(label, set()).update(reader.load(source, category))
    if not geo:
        raise ValueError("missing geographic evidence")
    del stages, groups, reader
    return policy.main(virtual_base=base, observe=observe, normalized_geo=geo)
