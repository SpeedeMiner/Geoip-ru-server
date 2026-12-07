"""Reconstruct v37 in memory. No intermediate protobuf file is required."""
import itertools
import os

import build_v41_overlay as policy
from v42_geoip_admission import classify, read_prefixes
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


def reconstruct_policy_inputs(normalized, sidecars):
    """Pure transformation of materialized source/category sets and policy evidence."""
    single_pass = sidecars.get("single_pass", True)
    groups = {k: set() for k in ("trusted", "grimbird", "davoyan", "digne", "golukon")}
    geo = {}
    for (source, category), nets in normalized.items():
        role = classify(source, category, sidecars["advisory"], reduced=single_pass)
        if role in groups:
            groups[role].update(nets)
        if role in {"trusted", "grimbird", "davoyan"} or (
                single_pass and role == "advisory" and source in {"v2fly", "loyalsoldier", "loyalsoldier-by"}):
            filename = {"loyalsoldier": "loyalsoldier-ru.dat",
                        "loyalsoldier-by": "loyalsoldier-by.dat"}.get(source, source + "-geoip.dat")
            geo.setdefault(f"base-input:{filename}:{category.upper()}", set()).update(nets)
    if not geo and not single_pass:
        raise ValueError("missing geographic evidence")
    stages = reconstruct(groups, set(normalized["private", "PRIVATE"]), sidecars["asn"],
                         sidecars["rir"], sidecars["blocked"], advisory=sidecars["advisory"],
                         single_pass=single_pass)
    base = {"RU": stages["P06"], "PRIVATE": stages["P01"]}
    candidate = policy.subtract_networks(base["RU"] | sidecars["additions"],
                                         base["PRIVATE"], sidecars["exclusions"])
    return base, (geo if not single_pass else (geo or None)), candidate, stages


def load_inputs(directory, *, additions=frozenset(), exclusions=frozenset(), single_pass=True):
    from v42_geoip_admission import validate_masks
    reader = NormalizedInputs(directory)
    advisory = os.environ.get("V41_ADVISORY_DUPES", "1") == "1"
    sets = {("private", "PRIVATE"): reader.private()}
    for key, row in reader.index.items():
        role = classify(*key, advisory=advisory, reduced=single_pass)
        if role and role != "private":
            validate_masks(row)
            if role not in ("candidate", "advisory"):
                sets[key] = reader.load(*key)
    selected = os.environ["RU_PREFIX_INPUT"]
    if single_pass:
        from pathlib import Path
        from v42_shared_infra import read_inputs as read_origin_inputs
        asn = read_origin_inputs(Path(selected).parent, selected=selected)["admitted"]
    else:
        asn = read_prefixes(selected)
    return reconstruct_policy_inputs(sets, dict(
        asn=asn,
        rir=read_prefixes(os.environ["RIR_PREFIX_INPUT"]),
        blocked=read_prefixes(os.environ["BLOCKED_IP_INPUT"], blocked=True),
        advisory=advisory, single_pass=single_pass, additions=additions, exclusions=exclusions))


def contract(directory, base):
    from pathlib import Path
    import hashlib
    lines = (f"{label} {net}\n" for label in ("PRIVATE", "RU")
             for net in sorted(policy.collapse(base[label]), key=lambda n: (n.version, int(n.network_address), n.prefixlen)))
    return dict(pipeline_contract="v42-normalized-v1",
                normalized_manifest_sha256=hashlib.sha256((Path(directory) / "manifest.json").read_bytes()).hexdigest(),
                pre_overlay_sha256=hashlib.sha256("".join(lines).encode("ascii")).hexdigest())


def check_contract(manifest, expected):
    keys = {"pipeline_contract", "normalized_manifest_sha256", "pre_overlay_sha256", "base_v37_sha256"}
    if {k: manifest[k] for k in keys & manifest.keys()} != expected:
        raise ValueError("mixed or mismatched pipeline contract")
    nested = manifest["input_sha256"]
    if "base_v37_sha256" in expected:
        if nested.get("base_v37_geoip") != expected["base_v37_sha256"]:
            raise ValueError("legacy base binding mismatch")
    elif "base_v37_geoip" in nested:
        raise ValueError("unexpected legacy input")


def run(observe, *, single_pass=False):
    directory = os.environ.get("NORMALIZED_DIR", "normalized")
    base, geo, _, stages = load_inputs(directory, single_pass=single_pass)
    observe(stages)
    del stages
    return policy.main(virtual_base=base, observe=observe, normalized_geo=geo,
                       normalized_contract=contract(directory, base) if single_pass else None)
