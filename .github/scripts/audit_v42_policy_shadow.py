"""Materialized-boundary adapter for the read-only Source LOO diagnostic."""

from contextlib import ExitStack, contextmanager
import csv
from functools import wraps
import ipaddress
from pathlib import Path
from unittest.mock import patch

import build_v41_overlay as b
import v41_corporate_byoip as byoip
import v41_corporate_priority as priority
import v41_global_infrastructure_guard as global_guard
import v41_unobserved_ipv6_guard as ipv6_guard
import v42_hold as hold
import v42_service_overlay as service_overlay
import v42_shared_infra as origins


STAGES = frozenset({*(f"P{n:02d}" for n in range(1, 13)), "mandatory"})
MATERIALIZED = frozenset({
    "rir-decision", "regional-origin", "core-origin", "local-cloud", "static-origin",
    "reviewed-operator", "corporate-byoip", "verified-service-overlay", "reviewed-cdn",
    "retention", "private-normalized", "telegram", "reviewed-rkn", "antifilter-subnet",
    "regional-exclusions", "ipv6-exclusions", "reviewed-unreachable", "global-guard",
    "unobserved-ipv6-guard",
})


def write_sets(stream, sets, *, case=None):
    for key, networks in sorted(sets.items()):
        label = key if case is None else f"{case}\t{key}"
        for net in sorted(map(str, networks)) or ["-"]:
            stream.write(f"{label}\t{net}\n")


def tagged_blocks(exact):
    sources = {"reviewed-rkn-ip-record": "reviewed-rkn",
               "runetfreedom-static-telegram": "telegram", "antifilter-subnet.lst": "antifilter-subnet"}
    sets = {name: set() for name in sources.values()}
    for line in exact.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        prefix, sep, tags = line.partition("#")
        if not sep or not tags.strip().startswith("sources="):
            raise ValueError("missing hard-block provenance")
        net = ipaddress.ip_network(prefix.strip())
        for tag in tags.strip().removeprefix("sources=").split(","):
            sets[sources[tag]].add(net)
    return sets


@contextmanager
def capture_operands(output, exact, stages, state):
    """Capture verified baseline operands without supplying decisions to Python."""
    captured = {}
    origin_reads = []
    evidence_calls = []
    with ExitStack() as stack:
        def observe(module, name, record):
            original = getattr(module, name)

            @wraps(original)
            def hooked(*args, **kwargs):
                value = original(*args, **kwargs)
                record(value, *args, **kwargs)
                return value

            stack.enter_context(patch.object(module, name, hooked))

        def record_set(key, select):
            def record(value, *_args, **_kwargs):
                captured[key] = set(select(value))
            return record

        observe(origins, "read_inputs", lambda value, *a, **kw: origin_reads.append(value))
        observe(b, "parse_rir_tsv", record_set("regional-resources", lambda value: set().union(*value[0].values())))

        def core(value, path, *_args, **_kwargs):
            if Path(path).name == "geoip_RU_company_asn_core_bgp_prefixes.txt":
                captured["core-company"] = set(value[0])

        observe(b, "parse_cidr_file", core)
        observe(priority, "local_cloud_prefixes", record_set("local-cloud", set))
        observe(b, "read_overrides", record_set("static-override", lambda value: map(ipaddress.ip_network, value)))
        observe(b, "parse_reviewed_operator_prefixes", record_set("reviewed-operator", set))
        observe(byoip, "read_registry", record_set("corporate-byoip", set))
        observe(service_overlay, "extract_overlay_prefixes", record_set("service-overlay", lambda value: value[0]))
        observe(b, "read_cdn", record_set("reviewed-cdn", b.cdn_networks))
        observe(hold, "build_hold", record_set("verified-hold", lambda value: value[0]))
        observe(b, "read_telegram_feed", record_set("telegram", set))
        observe(b, "parse_regional_admission_exclusions", record_set("regional-exclusions", set))
        observe(b, "read_reviewed_ipv6_admission", record_set("ipv6-exclusions", set))
        observe(b, "read_unreachable", record_set("reviewed-unreachable", lambda value: (
            b.record_network(prefix, row) for prefix, row in value.items())))
        observe(global_guard, "origin_evidence", lambda _value, *a, **kw: evidence_calls.append((a, kw)))

        def ipv6(_value, _ru, _protected, regional, _foreign, ipverse, ris):
            captured["ipv6-rir"] = b.networks_from_intervals(regional, 6)
            captured["ipv6-ipverse"] = b.networks_from_intervals(ipverse, 6)
            captured["ipv6-ris"] = set().union(*(b.networks_from_intervals(index, 6) for index in ris))
            with (ipv6_guard.DATA / "v41-routing-fixtures.tsv").open() as stream:
                golden = {ipaddress.ip_network(row["address"]) for row in
                          csv.DictReader(stream, delimiter="\t") if row["evidence_type"] != "SNAPSHOT_POLICY"}
            captured["ipv6-golden"] = {net for net in golden if net.version == 6}

        observe(ipv6_guard, "select", ipv6)
        yield

    if len(origin_reads) != 2 or len(evidence_calls) != 1:
        raise ValueError("unexpected baseline origin-evidence projection")
    for key in ("regional", "core", "cloud", "static"):
        captured[f"selected-{key}"] = origin_reads[0][key]
    captured["regional-origins"] = origin_reads[1]["regional"]
    captured["private"] = stages["P01"]
    captured.update({key: value | captured.get(key, set()) for key, value in tagged_blocks(exact).items()})
    if captured["telegram"] | captured["reviewed-rkn"] != state["mandatory"]:
        raise ValueError("materialized mandatory attribution differs from verified baseline")
    # Extend the projection beyond the actual final routes. Omission of a mask
    # can expose candidate addresses that were absent from the baseline.
    (archive, registry, _final, ris_dir), options = evidence_calls[0]
    providers, _, ambiguity, _, _ = global_guard.origin_evidence(
        archive, registry, stages["P04"] | stages["P07"], ris_dir, **options)
    captured["global-providers"] = set().union(*providers.values())
    captured["global-origin-exceptions"] = set().union(*ambiguity.values())
    with output.open("x", encoding="ascii") as stream:
        write_sets(stream, captured)
