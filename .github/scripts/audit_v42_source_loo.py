#!/usr/bin/env python3
"""Offline v42 leave-one-out at materialized input boundaries (never publish)."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import date
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import tracemalloc
from unittest.mock import patch

import build_v41_overlay as b
import build_v42_policy as policy
import v41_corporate_byoip as byoip
import v41_corporate_priority as priority
import v41_global_infrastructure_guard as global_guard
import v41_unobserved_ipv6_guard as ipv6_guard
import v42_legacy_compat as compat
import v42_service_overlay as overlay
import v42_shared_infra as origins
from v42_geoip_admission import classify
from v42_normalized_inputs import NormalizedInputs
from v42_reports import reports
from v42_sources import RETIRED

DATA = Path(__file__).resolve().parent.parent / "data"
# Files are attributable inputs or materialized sidecars, not additive download costs.
SELECTED = "geoip_RU_BY_KZ_asn_bgp_prefixes.txt"
RIR = "geoip_RU_BY_KZ_rir_registered_prefixes.tsv"
EXACT = "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
BLOCKED = "geoip_RU_blocked_ip_exclusions.txt"
RESOLVED = "geoip_RU_blocked_ipresolve_resolver_only.txt"
COMPANY = "geoip_RU_company_asn_bgp_prefixes.txt"
CORE = "geoip_RU_company_asn_core_bgp_prefixes.txt"
SHARED = "geoip_RU_shared_infrastructure_bgp_prefixes.txt"
REGIONAL = "geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt"
IPVERSE = "as-ip-blocks.tar.gz"
RIS = "v41-riswhois-inputs.tar.gz"
RETENTION = "data:v41-temporary-release-retention.tsv"
TELEGRAM = "telegram-official-cidrs.txt"
RIR_FILES = ("delegated-afrinic-latest", "delegated-apnic-latest",
             "delegated-arin-extended-latest", "delegated-lacnic-latest",
             "delegated-ripencc-latest")

# A source can participate in multiple planes. The primary plane is used for
# grouping; the "guard" scenarios deliberately omit a mask, not its raw feeds.
# Raw inputs shared by several preprocessing steps must not be called isolated.
SOURCES = {
    "rir-decision": ("decision", (RIR, *RIR_FILES), True),
    "regional-origin": ("decision", (SELECTED, REGIONAL), True),
    "core-origin": ("decision", (SELECTED, CORE, COMPANY), True),
    "local-cloud": ("decision", (SELECTED, REGIONAL), True),
    "static-origin": ("decision", ("data:v41-static-overrides.tsv", SELECTED), True),
    "reviewed-operator": ("decision", ("data:v41-reviewed-operator-prefixes.tsv",), True),
    "corporate-byoip": ("decision", ("data:v41-reviewed-corporate-byoip.tsv",), True),
    "verified-service-overlay": ("decision", ("data:v42-verified-service-overlay.tsv", IPVERSE, RIS), True),
    "reviewed-cdn": ("decision", ("data:v41-reviewed-reachable-cdn.tsv",), True),
    "retention": ("decision", (RETENTION,), True),
    "v2fly": ("advisory", ("v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"), True),
    "loyalsoldier": ("advisory", ("loyalsoldier-ru.dat",), True),
    "loyalsoldier-by": ("advisory", ("loyalsoldier-by.dat",), True),
    "hydra": ("advisory", ("hydra-geoip.dat",), True),
    "w1zardz-ru": ("advisory", ("w1zardz-ru-ipv4.txt",), True),
    "resolver-only": ("advisory", (RESOLVED,), True),
    "ipsum": ("advisory", ("antifilter-ipsum.lst",), True),
    "private-normalized": ("guard", ("normalized/private.cidr.gz",), True),
    "telegram": ("guard", (TELEGRAM, EXACT), True),
    "reviewed-rkn": ("guard", ("data:v41-reviewed-rkn-ip-records.tsv", EXACT), True),
    "antifilter-subnet": ("guard", ("antifilter-subnet.lst", EXACT), True),
    "regional-exclusions": ("guard", ("data:v41-regional-admission-exclusions.tsv",), True),
    "ipv6-exclusions": ("guard", ("data:v41-reviewed-ipv6-admission-exclusions.tsv",), True),
    "reviewed-unreachable": ("guard", ("data:v41-reviewed-unreachable.tsv",), True),
    "global-guard": ("guard", ("data:v41-global-infrastructure-asns.tsv", IPVERSE, RIS), True),
    "unobserved-ipv6-guard": ("guard", (IPVERSE, RIS, *RIR_FILES), True),
    "ipverse-raw": ("decision+guard", (IPVERSE,), False),
    "ris-raw": ("decision+guard", (RIS,), False),
    "loyalsoldier-private": ("guard", ("loyalsoldier-private.dat",), False),
    "iana-v4": ("guard", ("iana-ipv4-special-registry.csv",), False),
    "iana-v6": ("guard", ("iana-ipv6-special-registry.csv",), False),
    "antifilter-ip-raw": ("advisory", ("antifilter-ip.lst",), False),
    "antifilter-ipresolve-raw": ("advisory", ("antifilter-ipresolve.lst",), False),
    "v38-legacy-advisory": ("advisory", ("geoip_RU_v38_approved_blocked_baseline.txt",
                                        "geoip_RU_v38_pinned_antifilter-ip.lst",
                                        "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
                                        "geoip_RU_v38_pinned_antifilter-subnet.lst"), False),
}
for _rir in RIR_FILES:
    SOURCES["raw:" + _rir] = ("decision+guard", (_rir,), False)
for _retired in sorted(RETIRED):
    SOURCES["retired:" + _retired] = ("retired", (_retired,), False)

HARD_TAGS = {"telegram": "runetfreedom-static-telegram",
             "reviewed-rkn": "reviewed-rkn-ip-record",
             "antifilter-subnet": "antifilter-subnet.lst"}
ORIGIN_KEYS = {"regional-origin": "regional", "core-origin": "core",
               "local-cloud": "cloud", "static-origin": "static"}
NORMALIZED_ADVISORY = ("v2fly", "loyalsoldier", "loyalsoldier-by", "hydra", "w1zardz-ru")


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def summarize(iv, family):
    return {"intervals": len(iv), "cidrs": len(b.networks_from_intervals(iv, family)),
            "addresses": str(b.interval_size(iv))}


def difference(left, right):
    """Exact interval differences; decimal strings preserve IPv6 precision in JSON."""
    result = {}
    for family in (4, 6):
        a, c = b.intervals(left, family), b.intervals(right, family)
        result[f"ipv{family}"] = {
            "loss": summarize(b.subtract(a, c), family),
            "gain": summarize(b.subtract(c, a), family),
            "intersection": summarize(b.intersect(a, c), family),
        }
    return result


def overlaps(left, right):
    return {f"ipv{family}": summarize(
        b.intersect(b.intervals(left, family), b.intervals(right, family)), family)
        for family in (4, 6)}


def nonzero(counts):
    return any(int(row["addresses"]) for row in counts.values())


def compare(full, other):
    """Also check against immutable full-run masks, including omitted guards."""
    ru = other["P12"]
    active = {"private": overlaps(ru, other["P01"]),
              "hard": overlaps(ru, other["P08"] | other["mandatory"])}
    fixed = {"private": overlaps(ru, full["P01"]),
             "mandatory_hard": overlaps(ru, full["mandatory"]),
             "effective_hard": overlaps(ru, full["P08"]),
             **{key: overlaps(ru, full[key]) for key in ("P09", "P10", "P11")}}
    return {"ru": difference(full["P12"], ru),
            "private": difference(full["P01"], other["P01"]),
            "masks": {key: difference(full[key], other[key])
                      for key in ("P08", "P09", "P10", "P11", "mandatory")},
            "active_invariants": active, "baseline_mask_overlaps": fixed,
            "active_invariants_pass": not any(nonzero(x) for x in active.values()),
            "baseline_mandatory_invariants_pass": not any(
                nonzero(fixed[key]) for key in ("private", "mandatory_hard"))}


def omit_provenance(text, tag):
    """Remove only the selected exact source, retaining multiply-sourced rows.

    The caller validates the original input using the production mandatory reader.
    """
    kept = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            kept.append(line)
            continue
        prefix, _, provenance = line.partition("#")
        tags = set(provenance.strip().removeprefix("sources=").split(","))
        tags.discard(tag)
        if tags:
            kept.append(prefix.rstrip() + " # sources=" + ",".join(sorted(tags)))
    return "\n".join(kept) + "\n"


@contextmanager
def working_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


@contextmanager
def scenario_hooks(disabled, state):
    """Scoped loader overrides, not a copy of the routing policy.

    Keep raw files and bindings intact. Change only returned materialized sets.
    Full-run original readers validate before neutralization where applicable.
    """
    with ExitStack() as stack:
        def wrap(module, name, func):
            original = getattr(module, name)
            stack.enter_context(patch.object(module, name, func(original)))

        def empty(module, name, value):
            def factory(original):
                def call(*args, **kwargs):
                    original(*args, **kwargs)
                    return value
                return call
            wrap(module, name, factory)

        # Capture the actual mandatory mask in both the full and omitted runs.
        original_mandatory = priority.read_mandatory
        original_telegram = b.read_telegram_feed
        original_exact = b.parse_blocked_base
        filtered = None
        if disabled in HARD_TAGS:
            raw = Path(EXACT)
            original_mandatory(raw, original_telegram(Path(TELEGRAM)))
            filtered = Path("audit-exact-without-source.txt")
            filtered.write_text(omit_provenance(raw.read_text(encoding="utf-8-sig"),
                                                HARD_TAGS[disabled]), encoding="utf-8")
            remaining_exact = {
                ipaddress.ip_network(line.partition("#")[0].strip())
                for line in filtered.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            }
        else:
            remaining_exact = original_exact(Path(EXACT))
        remaining_resolved = (set() if disabled == "resolver-only"
                              else original_exact(Path(RESOLVED)))
        if disabled in HARD_TAGS or disabled == "resolver-only":
            def blocks(original):
                def read(path):
                    result = original(path)
                    return {EXACT: remaining_exact, RESOLVED: remaining_resolved,
                            BLOCKED: remaining_exact | remaining_resolved}.get(Path(path).name, result)
                return read
            wrap(b, "parse_blocked_base", blocks)

        def mandatory(original):
            def read(path, telegram):
                result = original(filtered if filtered is not None else path, telegram)
                state["mandatory"] = set(result)
                return result
            return read
        wrap(priority, "read_mandatory", mandatory)
        if disabled == "telegram":
            empty(b, "read_telegram_feed", set())

        if disabled in HARD_TAGS or disabled in ("resolver-only", "rir-decision"):
            def prefixes(original):
                def read(path, *, blocked=False):
                    result = original(path, blocked=blocked)
                    if blocked:
                        return remaining_exact | remaining_resolved
                    if disabled == "rir-decision" and Path(path).name == "geoip_RU_rir_registered_prefixes.txt":
                        return set()
                    return result
                return read
            wrap(compat, "read_prefixes", prefixes)
        if disabled == "rir-decision":
            def rir(original):
                def read(path):
                    values, rows = original(path)
                    return {key: set() for key in values}, rows
                return read
            wrap(b, "parse_rir_tsv", rir)

        if disabled in ORIGIN_KEYS:
            def origin_input(original):
                def read(*args, **kwargs):
                    result = dict(original(*args, **kwargs))
                    result[ORIGIN_KEYS[disabled]] = set()
                    result["admitted"] = set().union(*(result[key] for key in ORIGIN_KEYS.values()))
                    return result
                return read
            wrap(origins, "read_inputs", origin_input)
        if disabled == "core-origin":
            def company(original):
                def read(path, *args, **kwargs):
                    nets, stats = original(path, *args, **kwargs)
                    if Path(path).name == CORE:
                        return set(), stats
                    if Path(path).name == COMPANY:
                        core, _ = original(Path(CORE), allow_hosts=False)
                        return nets - core, stats
                    return nets, stats
                return read
            wrap(b, "parse_cidr_file", company)
        if disabled == "local-cloud":
            empty(priority, "local_cloud_prefixes", set())
        if disabled == "static-origin":
            empty(b, "read_overrides", {})
        if disabled == "reviewed-operator":
            empty(b, "parse_reviewed_operator_prefixes", {})
        if disabled == "corporate-byoip":
            empty(byoip, "read_registry", {})
        if disabled == "reviewed-cdn":
            empty(b, "read_cdn", {})
        if disabled == "retention":
            empty(b, "read_temporary_retention", {})
        if disabled == "verified-service-overlay":
            empty(overlay, "extract_overlay_prefixes", (set(), {}, []))
        if disabled == "regional-exclusions":
            empty(b, "parse_regional_admission_exclusions", {})
        if disabled == "ipv6-exclusions":
            empty(b, "read_reviewed_ipv6_admission", {})
        if disabled == "reviewed-unreachable":
            empty(b, "read_unreachable", {})
        if disabled == "private-normalized":
            empty(NormalizedInputs, "private", ())
        if disabled in NORMALIZED_ADVISORY:
            def normalized(original):
                def read(reader, source, category):
                    value = original(reader, source, category)
                    return () if source == disabled else value
                return read
            wrap(NormalizedInputs, "load", normalized)
        if disabled == "hydra":
            empty(b, "parse_hydra_direct_whitelist", {"hydra-direct": set(), "hydra-whitelist": set()})
        if disabled == "w1zardz-ru":
            def w1(original):
                def read(path, *args, **kwargs):
                    nets, stats = original(path, *args, **kwargs)
                    return (set(), stats) if Path(path).name == "w1zardz-ru-ipv4.txt" else (nets, stats)
                return read
            wrap(b, "parse_cidr_file", w1)
        if disabled == "ipsum":
            def ipsum(original):
                def read(*args, **kwargs):
                    _, stats = original(*args, **kwargs)
                    return set(), stats
                return read
            wrap(b, "parse_ipsum", ipsum)

        def guard(name):
            def factory(original):
                def compute(*args, **kwargs):
                    if disabled == name:
                        record = {"status": "omitted"}
                        state[name] = record
                        return set(), record
                    mask, record = original(*args, **kwargs)
                    state[name] = {"status": record.get("status", "applied"),
                                   "reason": record.get("reason")}
                    return mask, record
                return compute
            return factory
        wrap(global_guard, "compute", guard("global-guard"))
        wrap(ipv6_guard, "compute", guard("unobserved-ipv6-guard"))
        yield


def builder_args():
    """Same inputs as replay_v41_offline.sh, Python BGP reference engine."""
    paths = {
        "hydra": "hydra-geoip.dat", "rir": RIR,
        "telegram-feed": TELEGRAM, "kyoresuas-v4": "kyoresuas-ru-standard-ipv4.txt",
        "kyoresuas-v6": "kyoresuas-ru-standard-ipv6.txt",
        "kyoresuas-services": "kyoresuas-services.json", "w1zardz": "w1zardz-ru-ipv4.txt",
        "hxehex-ip": "hxehex-ipwhitelist.txt", "escapingworm": "escapingworm-operator-cidr.txt",
        "blocked-base": BLOCKED, "blocked-exact": EXACT, "blocked-resolved": RESOLVED,
        "company-prefixes": COMPANY, "core-company-prefixes": CORE,
        "shared-infrastructure-prefixes": SHARED, "regional-origin-prefixes": REGIONAL,
        "reviewed-operator-prefixes": str(DATA / "v41-reviewed-operator-prefixes.tsv"),
        "temporary-retention": str(DATA / RETENTION.removeprefix("data:")),
        "regional-admission-exclusions": str(DATA / "v41-regional-admission-exclusions.tsv"),
        "reviewed-ipv6-admission-exclusions": str(DATA / "v41-reviewed-ipv6-admission-exclusions.tsv"),
        "ipsum": "antifilter-ipsum.lst", "input-provenance": "geoip_RU_input_provenance.tsv",
        "global-guard-root": ".", "ris-dir": "ris", "engine": "python",
        "output": "audit-output.dat", "categories": "audit-categories.txt",
        "quality": "audit-quality.txt", "metrics": "audit-metrics.tsv",
        "prefix-provenance": "audit-prefix-provenance.tsv",
        "blocked-provenance": "audit-blocked-provenance.tsv",
        "blocked-output": "audit-blocked.txt", "manifest": "audit-manifest.json",
    }
    return ["audit_v42_source_loo.py", *(part for key, value in paths.items()
                                       for part in ("--" + key, value))]


class Observed(Exception):
    """Stop counterfactual at actual final-policy observer, before publication reports."""


def run_policy(root, disabled, as_of):
    state = {}
    stages = {}

    def observe(values):
        stages.update({key: set(value) for key, value in values.items()
                       if key in {"P01", "P08", "P09", "P10", "P11", "P12"}})
        if disabled is not None and "P12" in values:
            raise Observed()

    env = {"V42_PIPELINE_MODE": "v42", "V42_BGP_INDEX_ENGINE": "python",
           "V41_ADVISORY_DUPES": "1", "V41_REVIEW_AS_OF": as_of,
           "NORMALIZED_DIR": "normalized", "OUTPUT_FILE": "audit-no-legacy-base.dat",
           "RU_PREFIX_INPUT": SELECTED, "RIR_PREFIX_INPUT": "geoip_RU_rir_registered_prefixes.txt",
           "BLOCKED_IP_INPUT": BLOCKED}
    with tempfile.TemporaryDirectory(prefix="v42-source-loo-") as tmp:
        scratch = Path(tmp) / "work"
        if scratch.is_relative_to(root):
            raise ValueError("scratch workspace would be inside input root")
        shutil.copytree(root, scratch, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        with working_directory(scratch), patch.dict(os.environ, env, clear=True), \
                patch.object(sys, "argv", builder_args()), open(os.devnull, "w") as sink, \
                redirect_stdout(sink), scenario_hooks(disabled, state):
            try:
                if policy.main(observe=observe) != 0:
                    raise ValueError("policy builder failed")
            except Observed:
                if disabled is None:
                    raise
            if disabled is None:
                stages["output_sha256"] = digest(Path("audit-output.dat"))
    if not {"P01", "P08", "P09", "P10", "P11", "P12"} <= stages.keys():
        raise ValueError("policy observer incomplete")
    return {**stages, **state}


def measured(run, source):
    if tracemalloc.is_tracing():
        raise RuntimeError("existing tracemalloc session")
    tracemalloc.start()
    start = time.perf_counter()
    try:
        value = run(source)
        return value, {"wall_seconds": round(time.perf_counter() - start, 6),
                       "python_peak_bytes": tracemalloc.get_traced_memory()[1]}
    finally:
        tracemalloc.stop()


def inventory(root, files):
    result = []
    for name in files:
        path = DATA / name[5:] if name.startswith("data:") else root / name
        result.append({"file": name, "bytes": path.stat().st_size if path.is_file() else None})
    return result


def candidate_metrics(root, full):
    """Normalized advisory yield, not DIRECT admission or independent raw-source LOO."""
    reader = NormalizedInputs(root / "normalized")
    candidates = {key: set() for key in NORMALIZED_ADVISORY}
    for source, category in reader.index:
        if source in candidates and classify(source, category, reduced=True) == "advisory":
            candidates[source].update(reader.load(source, category))
    result = {}
    for source, nets in sorted(candidates.items()):
        others = set().union(*(value for key, value in candidates.items() if key != source))
        outside = b.subtract_networks(nets, full["P12"])
        unique = b.subtract_networks(outside, others)
        result[source] = {"ru_overlap": overlaps(nets, full["P12"]),
                          "outside_ru": difference(outside, set()),
                          "unique_outside_ru": difference(unique, set())}
    return result


def evaluate(run, sources, *, expected_sha):
    full, performance = measured(run, None)
    if full["output_sha256"] != expected_sha:
        raise ValueError("full policy output differs from pinned DAT")
    baseline = compare(full, full)
    if (not baseline["active_invariants_pass"] or
            any(nonzero(x) for x in baseline["baseline_mask_overlaps"].values())):
        raise ValueError("full policy violates mandatory or guard invariants")
    rows = {}
    for source in sorted(sources):
        if not SOURCES[source][2]:
            rows[source] = {"status": "retired" if SOURCES[source][0] == "retired" else "not_isolated"}
            continue
        try:
            other, timing = measured(run, source)
            rows[source] = {"status": "measured", **timing, **compare(full, other),
                            "guard_status": {key: other[key] for key in
                                             ("global-guard", "unobserved-ipv6-guard")}}
        except (Exception, SystemExit) as exc:
            # Error strings can include raw CIDRs. Never include them in JSON.
            rows[source] = {"status": "error", "error_type": type(exc).__name__}
    return full, {"baseline": {**performance, **baseline,
                               "dat_sha256": expected_sha,
                               "guard_status": {key: full[key] for key in
                                                ("global-guard", "unobserved-ipv6-guard")}},
                  "sources": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="completed, verified offline replay workspace (including normalized/ and ris/)")
    parser.add_argument("--expected-dat-sha256", required=True, help="trusted snapshot DAT digest")
    parser.add_argument("--review-as-of", required=True)
    parser.add_argument("--source", action="append", choices=sorted(SOURCES))
    args = parser.parse_args(argv)
    root = args.root.resolve()
    as_of = date.fromisoformat(args.review_as_of).isoformat()
    expected = args.expected_dat_sha256.lower()
    if digest(root / "geoip_RU.dat") != expected:
        parser.error("prepared replay DAT does not match the pinned digest")
    manifest = json.loads((root / "geoip_RU_v41_manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("review_as_of") != as_of or manifest.get("output_sha256") != expected or
            manifest.get("source_profile") != "v42-authoritative-core"):
        parser.error("prepared replay date, output, or policy profile mismatch")
    # Validate normalized/raw bindings using the actual production report validator.
    with working_directory(root):
        reports(root / "normalized")
    selected = sorted(set(args.source or SOURCES))
    full, report = evaluate(lambda source: run_policy(root, source, as_of),
                            selected, expected_sha=expected)
    candidates = candidate_metrics(root, full)
    for name, row in report["sources"].items():
        plane, files, _ = SOURCES[name]
        inputs = inventory(root, files)
        row.update(plane=plane, inputs=inputs,
                   input_bytes=sum(item["bytes"] for item in inputs if item["bytes"] is not None),
                   missing_inputs=[item["file"] for item in inputs if item["bytes"] is None])
        if name in candidates:
            row["candidate_yield"] = candidates[name]
    report.update(schema="v42-source-loo-v1", review_as_of=as_of,
                  raw_source_isolation_complete=False,
                  scope="materialized-input-boundaries; not raw re-extraction",
                  engine="python", memory="tracemalloc Python allocations only; includes scratch copy")
    print(json.dumps(report, sort_keys=True, indent=2))
    return int(any(row["status"] == "error" or
                   (row["status"] == "measured" and not row["active_invariants_pass"])
                   for row in report["sources"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
