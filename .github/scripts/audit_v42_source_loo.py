#!/usr/bin/env python3
"""Offline v42 leave-one-out at materialized and raw input boundaries (never publish)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager
import csv
from datetime import date, datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

import audit_v42_policy_shadow as shadow
import build_v41_iana_special_prefixes as iana
import build_v41_overlay as b
from build_rir_rukzby_prefixes import snapshot_header
import prepare_blocked_sources_v41 as blocked_prepare
import v41_riswhois as riswhois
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
# Raw inputs are isolated only after replacing every policy-relevant derived input.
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
    "ris-raw": ("decision+guard", (RIS,), True),
    "loyalsoldier-private": ("guard", ("loyalsoldier-private.dat",), False),
    "iana-v4": ("guard", ("iana-ipv4-special-registry.csv",), True),
    "iana-v6": ("guard", ("iana-ipv6-special-registry.csv",), True),
    "antifilter-ip-raw": ("advisory", ("antifilter-ip.lst",), False),
    "antifilter-ipresolve-raw": ("advisory", ("antifilter-ipresolve.lst",), True),
    "v38-legacy-advisory": ("advisory", ("geoip_RU_v38_approved_blocked_baseline.txt",
                                        "geoip_RU_v38_pinned_antifilter-ip.lst",
                                        "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
                                        "geoip_RU_v38_pinned_antifilter-subnet.lst"), False),
}
for _rir in RIR_FILES:
    SOURCES["raw:" + _rir] = ("decision+guard", (_rir,), True)
for _retired in sorted(RETIRED):
    SOURCES["retired:" + _retired] = ("retired", (_retired,), False)

# No valid empty input exists at these production interfaces. Do not relax
# minimum-data checks or fabricate positive evidence to get a numeric result.
REQUIRES_BUILDER_HOOK = {
    "ipverse-raw": "Required nonempty archive; provenance, RIS bundle, service overlay and Go index bind ipverse.",
    "loyalsoldier-private": "Go extraction requires nonempty PRIVATE and reports require its category.",
    "antifilter-ip-raw": "Blocked preparer requires >=1000 current ip.lst hosts; no empty-feed fallback.",
    "v38-legacy-advisory": "Blocked preparer requires >=1000 baseline records and pinned historical host feeds.",
}
RAW_SOURCES = frozenset(REQUIRES_BUILDER_HOOK) | {
    "iana-v4", "iana-v6", "antifilter-ipresolve-raw", "ris-raw",
    *("raw:" + name for name in RIR_FILES),
}
IANA_FILES = {4: "iana-ipv4-special-registry.csv", 6: "iana-ipv6-special-registry.csv"}
IANA_PRIVATE = "geoip_RU_iana_non_global_prefixes.txt"
IANA_REACHABLE = "geoip_RU_iana_global_exceptions.txt"
RU_ASNS = "geoip_RU_registered_asns.txt"
BY_KZ_ASNS = "geoip_BY_KZ_registered_asns.txt"
COMPANY_ASNS = "geoip_RU_company_asns.txt"
COMPANY_POLICY = "geoip_RU_company_asn_policy.tsv"
RIR_LEGACY = "geoip_RU_rir_registered_prefixes.txt"
PROVENANCE = "geoip_RU_input_provenance.tsv"
BLOCKED_INPUTS = {
    "ip-list": "antifilter-ip.lst",
    "confirmed-ip-records": ".github/data/v41-reviewed-rkn-ip-records.tsv",
    "ipresolve": "antifilter-ipresolve.lst",
    "baseline": "geoip_RU_v38_approved_blocked_baseline.txt",
    "historical-ip-list": "geoip_RU_v38_pinned_antifilter-ip.lst",
    "historical-ipresolve": "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "historical-subnet": "geoip_RU_v38_pinned_antifilter-subnet.lst",
    "subnet": "antifilter-subnet.lst",
    "community": "antifilter-community.lst",
    "refilter": "refilter-ipsum.lst",
}
BLOCKED_OUTPUTS = {
    "approved": BLOCKED, "exact-approved": EXACT, "resolved-approved": RESOLVED,
    "review": "geoip_RU_blocked_review_candidates.tsv",
    "stats": "geoip_RU_blocked_source_stats.txt",
    "checksums": "geoip_RU_blocked_sources.sha256",
}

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


def builder_args(bgp_index_dir=None):
    """Same policy inputs as replay; optionally use the verified Go index."""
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
        "global-guard-root": ".", "ris-dir": "ris", "engine": "go" if bgp_index_dir else "python",
        "output": "audit-output.dat", "categories": "audit-categories.txt",
        "quality": "audit-quality.txt", "metrics": "audit-metrics.tsv",
        "prefix-provenance": "audit-prefix-provenance.tsv",
        "blocked-provenance": "audit-blocked-provenance.tsv",
        "blocked-output": "audit-blocked.txt", "manifest": "audit-manifest.json",
    }
    if bgp_index_dir:
        paths["bgp-index-dir"] = str(bgp_index_dir)
    return ["audit_v42_source_loo.py", *(part for key, value in paths.items()
                                       for part in ("--" + key, value))]


class Observed(Exception):
    """Stop counterfactual at actual final-policy observer, before publication reports."""


# Never link names the production builder writes, even when the replay has them.
MUTABLE = {"v41-global-pre-guard.dat", "v41-global-geoip-exclusions.txt",
           "v41-hydra-direct-global-audit.tsv", "v41-hydra-direct-global-audit.json",
           "audit-exact-without-source.txt", "audit-no-legacy-base.dat"}
INPUT_DIRS = {"normalized", "ris", ".github"}


def readonly(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY) if hasattr(os, "statvfs") else False


def workspace(root, scratch):
    """Link only from a kernel read-only mount; writable local inputs use private copies."""
    scratch.mkdir()
    for source in sorted(root.iterdir()):
        if (source.name in MUTABLE or source.name.startswith("audit-")
                or source.name == "loo-bgp-index" or source.name == ".git"):
            continue
        if source.is_symlink():
            raise ValueError("unexpected symlink in replay root")
        if source.is_dir() and source.name not in INPUT_DIRS:
            continue
        if not source.is_file() and not source.is_dir():
            raise ValueError("unexpected replay input type")
        target = scratch / source.name
        if readonly(source):
            target.symlink_to(source, target_is_directory=source.is_dir())
        elif source.is_file():
            shutil.copy2(source, target)
        else:
            # Local compatibility: copy only input directories, never the full replay.
            for directory, dirs, files in os.walk(source):
                dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__"})
                dst = target / Path(directory).relative_to(source)
                dst.mkdir(parents=True, exist_ok=True)
                for name in dirs + files:
                    if (Path(directory) / name).is_symlink():
                        raise ValueError("unexpected symlink in replay inputs")
                for name in files:
                    shutil.copy2(Path(directory) / name, dst / name)


class BuilderHookRequired(Exception):
    """An explicit production input gate rejects an otherwise valid omission."""


def detach(path, *, missing_ok=False):
    """Remove a scratch link itself, never write through a read-only input link."""
    path = Path(path)
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)
    elif not missing_ok:
        raise FileNotFoundError(path.name)


def reset_outputs(*names):
    for name in names:
        detach(Path(name), missing_ok=True)


def prepare_iana(family, go_tool):
    """Re-extract PRIVATE with only the retained IANA family, not minus its union."""
    if go_tool is None:
        raise ValueError("raw IANA isolation requires --go-tool")
    retained = 6 if family == 4 else 4
    private, public = iana.read_required_registry(Path(IANA_FILES[retained]), retained)
    detach(Path(IANA_FILES[family]))
    reset_outputs(IANA_PRIVATE, IANA_REACHABLE, "normalized")
    iana.write_prefixes(Path(IANA_PRIVATE), "# Retained IANA non-global family", private)
    iana.write_prefixes(Path(IANA_REACHABLE), "# Retained IANA reachable family", public)
    subprocess.run([str(go_tool), "extract", ".", "normalized"], check=True)
    reports(Path("normalized"))
    return {"method": "retained-iana-family-and-go-extract", "omitted_family": family}


def blocked_argv():
    return ["prepare_blocked_sources_v41.py",
            *(item for key, value in {**BLOCKED_INPUTS, **BLOCKED_OUTPUTS}.items()
              for item in ("--" + key, value))]


def prepare_ipresolve():
    """Exercise the real empty-ipresolve fallback; retain historical evidence."""
    path = Path(BLOCKED_INPUTS["ipresolve"])
    detach(path)
    path.write_text("", encoding="utf-8")
    reset_outputs(*BLOCKED_OUTPUTS.values())
    with patch.object(sys, "argv", blocked_argv()):
        if blocked_prepare.main() != 0:
            raise ValueError("blocked source re-preparation failed")
    with Path(BLOCKED_OUTPUTS["stats"]).open(encoding="utf-8") as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t")
                if row["SOURCE"] == "antifilter-ipresolve.lst"]
    if len(rows) != 1 or rows[0]["STATUS"] != "EMPTY_FALLBACK_V38_PINNED_BASELINE":
        raise ValueError("ipresolve omission did not exercise the expected fallback")
    return {"method": "raw-empty-feed-and-blocked-reprepare",
            "fallback": "EMPTY_FALLBACK_V38_PINNED_BASELINE"}


def script_command(script, *args, gate_prefixes=()):
    command = [sys.executable, str(Path(__file__).resolve().parent / script), *map(str, args)]
    # Only recognize explicit, documented input-gate refusals. Unexpected
    # failures still propagate as errors and are never called zero deltas.
    result = subprocess.run(command, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        for line in result.stderr.splitlines():
            for prefix in gate_prefixes:
                if line.startswith(prefix):
                    raise BuilderHookRequired(script + ": " + prefix) from None
        print(result.stderr, file=sys.stderr)
        raise subprocess.CalledProcessError(result.returncode, command)


def omit_rir_records(path, registry):
    """Preserve the verified date/header format, but no resource or ASN rows."""
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                header = snapshot_header([line], registry)
                break
            except ValueError:
                continue
        else:
            raise ValueError("missing original RIR snapshot header")
    header[3] = "0"
    detach(path)
    path.write_text("|".join(header) + "\n" +
                    "".join(f"{registry}|*|{kind}|*|0|summary\n"
                            for kind in ("asn", "ipv4", "ipv6")), encoding="utf-8")


def mark_rir_omitted(name):
    """Never call an empty counterfactual registry a downloaded snapshot."""
    path = Path(PROVENANCE)
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        fields, rows = reader.fieldnames, list(reader)
    selected = [row for row in rows if row["LOCAL_FILE"] == name]
    if len(selected) != 1:
        raise ValueError("missing or duplicate RIR provenance")
    selected[0].update(STATUS="audit_omitted", BYTES=str(Path(name).stat().st_size),
                       SHA256=digest(Path(name)))
    detach(path)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def prepare_rir(name, as_of, bgp_index_dir):
    registry = name.split("-")[1]
    old_asns = [digest(Path(path)) for path in (RU_ASNS, BY_KZ_ASNS)]
    omit_rir_records(Path(name), registry)
    mark_rir_omitted(name)
    legacy_stats = "geoip_RU_rir_stats.txt"
    reset_outputs(RU_ASNS, BY_KZ_ASNS, RIR_LEGACY, legacy_stats)
    script_command("build_v41_rir_legacy_inventory.py", *RIR_FILES,
                   RU_ASNS, RIR_LEGACY, legacy_stats, BY_KZ_ASNS, "--as-of", as_of,
                   gate_prefixes=("RIR ASN registry sanity check failed:",
                                  "RIR regional ASN inventory is unexpectedly sparse:",
                                  "RIR BY/KZ ASN registry sanity check failed:",
                                  "RIR RU IPv4/IPv6 resource inventory is empty;"))
    rir_stats = "geoip_RU_BY_KZ_rir_stats.txt"
    reset_outputs(RIR, rir_stats)
    script_command("build_rir_rukzby_prefixes.py",
                   *(value for path in RIR_FILES for value in ("--" + path.split("-")[1], path)),
                   "--output", RIR, "--stats", rir_stats, "--as-of", as_of)
    changed = old_asns != [digest(Path(path)) for path in (RU_ASNS, BY_KZ_ASNS)]
    if changed:
        global_bgp = "geoip_RU_global_bgp_prefixes.txt"
        asn_manifest = "geoip_RU_BY_KZ_asn_manifest.txt"
        company_manifest = "geoip_RU_company_asn_manifest.tsv"
        asn_stats = "geoip_RU_BY_KZ_asn_stats.txt"
        reset_outputs(SELECTED, global_bgp, asn_manifest, company_manifest, asn_stats,
                      COMPANY, CORE, SHARED, REGIONAL)
        engine_args = ("--engine", "go", "--bgp-index-dir", bgp_index_dir) if bgp_index_dir else ()
        # The Go extractor verifies wanted ASNs are a subset of indexed targets
        # and explicitly filters the index by the regenerated ASN registries.
        script_command("extract_ru_asn_prefixes_v41.py", IPVERSE, RU_ASNS, BY_KZ_ASNS,
                       COMPANY_ASNS, SELECTED, global_bgp, asn_manifest, company_manifest,
                       asn_stats, *engine_args,
                       gate_prefixes=("RIR ASN sanity check failed:",
                                      "Too few selected ASNs with BGP data:",
                                      "Too few active BY/KZ RIR ASNs with BGP announcements:"))
        script_command("build_company_asn_prefix_classes_v41.py",
                       "--selected-prefixes", SELECTED, "--company-asns", COMPANY_ASNS,
                       "--policy", COMPANY_POLICY, "--output", COMPANY,
                       "--core-output", CORE, "--shared-output", SHARED)
        script_command("build_company_asn_prefixes.py", "--selected-prefixes", SELECTED,
                       "--company-asns", COMPANY_ASNS, "--rir-ru-asns", RU_ASNS,
                       "--rir-by-kz-asns", BY_KZ_ASNS, "--output", REGIONAL)
    return {"method": "empty-delegated-registry-and-reprepare",
            "asn_registries_changed": changed,
            "guard_input": "explicitly unavailable; never a downloaded registry"}


def prepare_ris(go_tool, bgp_index_dir):
    """A valid production UNKNOWN bundle has no retained IPv4/IPv6 dump bytes."""
    directory = Path("ris")
    original = riswhois.verify_bundle(directory / RIS)
    if original != json.loads((directory / "riswhois-manifest.json").read_text(encoding="utf-8")):
        raise ValueError("original RIS bundle/manifest mismatch")
    original["sources"] = {str(family): {"url": riswhois.URLS[family], "status": "unknown",
                                        "reason": "diagnostic raw LOO omission"}
                           for family in (4, 6)}
    detach(directory)
    directory.mkdir()
    manifest = directory / "riswhois-manifest.json"
    manifest.write_text(json.dumps(original, sort_keys=True) + "\n", encoding="utf-8")
    with tarfile.open(directory / RIS, "w:gz") as bundle:
        bundle.add(manifest, arcname=manifest.name)
    if riswhois.verify_bundle(directory / RIS) != original:
        raise ValueError("counterfactual RIS bundle mismatch")
    detach(Path(RIS))
    Path(RIS).symlink_to(directory / RIS)
    if bgp_index_dir is not None:
        if go_tool is None:
            raise ValueError("raw RIS isolation with Go requires --go-tool")
        # Do not retain a shared index containing the omitted RIS routes.
        bgp_index_dir = Path.cwd() / "audit-bgp-index"
        subprocess.run([str(go_tool), "bgp-index", "--ipverse-archive", IPVERSE,
                        "--rir-ru-asns", RU_ASNS, "--rir-by-kz-asns", BY_KZ_ASNS,
                        "--company-asns", COMPANY_ASNS, "--global-asns",
                        str(DATA / "v41-global-infrastructure-asns.tsv"),
                        "--out-dir", str(bgp_index_dir), "--min-peers", "5",
                        "--min-ris-ipv6-prefixlen", "12"], check=True)
    return {"method": "unknown-ris-bundle-no-dump-bytes",
            "guard_input": "explicitly unavailable"}, bgp_index_dir


def prepare_raw(disabled, as_of, go_tool, bgp_index_dir, state):
    if disabled in ("iana-v4", "iana-v6"):
        state["raw_isolation"] = prepare_iana(int(disabled[-1]), go_tool)
    elif disabled == "antifilter-ipresolve-raw":
        state["raw_isolation"] = prepare_ipresolve()
    elif disabled == "ris-raw":
        state["raw_isolation"], bgp_index_dir = prepare_ris(go_tool, bgp_index_dir)
    elif disabled and disabled.startswith("raw:"):
        state["raw_isolation"] = prepare_rir(disabled.removeprefix("raw:"), as_of, bgp_index_dir)
    return bgp_index_dir


def run_policy(root, disabled, as_of, *, bgp_index_dir=None, scratch_parent=None, go_tool=None,
               shadow_reference=False):
    state = {}
    stages = {}

    def observe(values):
        stage_keys = shadow.STAGES if shadow_reference else STAGE_KEYS
        stages.update({key: set(value) for key, value in values.items() if key in stage_keys})
        if disabled is not None and "P12" in values:
            raise Observed()

    env = {"V42_PIPELINE_MODE": "v42", "V42_BGP_INDEX_ENGINE": "go" if bgp_index_dir else "python",
           "V41_ADVISORY_DUPES": "1", "V41_REVIEW_AS_OF": as_of,
           "NORMALIZED_DIR": "normalized", "OUTPUT_FILE": "audit-no-legacy-base.dat",
           "RU_PREFIX_INPUT": SELECTED, "RIR_PREFIX_INPUT": "geoip_RU_rir_registered_prefixes.txt",
           "BLOCKED_IP_INPUT": BLOCKED}
    with tempfile.TemporaryDirectory(prefix="v42-source-loo-", dir=scratch_parent) as tmp:
        scratch = Path(tmp) / "work"
        if scratch.is_relative_to(root):
            raise ValueError("scratch workspace would be inside input root")
        workspace(root, scratch)
        # The policy adapter clears the inherited environment. Keep its own
        # private temporary files and user caches, including for nested tools.
        home = Path(tmp) / "home"
        temp = Path(tmp) / "tmp"
        home.mkdir(mode=0o700)
        temp.mkdir(mode=0o700)
        env.update(HOME=str(home), TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp),
                   PATH="/usr/bin:/bin", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
        for name in ("CACHE", "CONFIG", "DATA", "STATE", "RUNTIME"):
            directory = home / name.lower()
            directory.mkdir(mode=0o700)
            env[f"XDG_{name}_HOME" if name != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(directory)
        with (working_directory(scratch), patch.dict(os.environ, env, clear=True),
              patch.object(tempfile, "tempdir", str(temp))):
            bgp_index_dir = prepare_raw(disabled, as_of, go_tool, bgp_index_dir, state)
            with patch.object(sys, "argv", builder_args(bgp_index_dir)), scenario_hooks(disabled, state):
                try:
                    if policy.main(observe=observe) != 0:
                        raise ValueError("policy builder failed")
                except Observed:
                    if disabled is None:
                        raise
                except ValueError as exc:
                    if (disabled == "ris-raw" and str(exc).startswith("verified service overlay ASN AS")
                            and str(exc).endswith("has no observed BGP prefixes")):
                        raise BuilderHookRequired("service overlay requires observed BGP for every reviewed ASN") from None
                    raise
                if disabled is None:
                    stages["output_sha256"] = digest(Path("audit-output.dat"))
    if not {"P01", "P08", "P09", "P10", "P11", "P12"} <= stages.keys():
        raise ValueError("policy observer incomplete")
    return {**stages, **state}


STAGE_KEYS = {"P01", "P08", "P09", "P10", "P11", "P12", "mandatory"}


def write_state(path, state):
    # Private interprocess transport only; never uploaded or printed.
    path.write_text(json.dumps({k: sorted(map(str, v)) if k in shadow.STAGES else v
                                for k, v in state.items()}), encoding="utf-8")


def read_state(path):
    state = json.loads(path.read_text(encoding="utf-8"))
    return {k: {ipaddress.ip_network(n) for n in v} if k in shadow.STAGES else v
            for k, v in state.items()}


def child_main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--review-as-of", required=True)
    parser.add_argument("--source", choices=sorted(SOURCES))
    parser.add_argument("--bgp-index-dir", type=Path)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--go-tool", type=Path)
    parser.add_argument("--shadow-reference", action="store_true")
    args = parser.parse_args(argv)
    try:
        state = run_policy(args.root, args.source, args.review_as_of,
                           bgp_index_dir=args.bgp_index_dir, scratch_parent=args.result.parent,
                           go_tool=args.go_tool, shadow_reference=args.shadow_reference)
    except BuilderHookRequired as exc:
        if args.source not in RAW_SOURCES:
            raise
        state = {"requires_builder_hook": str(exc)}
    write_state(args.result, state)
    return 0


class ScenarioFailure(Exception):
    def __init__(self, status, error_type, metrics, tail):
        super().__init__(error_type)
        self.row = {"status": status, "error_type": error_type, **metrics, "stderr_tail": tail}


def safe_tail(path):
    # Read a bounded tail only; redact IPv4/IPv6/CIDR and long numeric payloads.
    # Raw builder stdout is never included in the aggregate report.
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 16384))
        lines = stream.read().decode("utf-8", errors="replace").splitlines()[-25:]
    return [re.sub(r"(?i)(?:[0-9a-f]*:[0-9a-f:.]+|(?:\d{1,3}\.){3}\d{1,3})(?:/\d+)?",
                   "[IP redacted]", line)[:400] for line in lines]


def run_child(command, result, timeout, *, result_in_stdout=False):
    """A fresh process group per task, deadline and OS peak RSS from wait4 on Linux."""
    start = time.monotonic()
    log = result.parent / "stderr.log"
    out = result if result_in_stdout else result.parent / "stdout.log"
    rss = None
    cpu_seconds = None
    timed_out = False
    with log.open("wb") as stderr, out.open("wb") as stdout:
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr,
                                   start_new_session=True)
        if hasattr(os, "wait4"):
            while True:
                pid, status, usage = os.wait4(process.pid, os.WNOHANG)
                if pid:
                    break
                if time.monotonic() - start >= timeout:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    _, status, usage = os.wait4(process.pid, 0)
                    break
                time.sleep(0.05)
            process.returncode = os.waitstatus_to_exitcode(status)
            if sys.platform.startswith("linux"):
                rss = usage.ru_maxrss
            cpu_seconds = round(usage.ru_utime + usage.ru_stime, 6)
        else:
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                process.wait()
    metrics = {"wall_seconds": round(time.monotonic() - start, 6),
               "cpu_seconds": cpu_seconds, "max_rss_kb": rss, "memory_metric": "max_rss_kb" if rss is not None else "unavailable"}
    if timed_out or process.returncode:
        raise ScenarioFailure("timeout" if timed_out else "error",
                              "TimeoutExpired" if timed_out else f"exit_{process.returncode}",
                              metrics, safe_tail(log))
    try:
        return read_state(result), metrics
    except (OSError, ValueError, TypeError) as exc:
        raise ScenarioFailure("error", type(exc).__name__, metrics, safe_tail(log)) from None


def isolated_run(root, source, as_of, bgp_index_dir, timeout, *, go_tool=None,
                 shadow_operands=None, shadow_reference=False):
    with tempfile.TemporaryDirectory(prefix="v42-loo-child-") as tmp:
        result = Path(tmp) / "state.json"
        command = [sys.executable, str(Path(__file__).resolve()), "--internal-scenario",
                   "--root", str(root), "--review-as-of", as_of, "--result", str(result)]
        if source:
            command += ["--source", source]
        if bgp_index_dir:
            command += ["--bgp-index-dir", str(bgp_index_dir)]
        if go_tool:
            command += ["--go-tool", str(go_tool)]
        if shadow_reference:
            command += ["--shadow-reference"]
        return run_child(command, result, timeout)


def measured(run, source):
    """Synthetic/in-process test adapter; production always uses isolated_run."""
    start = time.monotonic()
    value = run(source)
    return value, {"wall_seconds": round(time.monotonic() - start, 6),
                   "max_rss_kb": None, "memory_metric": "unavailable"}


def progress(done, total, event, source, row=None):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    suffix = ""
    if row is not None:
        rss = row.get("max_rss_kb")
        rss_mb = f"{rss / 1024:.1f}" if rss is not None else "unavailable"
        suffix = f" status={row.get('status', 'measured')} elapsed={row.get('wall_seconds', 0):.3f}s rss_mb={rss_mb}"
        if row.get("error_type"):
            suffix += f" reason={row['error_type']}"
    print(f"{timestamp} [{done}/{total}] {event} {source}{suffix}", file=sys.stderr, flush=True)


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


def evaluate(run, sources, *, expected_sha, workers=1, run_measured=None):
    runner = run_measured or (lambda source: measured(run, source))
    selected = sorted(set(sources))
    supported = [source for source in selected if SOURCES[source][2]]
    total = len(supported) + 1
    progress(0, total, "START", "baseline")
    try:
        full, performance = runner(None)
        if full["output_sha256"] != expected_sha:
            raise ValueError("full policy output differs from pinned DAT")
        baseline = compare(full, full)
        if (not baseline["active_invariants_pass"] or
                any(nonzero(x) for x in baseline["baseline_mask_overlaps"].values())):
            raise ValueError("full policy violates mandatory or guard invariants")
    except ScenarioFailure as exc:
        progress(1, total, "DONE", "baseline", exc.row)
        raise
    except ValueError:
        progress(1, total, "DONE", "baseline", {"status": "error", "error_type": "baseline_validation"})
        raise
    progress(1, total, "DONE", "baseline", performance)
    rows = {source: ({"status": "retired"} if SOURCES[source][0] == "retired" else
                     {"status": "requires_builder_hook", "reason": REQUIRES_BUILDER_HOOK[source]})
            for source in selected if not SOURCES[source][2]}

    def scenario(source):
        try:
            other, timing = runner(source)
            if "requires_builder_hook" in other:
                if source not in RAW_SOURCES:
                    raise ValueError("unexpected builder-hook result")
                return {"status": "requires_builder_hook", "reason": other["requires_builder_hook"],
                        "preparation_performance": timing}
            result = {"status": "measured", **timing, **compare(full, other),
                      "guard_status": {key: other[key] for key in
                                       ("global-guard", "unobserved-ipv6-guard")}}
            if source in RAW_SOURCES:
                result["raw_isolation"] = other["raw_isolation"]
                result["performance_scope"] = "includes counterfactual input preparation; not download savings"
            return result
        except ScenarioFailure as exc:
            return exc.row
        except (Exception, SystemExit) as exc:
            return {"status": "error", "error_type": type(exc).__name__}

    # Threads supervise independent child processes, never call run_policy in parallel.
    if workers == 1:
        for done, source in enumerate(supported, 2):
            progress(done - 1, total, "START", source)
            rows[source] = scenario(source)
            progress(done, total, "DONE", source, rows[source])
    else:
        from threading import Lock
        lock = Lock()
        done = 1

        def task(source):
            with lock:
                progress(done, total, "START", source)
            return scenario(source)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            pending = {pool.submit(task, source): source for source in supported}
            for future in as_completed(pending):
                source = pending[future]
                with lock:
                    rows[source] = future.result()
                    done += 1
                    progress(done, total, "DONE", source, rows[source])
    return full, {"baseline": {**performance, **baseline,
                               "dat_sha256": expected_sha,
                               "guard_status": {key: full[key] for key in
                                                ("global-guard", "unobserved-ipv6-guard")}},
                  "sources": dict(sorted(rows.items()))}


def canonical_loo_tsv(report, sources):
    """Freeze complete native rows, including canonical interval and delta digests."""
    baseline = report["baseline"]
    scenarios = report["scenarios"]
    if (report["schema"] != "v42-policy-shadow-materialized-v1" or report["status"] != "measured" or
            baseline["case"] != "baseline" or baseline["status"] != "measured" or
            sorted(row["case"] for row in scenarios) != sorted(sources) or
            any(row["status"] not in {"measured", "retired", "requires_builder_hook"} for row in scenarios)):
        raise ValueError("incomplete or unsuccessful Go LOO report")
    lines = ["case\trow_sha256\n"]
    for row in sorted([baseline, *scenarios], key=lambda item: item["case"]):
        payload = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        lines.append(f"{row['case']}\t{hashlib.sha256(payload).hexdigest()}\n")
    return "".join(lines).encode("ascii")


def verify_loo_golden(report, sources, golden, metadata):
    expected = (golden / "expected_loo.tsv").read_bytes()
    if hashlib.sha256(expected).hexdigest() != metadata["expected_loo_sha256"]:
        raise ValueError("golden LOO TSV SHA-256 mismatch")
    actual = canonical_loo_tsv(report, sources)
    if actual != expected:
        want = dict(line.split("\t") for line in expected.decode("ascii").splitlines()[1:])
        got = dict(line.split("\t") for line in actual.decode("ascii").splitlines()[1:])
        changed = sorted(key for key in want.keys() | got.keys() if want.get(key) != got.get(key))
        raise ValueError("golden LOO mismatch: " + ", ".join(changed[:20]))


def evaluate_with_golden(root, sources, as_of, index, go_tool, expected_sha, workers, timeout,
                         golden, release_manifest):
    metadata = json.loads((golden / "manifest.v1.json").read_text(encoding="utf-8"))
    if (metadata["schema"] != "v42-loo-golden-v1" or metadata["review_as_of"] != as_of or
            metadata["dat_sha256"] != expected_sha or
            metadata["release_manifest_sha256"] != digest(release_manifest)):
        raise ValueError("golden identity does not match verified release inputs")
    with tempfile.TemporaryDirectory(prefix="v42-loo-golden-") as tmp:
        private = Path(tmp)
        snapshot = private / "snapshot.json"
        start = time.monotonic()
        bound_bytes = shadow.bind_snapshot(root, index, as_of, snapshot)
        pin_seconds = time.monotonic() - start
        command = [str(go_tool), "source-loo", "--snapshot", str(snapshot), "--snapshot-sha256", digest(snapshot),
                   "--workers", str(workers), "--timings"]
        for source in sources:
            command += ["--case", source]
        report, performance = run_child(command, private / "report.json", timeout, result_in_stdout=True)
        verify_loo_golden(report, sources, golden, metadata)
    return {"status": "measured", "golden_status": "PASS", "golden_snapshot": metadata["snapshot_id"],
            "golden_reference_run": metadata["run_id"], "report": report, "performance": performance,
            "pin_wall_seconds": pin_seconds, "bound_input_bytes": bound_bytes}


def evaluate_with_shadow(root, sources, as_of, index, go_tool, expected_sha, workers, timeout):
    # Both processes consume the same frozen files. Python supplies references
    # for comparison only. Counterfactual input preparation belongs to each engine.
    with tempfile.TemporaryDirectory(prefix="v42-loo-shadow-") as tmp:
        private = Path(tmp)
        snapshot, oracle, result = (private / name for name in ("snapshot.json", "oracle.tsv", "report.json"))
        prepare_start = time.monotonic()
        pinned_bytes = shadow.bind_snapshot(root, index, as_of, snapshot)
        snapshot_sha = digest(snapshot)
        pin_seconds = time.monotonic() - prepare_start
        supported = {source for source in sources if SOURCES[source][2]}
        command = [str(go_tool), "source-loo", "--snapshot", str(snapshot), "--snapshot-sha256", snapshot_sha,
                   "--workers", str(workers), "--timings"]
        for source in sources:
            command += ["--case", source]
        def run(source):
            state, metrics = isolated_run(root, source, as_of, index, timeout, go_tool=go_tool,
                                          shadow_reference=True)
            if "requires_builder_hook" not in state:
                name = source or "baseline"
                with (private / f"ref-{name}.tsv").open("x", encoding="ascii") as stream:
                    shadow.write_sets(stream, {key: state[key] for key in shadow.STAGES}, case=name)
            return state, metrics

        reference_start = time.monotonic()
        full, report = evaluate(None, sources, expected_sha=expected_sha, workers=workers, run_measured=run)
        reference_seconds = time.monotonic() - reference_start
        reference_cases = {source for source in supported if report["sources"][source]["status"] == "measured"}
        with oracle.open("xb") as stream:
            for name in ("baseline", *sorted(reference_cases)):
                part = private / f"ref-{name}.tsv"
                with part.open("rb") as ref:
                    shutil.copyfileobj(ref, stream)
                part.unlink()
        try:
            go, perf = run_child([*command, "--oracle", str(oracle), "--oracle-sha256", digest(oracle)],
                                 result, timeout, result_in_stdout=True)
        except ScenarioFailure as exc:
            report["go_shadow"] = exc.row
            for path in (result,):
                if path.is_file():
                    try:
                        failed = read_state(path)
                        report["go_shadow"]["failed_rows"] = {
                            row["case"]: {key: row[key] for key in ("status", "error", "oracle_mismatches") if key in row}
                            for row in [failed["baseline"], *failed["scenarios"]]
                            if row["status"] in ("error", "oracle_mismatch")
                        }
                    except (KeyError, OSError, ValueError, TypeError):
                        pass
            return full, report
        got = {row["case"]: row["status"] for row in go["scenarios"]}
        want = {source: report["sources"][source]["status"] for source in sources}
        baseline_guards = report["baseline"]["guard_status"]
        guards_match = (go["baseline"]["ipv6_guard"] == baseline_guards["unobserved-ipv6-guard"]["status"]
                        and go["baseline"]["global_guard"] == baseline_guards["global-guard"]["status"]) and all(
            row["global_guard"] == report["sources"][row["case"]]["guard_status"]["global-guard"]["status"]
            and row["ipv6_guard"] == report["sources"][row["case"]]["guard_status"]["unobserved-ipv6-guard"]["status"]
            for row in go["scenarios"] if row["case"] in reference_cases
        )
        if (go["baseline"]["status"] != "measured" or go["status"] != "measured"
                or got != want or len(go["scenarios"]) != len(want) or not guards_match):
            report["go_shadow"] = {"status": "error", "reason": "Go status, guard or result mismatch",
                                   "go_statuses": got, "python_statuses": want, "guards_match": guards_match}
            return full, report
        report["go_shadow"] = {"status": "measured",
                               "compared_cases": ["baseline", *sorted(reference_cases)],
                               "reference_wall_seconds": reference_seconds, "pin_wall_seconds": pin_seconds,
                               "performance": perf,
                               "bound_input_bytes": pinned_bytes, "reference_bytes": oracle.stat().st_size,
                               "report": go}
        return full, report

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="completed, verified offline replay workspace (including normalized/ and ris/)")
    parser.add_argument("--expected-dat-sha256", required=True, help="trusted snapshot DAT digest")
    parser.add_argument("--review-as-of", required=True)
    parser.add_argument("--source", action="append", choices=sorted(SOURCES))
    parser.add_argument("--bgp-index-dir", type=Path, help="verified Go BGP index; omit for reference Python")
    parser.add_argument("--go-tool", type=Path, help="pinned offline Go builder for raw extraction/index")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 2))
    parser.add_argument("--scenario-timeout", type=float, default=300)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--compare-go-shadow", action="store_true", help="full independent Python/Go A/B")
    modes.add_argument("--golden-dir", type=Path, help="verify one Go LOO run against a frozen A/B result")
    parser.add_argument("--release-manifest", type=Path, help="verified release manifest for golden identity")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if not 1 <= args.workers <= 32 or not 0 < args.scenario_timeout < float("inf"):
        parser.error("workers must be 1–32 and scenario timeout positive and finite")
    root = args.root.resolve()
    index = args.bgp_index_dir.resolve() if args.bgp_index_dir else None
    if index and not (index / "index-manifest.json").is_file():
        parser.error("missing Go BGP index manifest")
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
    go_tool = args.go_tool.resolve() if args.go_tool else None
    needs_go = bool({"iana-v4", "iana-v6"} & set(selected)) or (index and "ris-raw" in selected)
    if needs_go and (go_tool is None or not go_tool.is_file() or not os.access(go_tool, os.X_OK)):
        parser.error("selected raw scenarios require the pinned executable --go-tool")
    if (args.compare_go_shadow or args.golden_dir) and (
            index is None or go_tool is None or not os.access(go_tool, os.X_OK)):
        parser.error("Go LOO requires the verified index and pinned Go executable")
    if args.golden_dir and (args.release_manifest is None or args.source):
        parser.error("golden mode requires the release manifest and the complete scenario catalog")
    if args.release_manifest and not args.golden_dir:
        parser.error("--release-manifest requires --golden-dir")
    start = time.monotonic()
    if args.golden_dir:
        try:
            report = evaluate_with_golden(root, selected, as_of, index, go_tool, expected,
                                          args.workers, args.scenario_timeout,
                                          args.golden_dir, args.release_manifest)
        except ScenarioFailure as exc:
            report = exc.row
        except (OSError, ValueError, KeyError, TypeError) as exc:
            report = {"status": "error", "reason": str(exc)}
        report.update(schema="v42-source-loo-golden-v1", review_as_of=as_of, engine="go",
                      wall_seconds=round(time.monotonic() - start, 6))
        emit(report, args.output)
        return int(report.get("golden_status") != "PASS")
    try:
        if args.compare_go_shadow:
            full, report = evaluate_with_shadow(root, selected, as_of, index, go_tool, expected,
                                                args.workers, args.scenario_timeout)
        else:
            full, report = evaluate(None, selected, expected_sha=expected, workers=args.workers,
                                    run_measured=lambda source: isolated_run(root, source, as_of, index,
                                                                            args.scenario_timeout,
                                                                            go_tool=go_tool))
    except (ScenarioFailure, ValueError) as exc:
        report = {"schema": "v42-source-loo-v1", "status": "error",
                  "baseline": exc.row if isinstance(exc, ScenarioFailure) else
                  {"status": "error", "error_type": str(exc)},
                  "sources": {}, "engine": "go" if index else "python"}
        emit(report, args.output)
        return 1
    candidates = candidate_metrics(root, full) if full else {}
    for name, row in report["sources"].items():
        plane, files, _ = SOURCES[name]
        inputs = inventory(root, files)
        row.update(plane=plane, inputs=inputs,
                   input_bytes=sum(item["bytes"] for item in inputs if item["bytes"] is not None),
                   missing_inputs=[item["file"] for item in inputs if item["bytes"] is None])
        if name in candidates:
            row["candidate_yield"] = candidates[name]
    report.update(schema="v42-source-loo-v1", review_as_of=as_of,
                  raw_source_isolation_complete=all(
                      report["sources"].get(source, {}).get("status") == "measured"
                      for source in RAW_SOURCES),
                  requires_builder_hook=sorted(name for name, row in report["sources"].items()
                                               if row["status"] == "requires_builder_hook"),
                  scope="materialized-input-boundaries and explicit raw counterfactual preparation",
                  engine="go" if index else "python", workers=args.workers,
                  scenario_timeout_seconds=args.scenario_timeout,
                  wall_seconds=round(time.monotonic() - start, 6),
                  workspace="read-only links" if readonly(root) else "private local copies",
                  memory="Linux wait4 ru_maxrss (KiB), per worker process; not aggregate concurrent RSS")
    emit(report, args.output)
    return int(report.get("go_shadow", {}).get("status") in {"error", "timeout"} or
               any(row["status"] in {"error", "timeout"} or
                   (row["status"] == "measured" and not row["active_invariants_pass"])
                   for row in report["sources"].values()))


def build_execution_metadata(
    *,
    mode: str,
    exit_code: int,
    snapshot_tag: str,
    release_sha: str,
    manifest_sha256: str,
    run_id: str,
    head_sha: str,
    compare_client_verified: bool | None = None,
    golden_manifest_path: Path | None = None,
) -> dict:
    meta = {
        "exit_code": int(exit_code),
        "snapshot_tag": snapshot_tag,
        "release_sha": release_sha,
        "manifest_sha256": manifest_sha256,
        "network_namespace_required": True,
        "run_id": run_id,
        "head_sha": head_sha,
    }
    if mode == "full-ab":
        verified = compare_client_verified is True
        meta["client_parity"] = verified
        meta["client_parity_status"] = "verified" if verified else "failed"
        meta["client_parity_mode"] = "full_ab_compare_client"
        return meta

    snapshot_id = snapshot_tag.removeprefix("geoip-v41-snapshot-")
    hist_ref = f"testdata/golden/{snapshot_id}/manifest.v1.json"
    if golden_manifest_path is not None:
        try:
            gman = json.loads(Path(golden_manifest_path).read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            gman = None
        if isinstance(gman, dict):
            gsnap = gman.get("snapshot_id") or snapshot_id
            grun = gman.get("run_id")
            hist_ref = f"testdata/golden/{gsnap}/manifest.v1.json"
            if grun is not None:
                hist_ref = f"{hist_ref}#run_id={grun}"
    meta["client_parity"] = None
    meta["client_parity_status"] = "not_measured_in_go_only"
    meta["client_parity_mode"] = "deferred_to_full_ab"
    meta["historical_client_parity_ref"] = hist_ref
    return meta


def emit(report, output):
    payload = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if output is None:
        sys.stdout.write(payload)
    else:
        output.write_text(payload, encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--internal-scenario"]:
        raise SystemExit(child_main(sys.argv[2:]))
    raise SystemExit(main())
