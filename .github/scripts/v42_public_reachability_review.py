#!/usr/bin/env python3
"""P7 public advisory review; no production state or signed inbox consumer."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.error import HTTPError

from v41_vpn_exact_probe import parse_exact_targets
import v42_public_cheburcheck as cheburcheck
import v42_public_evidence_correlation as p6
import v42_public_reachability_sources as ooni
import v42_public_review_history as history
import v42_public_rkn_test as rkn

SCRIPTS = Path(__file__).resolve().parent
SCHEMA = "v42-public-reachability-review-v1"
SOURCES = ("GLOBALPING", "VPN_GATE_VOLUNTEER", "OONI", "CHEBURCHECK", "RKN_TEST")
AUXILIARY = {"CHEBURCHECK", "RKN_TEST"}
SCOPES = ("EXACT_IP", "DOMAIN_LEVEL", "Auxiliary only")
BUDGET = {
    "targets": 1, "vpn_connections": 6, "vpn_collection_seconds": 300,
    "vpn_hard_watchdog_seconds": 360, "globalping_tests": 16, "globalping_seconds": 240,
    "ooni_queries": 4, "ooni_rows_per_query": 10, "cheburcheck_queries": 2,
    "rkn_test_queries": 1, "adapter_retries": 0, "history_runs": history.MAX_RUNS,
    "history_seconds": 75, "workflow_minutes": 25, "retention_days": 14,
    "history_retention_days": 3,
}
REGISTRY = {
    "supported": ["GLOBALPING", "VPN_GATE_VOLUNTEER", "OONI"],
    "auxiliary": ["CHEBURCHECK", "RKN_TEST"],
    "research_required": ["RED_ATLAS", "RIPE_ATLAS", "MUDDOG", "MUDFISH_PUBLIC_NODES"],
    "rejected": ["VPN_GATE_MIRRORS_AS_INDEPENDENT", "URBAN_VPN", "VPN_JANTIT",
                 "HOLA", "TUXLER", "MYSTERIUM", "SENTINEL", "PROTON_FREE",
                 "VPNBOOK", "TOR_SNOWFLAKE", "PSIPHON", "UNATTRIBUTED_CONFIGS"],
}
LIMITATIONS = [
    "Public evidence is not attested; reported exit/probe ASN is not access ASN.",
    "VPN Gate and VPN Obratno are one lineage. VPN egress verification is not foreign target control.",
    "Globalping TCP_PING differs from TCP_CONNECT. HTTPS certificate error has priority.",
    "DNS A/AAAA and OONI WEB_CONNECTIVITY are domain level, not IPv6 transport or exact IP proof.",
    "Cheburcheck is aggregated lists; RKN Test is single-operator with unverified naive time.",
    "Auxiliary only is L0, with no contribution to ASN, conflict, control, repeat or independence.",
    "Only matching same-release Globalping history is retained; VPN exit addresses are never published.",
    "L4 may be unattainable with current mechanisms. No automatic routing or maintenance decisions.",
]
REASONS = {
    "NO_APPROVED_TARGETS", "NO_APPROVED_TARGET", "NO_MATCHING_EXTENDED_APPROVAL",
    "INSUFFICIENT_PUBLIC_VANTAGES", "CREATE_PROBE_COUNT_MISMATCH", "POLL_LIMIT",
    "RATE_LIMIT", "HTTP_ERROR", "TIME_BUDGET", "DNS_IP_DIVERGENCE",
    "TARGETS_NOT_AUTHORIZED", "NO_SUPPORTED_PROFILES", "PREPARED", "PREPARE_ERROR",
    "COLLECTION_IN_PROGRESS", "CATALOG_EXHAUSTED", "TIME_BUDGET_EXHAUSTED",
    "TARGET_REACHED", "ATTEMPT_BUDGET_EXHAUSTED", "NAMESPACE_OR_WATCHDOG_FAILED",
    "NOT_APPROVED", "LICENSE_NOT_ACCEPTED", "INVALID_INVENTORY", "INVALID_CLOCK",
    "INCOMPLETE", "API_ERROR", "SCHEMA_OR_PROVENANCE_ERROR", "MIXED_NETWORK_OUTCOMES",
    "REPORTED_METADATA_ONLY", "OBSERVED", "DEADLINE", "STATUS_ONLY",
    "SCHEMA_OR_FRESHNESS_ERROR", "LIST_MATCH_ONLY", "SCHEMA_OR_CONSISTENCY_ERROR",
    "CACHED_UNVERIFIED", "UNVERIFIED_MEASUREMENT_TIME", "NO_RESULTS",
    "ValueError", "OSError", "TypeError", "EOFError", "OverflowError", "HTTPException",
    "RecursionError", "TimeoutError",
}


class SourceFailure(RuntimeError):
    """Fixed internal reason, never includes exception or subprocess text."""


def utcnow():
    return datetime.now(timezone.utc)


def select_target(env, now):
    raw = env.get("V42_APPROVED_PROBE_TARGETS", "")
    if not raw or (len(raw.encode()) <= 8192 and raw.strip() in ("", "[]")):
        return None, "NO_APPROVED_TARGETS"
    try:
        if len(raw.encode()) <= 8192 and json.loads(raw) == []:
            return None, "NO_APPROVED_TARGETS"
        targets = parse_exact_targets(raw.encode())
    except (ValueError, TypeError, RecursionError):
        return None, "INVALID_APPROVED_INVENTORY"
    requested = env.get("TARGET_ID", "")
    if requested:
        matches = [target for target in targets if target["id"] == requested]
        return (matches[0], "APPROVED") if len(matches) == 1 else (None, "TARGET_NOT_APPROVED")
    # Three daily runs with the same target; rotation changes at 04:00 UTC,
    # so the 08:15, 16:15 and following 00:15 windows can share a target.
    ordered = sorted(targets, key=lambda target: target["id"])
    day = (int(now.timestamp()) - 4 * 3600) // 86400
    return ordered[day % len(ordered)], "APPROVED"


def extended_approved(env, target):
    raw = env.get("V42_APPROVED_GLOBALPING_SERVICE_TARGETS", "")
    if not raw or not target["domain"]:
        return False
    try:
        return target in parse_exact_targets(raw.encode())
    except (ValueError, TypeError, RecursionError):
        return False


def optional_approval(name, env, target):
    ident = target["id"]
    host = target["domain"]
    try:
        if name == "OONI":
            if env.get("V42_OONI_NONCOMMERCIAL") != ooni.LICENSE or not host:
                return "SKIPPED", "LICENSE_OR_DOMAIN_NOT_APPROVED"
            item = ooni.approved_target(env.get("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS", ""), ident)
            allowed = item is not None and item["url"] == f"https://{host}/"
        elif name == "CHEBURCHECK":
            if env.get("V42_CHEBURCHECK_LIST_OPT_IN") != "yes":
                return "SKIPPED", "OPTIONAL_OPT_IN_MISSING"
            item = cheburcheck.approved(env.get("V42_APPROVED_CHEBURCHECK_TARGETS", ""), ident)
            allowed = item is not None and item in (target["ip"], host) and bool(item)
        elif name == "RKN_TEST":
            if env.get("V42_RKN_TEST_OPT_IN") != "yes" or not host:
                return "SKIPPED", "OPTIONAL_OPT_IN_MISSING"
            item = rkn.approved(env.get("V42_APPROVED_RKN_TEST_TARGETS", ""), ident)
            allowed = item == host
        else:
            raise ValueError("UNKNOWN_OPTIONAL_SOURCE")
    except (ValueError, TypeError, RecursionError):
        return "UNKNOWN", "INVALID_OPTIONAL_INVENTORY"
    return ("APPROVED", "APPROVED") if allowed else ("SKIPPED", "NO_EXACT_OPTIONAL_APPROVAL")


def command(args, environment, seconds):
    completed = subprocess.run(
        ["timeout", "--signal=TERM", "--kill-after=6s", f"{seconds}s", *map(str, args)],
        env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False,
    )
    if completed.returncode in (124, 137):
        raise TimeoutError("ADAPTER_WATCHDOG")
    if completed.returncode:
        raise SourceFailure("ADAPTER_PROCESS_FAILURE")


def read_report(path):
    return p6.read_artifact(path)


def subprocess_environment(env, target, extended):
    # Only explicit adapter variables and non-secret runner basics. In
    # particular, GH_TOKEN is used exclusively by the read-only history module.
    clean = {key: value for key, value in os.environ.items()
             if key in ("PATH", "HOME", "LANG", "LC_ALL", "RUNNER_TEMP")}
    clean.update(PYTHONNOUSERSITE="1", V42_APPROVED_PROBE_TARGETS=json.dumps([target]))
    for key in ("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS", "V42_OONI_NONCOMMERCIAL",
                "V42_APPROVED_CHEBURCHECK_TARGETS", "V42_CHEBURCHECK_LIST_OPT_IN",
                "V42_APPROVED_RKN_TEST_TARGETS", "V42_RKN_TEST_OPT_IN"):
        clean[key] = env.get(key, "")
    clean["V42_APPROVED_GLOBALPING_SERVICE_TARGETS"] = json.dumps([target]) if extended else ""
    return clean


def collect_vpn(work, report, environment, target, pin):
    private = work / "vpn-private"
    private.mkdir(mode=0o700)
    environment.update(V41_TARGETS_JSON=json.dumps([target]),
                       V41_RELEASE_COMMIT=pin["release_commit"],
                       V41_MANIFEST_SHA256=pin["manifest_sha256"],
                       V41_PROFILE_SOURCE="vpnobratno", V41_MAX_ATTEMPTS="6")
    script = SCRIPTS / "v41_vpn_gate.py"
    flags = ["--work", private, "--report", report]
    try:
        command(["python3", "-B", script, "prepare", *flags], environment, 140)
        if (private / "measure.json").is_file():
            apt = ["sudo", "-n", "apt-get", "-o", "Acquire::Retries=1",
                   "-o", "Acquire::http::Timeout=12", "-o", "Acquire::https::Timeout=12"]
            command([*apt, "update"], environment, 90)
            command([*apt, "install", "--yes", "--no-install-recommends",
                     "openvpn", "iproute2", "iptables", "slirp4netns"], environment, 90)
            command(["python3", "-B", SCRIPTS / "v41_vpn_watchdog_preflight.py"], environment, 20)
            # Reuse the original namespace/killswitch/watchdog unchanged. The
            # outer timeout leaves time for the wrapper's namespace cleanup.
            command(["sudo", "-n", "bash", SCRIPTS / "v41_vpn_netns_exec.sh", "--",
                     "timeout", "--signal=TERM", "--kill-after=6s", "360s",
                     "python3", "-B", script, "measure", *flags], environment, 400)
        return read_report(report)
    finally:
        # Private profile data never enters the upload directory, even when
        # preparation or namespace cleanup fails.
        command(["sudo", "-n", "rm", "-rf", "--", private], environment, 15)


def collect_source(name, target, env, work, pin, extended):
    environment = subprocess_environment(env, target, extended)
    path = work / (name.lower() + ".json")
    if name == "VPN_GATE_VOLUNTEER":
        return collect_vpn(work, path, environment, target, pin)
    scripts = {
        "GLOBALPING": ("v42_public_globalping.py", 240),
        "OONI": ("v42_public_reachability_sources.py", 60),
        "CHEBURCHECK": ("v42_public_cheburcheck.py", 25),
        "RKN_TEST": ("v42_public_rkn_test.py", 55),
    }
    script, seconds = scripts[name]
    command(["python3", "-B", SCRIPTS / script, "--target-id", target["id"],
             "--report", path], environment, seconds)
    return read_report(path)


def validated_artifact(name, raw, target, pin, extended):
    schemas = {"GLOBALPING": {"v42-public-globalping-v1", "v42-public-globalping-v2"},
               "VPN_GATE_VOLUNTEER": {2}, "OONI": {"v42-external-public-reachability-v1"},
               "CHEBURCHECK": {"v42-cheburcheck-advisory-v1"},
               "RKN_TEST": {"v42-rkn-test-advisory-v1"}}
    if (not p6.safe_envelope(raw) or raw.get("schema") not in schemas[name]
            or raw.get("status") not in ("OBSERVED", "UNKNOWN", "SKIPPED", "COMPLETED")):
        raise ValueError("SOURCE_ENVELOPE_OR_SCHEMA")
    if len(p6.canonical(raw).encode("ascii")) > p6.MAX_BYTES:
        raise ValueError("SOURCE_ARTIFACT_LIMIT")
    if name == "GLOBALPING":
        if raw.get("target") is None and raw["status"] == "SKIPPED":
            p6.normalize(raw)
            return raw, []
        if extended is False and raw["schema"] == "v42-public-globalping-v2":
            raise ValueError("EXTENDED_NOT_APPROVED")
        raw = history.project_globalping(raw, target, extended)
    rows = p6.normalize(raw)
    if name == "VPN_GATE_VOLUNTEER" and rows:
        snapshot = raw.get("snapshot")
        if not isinstance(snapshot, dict) or any(snapshot.get(k) != v for k, v in pin.items()):
            raise ValueError("VPN_SNAPSHOT_MISMATCH")
    for row in rows:
        if bool(row["auxiliary"]) != (name in AUXILIARY):
            raise ValueError("SOURCE_SCOPE_MISMATCH")
        if not row["auxiliary"] and row["target_id"] != target["id"]:
            raise ValueError("OBSERVATION_TARGET_ID")
        if row["target_scope"] == "EXACT_IP":
            if row["target_ip"] != target["ip"]:
                raise ValueError("OBSERVATION_EXACT_IP")
            if not row["auxiliary"] and row["target_domain"] != (target["domain"] or None):
                raise ValueError("OBSERVATION_EXACT_HOST")
            if not row["auxiliary"] and row["target_port"] != 443:
                raise ValueError("OBSERVATION_PORT")
        elif row["target_scope"] == "DOMAIN_LEVEL":
            if not target["domain"] or row["target_domain"] != target["domain"] or row["target_ip"] is not None:
                raise ValueError("OBSERVATION_DOMAIN")
        else:
            raise ValueError("OBSERVATION_SCOPE")
    return raw, rows


def source_state(raw, count):
    reason = raw.get("reason")
    queries = raw.get("queries", [])
    if raw.get("http_status") == 429 or (isinstance(queries, list) and any(
        isinstance(query, dict) and query.get("reason") == "RATE_LIMIT" for query in queries
    )):
        reason = "RATE_LIMIT"
    if not isinstance(reason, str) or reason not in REASONS:
        reason = "OBSERVED" if raw["status"] == "OBSERVED" else "ADAPTER_OTHER_REASON"
    return {"status": raw["status"], "reason": reason, "observations": count}


def reason_counts(items):
    return dict(sorted(Counter(row["reason"] for row in items).items()))


def redact_observation(row):
    # ASN/country and public measurement UID are metadata, not physical
    # subscriber identity. Never publish exit IPs, names, resolver addresses,
    # raw API response fields or OpenVPN data.
    keys = ("schema_version", "source", "upstream_source", "measurement_id",
            "observed_at", "observation_end", "target_id", "target_scope",
            "country", "reported_asn", "access_asn", "measurement_type", "result",
            "artifact_digest", "http_status", "auxiliary", "adapter_validated")
    result = {key: row[key] for key in keys}
    if row["auxiliary"]:
        result.update(level="L0", reasons=["AUXILIARY_ONLY", "NO_VERIFIED_MEASUREMENT_TIME"])
    return result


def summarize_group(group):
    keys = ("target_id", "target_scope", "measurement_type", "level", "status",
            "unique_reported_asns", "independent_mechanisms", "mechanisms",
            "foreign_control", "ru_result", "reasons")
    result = {key: group[key] for key in keys}
    result.update(
        repeated=group["level"] in ("L3", "L4"),
        windows=[{"start": w["start"], "end": w["end"],
                  "ru_reported_asns": w["ru_reported_asns"],
                  "foreign_control": w["foreign_control"] is not None}
                 for w in group["windows"]],
        rejected=len(group["rejected"]), deduplicated=len(group["deduplicated"]),
        rejected_reasons=reason_counts(group["rejected"]),
        deduplicated_reasons=reason_counts(group["deduplicated"]),
    )
    return result


def base_report(now, reason):
    return {
        "schema": SCHEMA, "evidence_schema": p6.SCHEMA, "correlation_schema": p6.REPORT_SCHEMA,
        **p6.SAFETY, "mode": "PUBLIC_DIAGNOSTIC_ONLY", "as_of": now.isoformat(),
        **p6.freshness_summary([], now),
        "status": "SKIPPED", "reason": reason, "snapshot": None, "target": None,
        "extended_globalping": "NOT_APPROVED",
        "sources": {name: {"status": "SKIPPED", "reason": reason, "observations": 0}
                    for name in SOURCES},
        "history": {"status": "SKIPPED", "artifacts": 0},
        "counts": {scope: {"observations": 0, "rejected": 0, "deduplicated": 0}
                   for scope in SCOPES},
        "groups": [], "observations": [], "auxiliary": [], "input_artifact_digests": [],
        "rejected_artifacts": 0, "unique_reported_asns": 0, "confirmed_access_networks": 0,
        "budgets": BUDGET, "registry": REGISTRY, "limitations": LIMITATIONS,
        "parameters": {"max_age_hours": 48, "repeat_hours": 6, "control_minutes": 30,
                       "freshness_ttl_hours": p6.FRESHNESS_TTL_HOURS.copy(), "max_clock_skew_seconds": 0},
        "recommendation": "Manual review only; no change to DIRECT/PROXY, HOLD or registries.",
        "ooni_attribution": {"name": "Open Observatory of Network Interference",
                             "license": "CC-BY-NC-SA-4.0", "url": ooni.LICENSE_URL},
    }


def review(env, work, *, clock=utcnow, pin_loader=history.load_release_pin,
           collector=collect_source, history_loader=history.load_history):
    now = clock()
    target, reason = select_target(env, now)
    report = base_report(now, reason)
    source_sha = env.get("GITHUB_SHA", "")
    run_id = env.get("GITHUB_RUN_ID", "")
    report["source_commit"] = source_sha if history.SHA.fullmatch(source_sha) else None
    report["run_id"] = run_id if history.RUN.fullmatch(run_id) else None
    if target is None:
        if reason == "INVALID_APPROVED_INVENTORY":
            report["status"] = "UNKNOWN"
        return report, None
    report.update(status="UNKNOWN", reason="RELEASE_PIN_UNAVAILABLE",
                  target={"target_id": target["id"], "target_scopes":
                          ["EXACT_IP", "DOMAIN_LEVEL"] if target["domain"] else ["EXACT_IP"]})
    try:
        pin = pin_loader(env)
        if not history.valid_identity(pin, "1", "0" * 40):
            raise ValueError("INVALID_PIN")
    except Exception:
        # Do not expose error text (it may contain a URL or token). No active
        # collection can proceed without a verifiable release reference.
        return report, None
    report["snapshot"] = pin
    report["reason"] = "INSUFFICIENT_OR_CONFLICTING_EVIDENCE"
    extended = extended_approved(env, target)
    report["extended_globalping"] = "APPROVED" if extended else "NOT_APPROVED"
    artifacts, saved, gp_rows = [], None, []
    for name in SOURCES:
        if name not in ("GLOBALPING", "VPN_GATE_VOLUNTEER"):
            state, reason = optional_approval(name, env, target)
            if state != "APPROVED":
                report["sources"][name] = {"status": state, "reason": reason, "observations": 0}
                continue
        try:
            raw = collector(name, target, env, work, pin, extended)
            artifact, rows = validated_artifact(name, raw, target, pin, extended)
            report["sources"][name] = source_state(raw, len(rows))
            artifacts.append(artifact)
            if name == "GLOBALPING" and rows:
                gp_rows = rows
                saved = history.history_document(raw, target, pin, extended,
                                                 env.get("GITHUB_RUN_ID", ""),
                                                 env.get("GITHUB_SHA", ""))
        except HTTPError as exc:
            report["sources"][name] = {"status": "UNKNOWN", "reason": (
                "RATE_LIMIT" if exc.code == 429 else "HTTP_ERROR"), "observations": 0}
        except TimeoutError:
            report["sources"][name] = {"status": "UNKNOWN", "reason": "TIME_BUDGET", "observations": 0}
        except SourceFailure as exc:
            report["sources"][name] = {"status": "UNKNOWN", "reason": (
                "ADAPTER_PROCESS_FAILURE" if str(exc) == "ADAPTER_PROCESS_FAILURE" else "ADAPTER_ERROR"),
                "observations": 0}
        except Exception:
            report["sources"][name] = {"status": "UNKNOWN", "reason": "SCHEMA_OR_ADAPTER_ERROR",
                                       "observations": 0}

    if gp_rows:
        try:
            prior, state = history_loader(env, target, pin, extended, clock())
            if not isinstance(prior, list) or len(prior) > history.MAX_RUNS:
                raise ValueError("HISTORY_BUDGET")
            if state not in ("AVAILABLE", "PARTIAL", "NO_COMPATIBLE_HISTORY", "UNAVAILABLE"):
                raise ValueError("HISTORY_STATUS")
            verified = [history.project_globalping(item, target, extended, projected=True) for item in prior]
            artifacts.extend(verified)
            report["history"] = {"status": state, "artifacts": len(verified)}
        except Exception:
            report["history"] = {"status": "UNKNOWN", "artifacts": 0}
    now = clock()
    report["as_of"] = now.isoformat()
    report.update(p6.freshness_summary([], now))
    try:
        correlation = p6.correlate(artifacts, now)
    except Exception:
        report["reason"] = "CORRELATION_LIMIT_OR_SCHEMA"
        return report, None
    report["input_artifact_digests"] = sorted(p6.digest(item) for item in artifacts)
    report["rejected_artifacts"] = len(correlation["rejected_artifacts"])
    for key in ("effective_as_of", "fresh_observation_count", "stale_observation_count",
                "invalid_timestamp_count", "freshness_rejection_reasons"):
        report[key] = correlation[key]
    asns = set()
    for row in correlation["observations"]:
        scope = "Auxiliary only" if row["auxiliary"] else row["target_scope"]
        report["counts"][scope]["observations"] += 1
        summary = redact_observation(row)
        summary["freshness_status"] = p6.freshness_reason(row, now) or "FRESH"
        if row["auxiliary"]:
            report["auxiliary"].append(summary)
        else:
            report["observations"].append(summary)
            if p6.rejection(row, now) is None:
                asns.add(row["reported_asn"])
    report["unique_reported_asns"] = len(asns)
    for group in correlation["groups"]:
        summary = summarize_group(group)
        report["groups"].append(summary)
        for key in ("rejected", "deduplicated"):
            report["counts"][group["target_scope"]][key] += summary[key]
    # A failed attempted non-auxiliary source is explicit UNKNOWN at report
    # level; still keep the other groups' independent diagnostic statuses.
    failed = any(report["sources"][name]["status"] == "UNKNOWN" for name in SOURCES if name not in AUXILIARY)
    if correlation["status"] == "CORROBORATED_PUBLIC_EVIDENCE" and not failed:
        report.update(status=correlation["status"], reason="PUBLIC_EVIDENCE_ONLY")
    return report, saved


def markdown(report):
    lines = ["# P7 public reachability review (advisory only)", "",
             f"Status: **{report['status']}** ({report['reason']})",
             f"Reference UTC: {report['as_of']}",
             f"Freshness: fresh={report['fresh_observation_count']}, "
             f"stale={report['stale_observation_count']}, invalid={report['invalid_timestamp_count']}",
             "Routing verdict: UNKNOWN; attested: false; signed quorum: false.", ""]
    if report["snapshot"]:
        lines.extend([f"Release commit: {report['snapshot']['release_commit']}",
                      f"Manifest SHA-256: {report['snapshot']['manifest_sha256']}", ""])
    if report["target"]:
        lines.append(f"Approved target ID: {report['target']['target_id']}")
    lines.extend([f"Globalping extended opt-in: {report['extended_globalping']}",
                  f"History: {report['history']['status']} ({report['history']['artifacts']} artifacts)",
                  "", "| Source | Status | Reason | Rows |", "| --- | --- | --- | ---: |"])
    for name, state in report["sources"].items():
        lines.append(f"| {name} | {state['status']} | {state['reason']} | {state['observations']} |")
    lines.extend(["", "| Scope | Observations | Rejected refs | Deduplicated refs |",
                  "| --- | ---: | ---: | ---: |"])
    for scope, counts in report["counts"].items():
        lines.append(f"| {scope} | {counts['observations']} | {counts['rejected']} | {counts['deduplicated']} |")
    lines.extend(["", f"Validated reported ASNs (not access ASNs): {report['unique_reported_asns']}",
                  f"Confirmed subscriber networks: {report['confirmed_access_networks']}",
                  f"Rejected artifacts: {report['rejected_artifacts']}", "",
                  "| Scope | Protocol | Level | Status | RU ASNs | Mechanisms | Control | Repeat |",
                  "| --- | --- | --- | --- | ---: | ---: | --- | --- |"])
    for group in report["groups"]:
        fields = ("target_scope", "measurement_type", "level", "status", "unique_reported_asns",
                  "independent_mechanisms", "foreign_control", "repeated")
        lines.append("| " + " | ".join(str(group[key]) for key in fields) + " |")
    for group in report["groups"]:
        lines.append(f"\n{group['target_scope']} / {group['measurement_type']}: " + ", ".join(group["reasons"]))
    lines.extend(["", "OONI metadata: Open Observatory of Network Interference, CC-BY-NC-SA-4.0.",
                  ooni.LICENSE_URL, "", report["recommendation"], ""])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="v42-public-private-", dir=os.environ.get("RUNNER_TEMP"),
                                     ignore_cleanup_errors=True) as directory:
        report, saved = review(os.environ, Path(directory))
    (args.output_dir / "review.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    (args.output_dir / "review.md").write_text(markdown(report), encoding="utf-8")
    if saved is not None:
        raw = (p6.canonical(saved) + "\n").encode("ascii")
        if len(raw) <= history.MAX_JSON:
            (args.output_dir / "history.json").write_bytes(raw)


if __name__ == "__main__":
    main()
