#!/usr/bin/env python3
"""Offline public observation correlation; never a production or signed RF input."""

import argparse
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from itertools import combinations
from pathlib import Path

SCHEMA = "v42-public-observation-v1"
REPORT_SCHEMA = "v42-public-evidence-correlation-v1"
# Preserve the P6/P7 inclusive 48-hour contract for every admitted
# public measurement protocol. None explicitly means no verified
# measurement clock / no admitted adapter; never invent a TTL or vote.
FRESHNESS_TTL_HOURS = {
    "GLOBALPING": 48,  # TCP_PING, HTTPS_HEAD, DNS_A, DNS_AAAA
    "VPN_GATE_VOLUNTEER": 48,  # VPN Gate and VPN Obratno, all stages
    "OONI_API": 48,
    "CHEBURCHECK": None,
    "RKN_TEST": None,
    "RED_ATLAS": None,
    "RIPE_ATLAS": None,
}
TTL = timedelta(hours=FRESHNESS_TTL_HOURS["GLOBALPING"])
REPEAT = timedelta(hours=6)
CONTROL = timedelta(minutes=30)
MAX_ARTIFACTS = 128
MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 4096
MAX_GROUP_ROWS = 256
ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
LINEAGES = {"GLOBALPING", "VPN_GATE_VOLUNTEER", "OONI_PROBE"}
SAFETY = {"attested": False, "eligible_for_signed_quorum": False,
          "routing_verdict": "UNKNOWN", "production_mutation": False}
POSITIVE_CONTROL = {"TCP_REPLY_OBSERVED", "TCP_CONNECTED", "TLS_HANDSHAKE_VERIFIED",
                    "HTTP_RESPONSE_OBSERVED", "DNS_ANSWER", "NO_ANOMALY_REPORTED"}
GROUP_FIELDS = ("target_id", "target_scope", "target_ip", "target_domain",
                "target_port", "measurement_type")


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def stamp(value):
    parsed = timestamp(value)
    return parsed.isoformat() if parsed else None


def asn(value):
    return (value if type(value) is int and 0 < value < 0xffffffff
            and value not in (23456, 65535) and not 64512 <= value <= 65534
            and not 4200000000 <= value <= 4294967294 else None)


def country(value):
    return (value if isinstance(value, str) and re.fullmatch("[A-Z]{2}", value)
            and value not in ("XX", "ZZ") else None)


def ident(value):
    return value if isinstance(value, str) and ID.fullmatch(value) else None


def domain(value):
    return value if isinstance(value, str) and len(value) <= 253 and HOST.fullmatch(value) else None


def address(value):
    try:
        ip = ipaddress.ip_address(value)
        if (isinstance(value, str) and str(ip) == value and ip.is_global
                and not ip.is_multicast and not ip.is_reserved
                and getattr(ip, "ipv4_mapped", None) is None
                and getattr(ip, "scope_id", None) is None):
            return value
    except ValueError:
        pass
    return None


def network(value):
    if isinstance(value, str) and 0 < len(value.strip()) <= 160 and value.isprintable():
        return " ".join(value.split()).casefold()
    return None


def objects(value, limit):
    if (not isinstance(value, list) or len(value) > limit
            or any(not isinstance(row, dict) for row in value)):
        raise ValueError("INVALID_ROW_COLLECTION")
    return value


def safe_envelope(report):
    return (isinstance(report, dict) and report.get("attested") is False
            and report.get("eligible_for_signed_quorum") is False
            and report.get("routing_verdict") == "UNKNOWN"
            and (report.get("classification") == "PUBLIC_DIAGNOSTIC_ONLY"
                 or report.get("mode") == "PUBLIC_DIAGNOSTIC_ONLY"))


def observation(source, lineage, artifact, target, kind, scope, result, *,
                mid=None, start=None, end=None, cc=None, reported_asn=None,
                name=None, network_class="unknown", exit_ip=None, valid=False,
                auxiliary=False, provenance=None, http_status=None):
    ip = address(target.get("ip")) if scope == "EXACT_IP" else None
    host = domain(target.get("domain"))
    port = target.get("port") if type(target.get("port")) is int else None
    target_id = ident(target.get("id"))
    return {
        "schema_version": SCHEMA, "source": source, "upstream_source": lineage,
        "measurement_id": ident(mid), "observed_at": stamp(start),
        "target_id": target_id, "target_ip": ip, "target_domain": host,
        "target_port": port, "target_scope": scope, "country": country(cc),
        "reported_asn": asn(reported_asn), "access_asn": None,
        "network_identity": network(name), "network_classification": network_class,
        "measurement_type": kind, "result": result, "artifact_digest": artifact,
        "provenance": provenance or {}, "observation_end": stamp(end),
        "exit_ip": address(exit_ip), "ipv6_transport": "NOT_TESTED",
        "http_status": http_status, "auxiliary": auxiliary,
        "adapter_validated": bool(valid and target_id and
                                  (ip if scope == "EXACT_IP" else host)),
    }


def http_result(outcome, code, certificate):
    # Globalping uses rejectUnauthorized=false; a response never overrides TLS.
    if outcome == "CERTIFICATE_ERROR" or certificate is False:
        return "CERTIFICATE_ERROR"
    if certificate is not True or type(code) is not int or not 100 <= code <= 599:
        return "UNKNOWN"
    if code in (403, 451):
        return f"HTTP_{code}_OBSERVED"
    if 300 <= code < 400:
        return "HTTP_REDIRECT_OBSERVED"
    if 400 <= code < 500:
        return "HTTP_CLIENT_ERROR_OBSERVED"
    if 500 <= code <= 599:
        return "HTTP_SERVER_ERROR_OBSERVED"
    return "HTTP_RESPONSE_OBSERVED" if code >= 200 else "HTTP_INFORMATIONAL_OBSERVED"


def globalping(report, artifact):
    if report.get("source") != "globalping":
        raise ValueError("GLOBALPING_SOURCE_MISMATCH")
    target = report.get("target")
    if target is None and report.get("status") == "SKIPPED":
        return []
    if not isinstance(target, dict):
        raise ValueError("INVALID_GLOBALPING_TARGET")
    extended = report["schema"] == "v42-public-globalping-v2"
    batches = [{
        "kind": "TCP_PING", "scope": "EXACT_IP",
        "measurement_id": report.get("measurement_id"),
        "created_at": report.get("measurement_created_at_utc"),
        "updated_at": report.get("measurement_updated_at_utc"),
        "status": report.get("tcp_status" if extended else "status"),
        "observations": report.get("observations", []),
    }]
    if extended:
        batches.extend(objects(report.get("service_measurements", []), 3))
    rows = []
    for batch in batches:
        raw_kind = batch.get("kind")
        kind = {"TCP_PING": "TCP_PING", "HTTPS": "HTTPS_HEAD",
                "DNS_A": "DNS_A", "DNS_AAAA": "DNS_AAAA"}.get(raw_kind)
        scope = "DOMAIN_LEVEL" if kind in ("DNS_A", "DNS_AAAA") else "EXACT_IP"
        if not kind or batch.get("scope") != scope:
            raise ValueError("GLOBALPING_SCOPE_MISMATCH")
        endpoint = dict(target)
        if scope == "DOMAIN_LEVEL":
            # DNS adapter does not disclose a resolver endpoint or transport port.
            endpoint.update(ip=None, port=None)
        for row in objects(batch.get("observations", []), 4):
            outcome = row.get("outcome")
            result = "UNKNOWN"
            valid = batch.get("status") == "OBSERVED"
            code = None
            if kind == "TCP_PING":
                if outcome in ("TCP_REPLY_OBSERVED", "NO_TCP_REPLY_OBSERVED"):
                    result = outcome
            elif kind == "HTTPS_HEAD":
                code = row.get("http_status")
                code = code if type(code) is int and 200 <= code <= 599 else None
                if outcome in ("CERTIFICATE_ERROR", "HTTP_RESPONSE_OBSERVED", "HTTP_REDIRECT_OBSERVED"):
                    result = http_result(outcome, code, row.get("certificate_hostname_and_trust_reported"))
                    valid = (valid and row.get("complete") is True and
                             row.get("destination_ip") == target.get("ip") and
                             row.get("requested_hostname") == target.get("domain") and
                             row.get("tcp_connected") is True and row.get("tls_handshake_observed") is True
                             and code is not None and
                             row.get("redirect_response") is (300 <= code < 400))
                elif outcome in ("TLS_FAILURE_OR_TIMEOUT", "TIMEOUT_SUSPECTED", "DNS_FAILURE"):
                    result = outcome
                    valid = False
            elif outcome in ("DNS_ANSWER", "DNS_NO_DATA", "DNS_FAILURE"):
                result = outcome
                valid = (valid and row.get("complete") is True and
                         row.get("record_type") == kind[4:] and
                         row.get("ipv6_transport") == "NOT_TESTED"
                         and row.get("dns_status") == 0
                         and type(row.get("answer_count")) is int
                         and 0 <= row["answer_count"] <= 256
                         and ((outcome == "DNS_ANSWER" and row["answer_count"] > 0)
                              or (outcome == "DNS_NO_DATA" and row["answer_count"] == 0)))
            lineage = ("GLOBALPING" if row.get("upstream_source", "GLOBALPING") == "GLOBALPING"
                       and report.get("upstream_source", "GLOBALPING") == "GLOBALPING" else None)
            cc = country(row.get("country"))
            rows.append(observation(
                "GLOBALPING", lineage, artifact, endpoint, kind, scope, result,
                mid=batch.get("measurement_id"), start=batch.get("created_at"),
                end=batch.get("updated_at"), cc=cc, reported_asn=row.get("reported_asn"),
                name=row.get("network"), network_class="eyeball" if cc == "RU" else "unknown",
                valid=valid and cc in ("RU", "DE") and bool(network(row.get("network")))
                and bool(ident(batch.get("measurement_id"))) and target.get("port") == 443,
                provenance={"identity": "REPORTED_PROBE_METADATA", "batch_status": batch.get("status"),
                            "time_basis": "API_MEASUREMENT_INTERVAL",
                            "probe_ip_disclosed": False,
                            "dns_approved_ipv4_present": row.get("approved_ipv4_present")
                            if kind == "DNS_A" and type(row.get("approved_ipv4_present")) is bool else None,
                            "dns_answer_count": row.get("answer_count")
                            if kind in ("DNS_A", "DNS_AAAA") and
                            type(row.get("answer_count")) is int else None}, http_status=code))
    return rows


def vpn_identity(attempt):
    before, after = attempt.get("preflight"), attempt.get("postflight")
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None, None, None, None, False
    ip = address(before.get("ipv4"))
    number = asn(before.get("asn"))
    start, end = timestamp(before.get("checked_at")), timestamp(after.get("checked_at"))
    lineage = attempt.get("provenance")
    valid = (attempt.get("status") == "VERIFIED" and ip is not None and number is not None
             and attempt.get("exit_ip") == ip and attempt.get("reported_asn") == number
             and start is not None and end is not None and start <= end
             and end - start <= timedelta(minutes=5)
             and all(v.get("ipv4") == ip and asn(v.get("asn")) == number
                     and v.get("country") == "RU" and v.get("https_status") == 200
                     and v.get("agreeing_sources") == 2
                     and isinstance(v.get("metadata_sources"), list)
                     and len(v["metadata_sources"]) == 2
                     and all(isinstance(s, str) for s in v["metadata_sources"])
                     and len(set(v["metadata_sources"])) == 2
                     and v.get("metadata_lineage") == "UNVERIFIED" for v in (before, after))
             and isinstance(lineage, dict) and lineage.get("lineage") == "VPN_GATE_VOLUNTEER"
             and lineage.get("catalog") in ("vpngate", "vpnobratno")
             and lineage.get("attested") is False and lineage.get("access_asn") is None
             and lineage.get("access_class") == "VPN_RELAY")
    return ip, number, before.get("checked_at"), after.get("checked_at"), valid


def vpn(report, artifact):
    targets = objects(report.get("targets", []), 6)
    attempts = objects(report.get("attempts", []), 6)
    rows = []
    for attempt in attempts:
        ip, number, start, end, verified = vpn_identity(attempt)
        provenance = attempt.get("provenance")
        provenance = provenance if isinstance(provenance, dict) else {}
        catalog = provenance.get("catalog")
        lineage = ("VPN_GATE_VOLUNTEER" if provenance.get("lineage") == "VPN_GATE_VOLUNTEER"
                   and catalog in ("vpngate", "vpnobratno") else None)
        for row in objects(attempt.get("targets", []), 6):
            bound = any(all(t.get(k) == row.get(k) for k in ("id", "ip", "domain", "port"))
                        for t in targets)
            valid = (verified and bound and row.get("port") == 443 and row.get("errors") == {}
                     and row.get("ipv6_transport") == "NOT_TESTED")
            tcp = {"TCP_OK": "TCP_CONNECTED", "TCP_TIMEOUT": "TCP_TIMEOUT"}.get(row.get("tcp"), "UNKNOWN")
            stages = [("TCP_CONNECT", "EXACT_IP", tcp, None)]
            if domain(row.get("domain")):
                dns = row.get("dns")
                stages.append(("DNS_SYSTEM", "DOMAIN_LEVEL",
                               dns if dns in ("DNS_ANSWER", "DNS_NO_ANSWER") else "UNKNOWN", None))
                tls_ok = row.get("tls") == "TLS_OK" and tcp == "TCP_CONNECTED"
                stages.append(("TLS_HANDSHAKE", "EXACT_IP",
                               "TLS_HANDSHAKE_VERIFIED" if tls_ok else "UNKNOWN", None))
                code = row.get("http_status")
                http = row.get("http")
                consistent = (type(code) is int and
                              http == ("REDIRECT_REJECTED" if 300 <= code < 400 else "HTTP_OK"))
                outcome = http_result(http, code, tls_ok) if tls_ok and consistent else "UNKNOWN"
                stages.append(("HTTPS_HEAD", "EXACT_IP", outcome,
                               code if type(code) is int and 100 <= code <= 599 else None))
            for kind, scope, outcome, code in stages:
                endpoint = dict(row)
                if scope == "DOMAIN_LEVEL":
                    endpoint.update(ip=None, port=None)
                rows.append(observation(
                    "VPN_GATE_VOLUNTEER", lineage, artifact, endpoint, kind, scope, outcome,
                    start=start, end=end, cc="RU" if verified else None, reported_asn=number,
                    network_class="volunteer_vpn", exit_ip=ip, valid=valid,
                    provenance={"catalog": catalog if catalog in ("vpngate", "vpnobratno") else None,
                                "identity": "PRE_POST_EXIT_AGREEMENT",
                                "metadata_lineage": "UNVERIFIED",
                                "independent_metadata_lineages": 0,
                                "time_basis": "PRE_POST_INTERVAL",
                                "measurement_id_disclosed": False}, http_status=code))
    return rows


def ooni(report, artifact):
    rows = []
    queries = objects(report.get("queries", []), 4)
    attribution = report.get("data_attribution")
    license_ok = (isinstance(attribution, dict) and attribution.get("license") == "CC-BY-NC-SA-4.0"
                  and attribution.get("OONI") == "Open Observatory of Network Interference"
                  and attribution.get("license_url") == "https://github.com/ooni/license/blob/master/data/LICENSE.md")
    complete = bool(queries) and all(q.get("status") == "OBSERVED" for q in queries)
    for row in objects(report.get("observations", []), 40):
        host = domain(row.get("domain"))
        lineage = "OONI_PROBE" if row.get("upstream_source") == "OONI_PROBE" else None
        outcome = row.get("outcome")
        valid = (complete and license_ok and row.get("source") == "OONI_API"
                 and row.get("provenance") == "OONI_MEASUREMENT_METADATA"
                 and row.get("test_name") == "web_connectivity"
                 and row.get("target_type") == "DOMAIN_LEVEL" and row.get("destination_ip") is None
                 and host is not None and row.get("target_url") == f"https://{host}/"
                 and row.get("target_id") == report.get("target_id")
                 and bool(ident(row.get("measurement_id")))
                 and any(q.get("country") == row.get("reported_country")
                         and q.get("asn") == row.get("reported_asn") for q in queries))
        if outcome not in ("NO_ANOMALY_REPORTED", "ANOMALY_REPORTED", "CONFIRMED_ANOMALY_REPORTED"):
            outcome = "UNKNOWN"
        rows.append(observation(
            "OONI_API", lineage, artifact,
            {"id": row.get("target_id"), "domain": host, "port": 443},
            "WEB_CONNECTIVITY", "DOMAIN_LEVEL", outcome, mid=row.get("measurement_id"),
            start=row.get("observed_at"), end=row.get("observed_at"),
            cc=row.get("reported_country"), reported_asn=row.get("reported_asn"), valid=valid,
            provenance={"identity": "REPORTED_OONI_METADATA", "time_basis": "MEASUREMENT_START",
                        "attribution": {"OONI": "Open Observatory of Network Interference",
                                        "license": "CC-BY-NC-SA-4.0",
                                        "license_url": "https://github.com/ooni/license/blob/master/data/LICENSE.md"}
                        if license_ok else None}))
    return rows


def auxiliary(report, artifact):
    row = report.get("observation")
    if row is None:
        return []
    if not isinstance(row, dict):
        raise ValueError("INVALID_AUXILIARY_ROW")
    chebur = report["schema"] == "v42-cheburcheck-advisory-v1"
    source = "CHEBURCHECK" if chebur else "RKN_TEST"
    lineage = "CHEBURCHECK_AGGREGATED_LISTS" if chebur else "RKN_TEST_SINGLE_OPERATOR_PROXY"
    if row.get("source") != source or row.get("upstream_source") != lineage:
        raise ValueError("AUXILIARY_SOURCE_MISMATCH")
    exact = chebur and row.get("target_type") == "EXACT_IP_LIST_LOOKUP"
    scope = "EXACT_IP" if exact else "DOMAIN_LEVEL"
    if chebur:
        kind = "AGGREGATED_LIST_LOOKUP"
        match = row.get("blocked_list_match")
        result = ("LIST_MATCH_REPORTED" if match is True else
                  "NO_LIST_MATCH_REPORTED" if match is False else "UNKNOWN")
    else:
        kind = "REPORTED_DOMAIN_DIAGNOSTIC"
        status = row.get("reported_status")
        result = "REPORTED_" + status.upper() if status in ("available", "blocked", "partial") else "UNKNOWN"
    # Current artifacts omit target_id; do not infer it from a hostname or IP.
    target = {"ip": row.get("target") if exact else None, "domain": None if exact else row.get("target")}
    obs = observation(
        source, lineage, artifact, target, kind, scope, result, network_class="web_checker",
        cc=row.get("reported_country") if not chebur else None, auxiliary=True,
        provenance={"identity": "UNVERIFIED_PROVIDER_REPORT", "time_basis": "NO_MEASUREMENT_TIME",
                    "reported_checked_at": row.get("reported_checked_at") if
                    isinstance(row.get("reported_checked_at"), str) and
                    len(row["reported_checked_at"]) <= 64 else None,
                    "reported_ip_not_bound": address(row.get("reported_ip")) if not chebur else None,
                    "cached": row.get("cached") if type(row.get("cached")) is bool else None})
    obs.update(level="L0", reasons=["AUXILIARY_ONLY", "NO_VERIFIED_MEASUREMENT_TIME"])
    return [obs]


def normalize(report):
    if not safe_envelope(report):
        raise ValueError("NOT_PUBLIC_DIAGNOSTIC_ENVELOPE")
    artifact = digest(report)
    schema = report.get("schema")
    if report.get("status") == "SKIPPED":
        if (report.get("observations") or report.get("attempts") or report.get("observation")
                or report.get("service_measurements")):
            raise ValueError("SKIPPED_ARTIFACT_WITH_OBSERVATIONS")
        if schema in ("v42-public-globalping-v1", "v42-public-globalping-v2", 2,
                      "v42-external-public-reachability-v1", "v42-cheburcheck-advisory-v1",
                      "v42-rkn-test-advisory-v1"):
            return []
    if schema in ("v42-public-globalping-v1", "v42-public-globalping-v2"):
        return globalping(report, artifact)
    if schema == 2 and type(schema) is int:
        return vpn(report, artifact)
    if schema == "v42-external-public-reachability-v1":
        return ooni(report, artifact)
    if schema in ("v42-cheburcheck-advisory-v1", "v42-rkn-test-advisory-v1"):
        return auxiliary(report, artifact)
    raise ValueError("UNSUPPORTED_ADAPTER_SCHEMA")


def freshness_reason(row, now):
    """Classify the entire normalized measurement interval against one UTC clock."""
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("TIMEZONE_AWARE_REFERENCE_CLOCK_REQUIRED")
    source = row.get("source")
    start, end = timestamp(row.get("observed_at")), timestamp(row.get("observation_end"))
    if row.get("auxiliary") or not start or not end or not start <= end <= now:
        return "INVALID_TIMESTAMP"
    hours = FRESHNESS_TTL_HOURS.get(source)
    if hours is None:
        return "UNSUPPORTED_FRESHNESS_SOURCE"
    if now - start > timedelta(hours=hours):
        return "STALE_EVIDENCE"
    return None


def freshness_summary(rows, now):
    reasons = defaultdict(int)
    fresh = 0
    for row in rows:
        reason = freshness_reason(row, now)
        if reason is None:
            fresh += 1
        else:
            reasons[reason] += 1
    return {
        "effective_as_of": now.astimezone(timezone.utc).isoformat(),
        "fresh_observation_count": fresh,
        "stale_observation_count": reasons.get("STALE_EVIDENCE", 0),
        "invalid_timestamp_count": reasons.get("INVALID_TIMESTAMP", 0),
        "freshness_rejection_reasons": dict(sorted(reasons.items())),
    }


def rejection(row, now):
    reason = freshness_reason(row, now)
    if reason is not None:
        return reason
    if row["upstream_source"] not in LINEAGES:
        return "UNVERIFIED_UPSTREAM"
    if not row["reported_asn"] or not row["country"]:
        return "UNVERIFIED_REPORTED_IDENTITY"
    if not row["adapter_validated"] or row["result"] == "UNKNOWN":
        return "INCOMPLETE_OR_UNVERIFIED_OBSERVATION"
    return None


def reference(row, reason):
    return {"artifact_digest": row["artifact_digest"], "source": row["source"],
            "upstream_source": row["upstream_source"], "measurement_id": row["measurement_id"],
            "observed_at": row["observed_at"], "reported_asn": row["reported_asn"],
            "country": row["country"], "result": row["result"], "reason": reason}


def event_key(row):
    # A Globalping batch has ONE measurement ID and several distinct probe ASNs.
    # Keep one row per identity in that batch, never count it as multiple mechanisms.
    if row["measurement_id"]:
        return (row["upstream_source"], row["measurement_id"], row["country"], row["reported_asn"])
    return (row["upstream_source"], row["exit_ip"], row["reported_asn"], row["observed_at"])


def independent_networks(a, b):
    return (a["reported_asn"] != b["reported_asn"]
            and not (a["exit_ip"] and a["exit_ip"] == b["exit_ip"])
            and not (a["network_identity"] and a["network_identity"] == b["network_identity"]))


def positive_control(row):
    return (row["result"] in POSITIVE_CONTROL and
            (row["measurement_type"] != "HTTPS_HEAD" or
             type(row["http_status"]) is int and 200 <= row["http_status"] < 300))


def bounds(row):
    return timestamp(row["observed_at"]), timestamp(row["observation_end"])


def span(a, b):
    a_start, a_end = bounds(a)
    b_start, b_end = bounds(b)
    return max(a_end, b_end) - min(a_start, b_start)


def windows(ru, foreign):
    """Two distinct RU networks in <=30 minutes; a positive matched control for both."""
    candidates = []
    # Bounded input; reject ambiguous time intervals rather than estimating a midpoint.
    for a, b in combinations(ru, 2):
        if not independent_networks(a, b) or a["result"] != b["result"] or span(a, b) > CONTROL:
            continue
        start = min(bounds(a)[0], bounds(b)[0])
        end = max(bounds(a)[1], bounds(b)[1])
        control = next((f for f in foreign if positive_control(f) and
                        independent_networks(a, f) and independent_networks(b, f)
                        and span(a, f) <= CONTROL and span(b, f) <= CONTROL), None)
        candidates.append((start, end, tuple(sorted((a["reported_asn"], b["reported_asn"]))), control))
    return candidates


def repeat_windows(candidates):
    # Require the same two reported networks in both windows, not a rotating single ASN.
    earliest = {}
    for window in sorted(candidates, key=lambda w: (w[0], w[1], w[2])):
        start, end, pair, control = window
        if control is None:
            continue
        if pair in earliest and start - earliest[pair][1] >= REPEAT:
            return [earliest[pair], window]
        if pair not in earliest or end < earliest[pair][1]:
            earliest[pair] = window
    return []


def window_summary(window):
    start, end, pair, control = window
    return {"start": start.isoformat(), "end": end.isoformat(),
            "ru_reported_asns": list(pair),
            "foreign_control": reference(control, "MATCHED_CONTROL") if control else None}


def disjoint_mechanisms(left, right):
    # Known upstream names are necessary but not sufficient: shared ID, artifact
    # or observed exit must not corroborate across mechanisms.
    for field in ("upstream_source", "measurement_id", "artifact_digest", "exit_ip"):
        a = {r[field] for r in left if r[field]}
        b = {r[field] for r in right if r[field]}
        if a & b:
            return False
    return True


def inconsistent_measurement_ids(rows):
    """A UID identifies one OONI observation or one immutable Globalping batch."""
    by_id = defaultdict(lambda: defaultdict(set))
    for row in rows:
        mid = row["measurement_id"]
        if not mid or row["auxiliary"]:
            continue
        signature = tuple(row[k] for k in (*GROUP_FIELDS, "source", "upstream_source",
                                          "country", "reported_asn", "network_identity",
                                          "observed_at", "observation_end", "result",
                                          "http_status", "adapter_validated"))
        by_id[mid][row["artifact_digest"]].add(signature)
    invalid = set()
    for mid, artifacts in by_id.items():
        versions = list(artifacts.values())
        combined = set().union(*versions)
        identities = {v[:len(GROUP_FIELDS) + 2] for v in combined}
        ooni_uid = any(v[len(GROUP_FIELDS)] == "OONI_API" for v in combined)
        if (len(identities) != 1 or any(v != versions[0] for v in versions[1:])
                or (ooni_uid and len(combined) != 1)):
            invalid.add(mid)
    return invalid


def group_result(key, rows, now, invalid_ids):
    output = dict(zip(GROUP_FIELDS, key))
    rejected, duplicates, eligible = [], [], []
    reasons = set()
    active = []
    over_limit = len(rows) > MAX_GROUP_ROWS
    if over_limit:
        reasons.add("GROUP_OBSERVATION_LIMIT")
    for row in rows:
        reason = rejection(row, now)
        if reason:
            rejected.append(reference(row, reason))
            if reason not in {"STALE_EVIDENCE", "INVALID_TIMESTAMP"}:
                reasons.add(reason)
            continue
        active.append(row)

    # Check conflicting measurements before deduplication; replay cannot hide a contradiction.
    event_rows = {}
    cross_ids = defaultdict(set)
    exit_asns = defaultdict(set)
    for row in active:
        if row["measurement_id"] in invalid_ids:
            reasons.add("CONFLICTING_MEASUREMENT_IDENTITY")
            rejected.append(reference(row, "CONFLICTING_MEASUREMENT_IDENTITY"))
            continue
        if over_limit:
            rejected.append(reference(row, "GROUP_OBSERVATION_LIMIT"))
            continue
        if row["measurement_id"]:
            cross_ids[row["measurement_id"]].add(row["upstream_source"])
        if row["exit_ip"]:
            exit_asns[row["exit_ip"]].add(row["reported_asn"])
        event = event_key(row)
        old = event_rows.get(event)
        signature = (row["result"], row["http_status"], row["observed_at"],
                     row["observation_end"], row["network_identity"], row["exit_ip"])
        if old is not None:
            if old != signature:
                reasons.add("CONFLICTING_MEASUREMENT_IDENTITY")
            duplicates.append(reference(row, "DUPLICATE_MEASUREMENT_OR_EXIT"))
            continue
        event_rows[event] = signature
        eligible.append(row)

    if any(len(v) > 1 for v in cross_ids.values()):
        reasons.add("SHARED_MEASUREMENT_ID_ACROSS_UPSTREAMS")
    if any(len(v) > 1 for v in exit_asns.values()):
        reasons.add("CONFLICTING_EXIT_ASN")
    ru = [r for r in eligible if r["country"] == "RU"]
    foreign = [r for r in eligible if r["country"] != "RU"]
    ru_asns = {r["reported_asn"] for r in ru}
    # Retain repeated observations for time windows, but show non-independent repeats.
    for a, b in combinations(ru, 2):
        if a["reported_asn"] == b["reported_asn"] and span(a, b) <= CONTROL:
            duplicates.append(reference(b, "SAME_REPORTED_ASN_IN_WINDOW"))
    ru_outcomes = {r["result"] for r in active if r["country"] == "RU"}
    if len(ru_outcomes) > 1:
        reasons.add("CONFLICTING_RU_OUTCOMES")
    if any(r["country"] == "RU" and r["result"] == "CERTIFICATE_ERROR"
           and freshness_reason(r, now) is None for r in rows):
        reasons.add("CERTIFICATE_ERROR_NOT_HTTP_SUCCESS")
    if any(r["measurement_type"] == "DNS_A" and
           r["provenance"].get("dns_approved_ipv4_present") is False for r in active):
        reasons.add("DNS_APPROVED_IP_DIVERGENCE_DOMAIN_ONLY")
    if len({r["result"] for r in foreign}) > 1:
        reasons.add("CONFLICTING_FOREIGN_OUTCOMES")
    if any(f["reported_asn"] in ru_asns for f in foreign):
        reasons.add("SHARED_RU_CONTROL_ASN")

    mechanisms = defaultdict(list)
    for row in eligible:
        mechanisms[row["upstream_source"]].append(row)
    independent = []
    for lineage, members in sorted(mechanisms.items()):
        if not any(row["country"] == "RU" for row in members):
            continue
        if any(not disjoint_mechanisms(members, mechanisms[other]) for other in independent):
            reasons.add("DEPENDENT_MECHANISMS")
        else:
            independent.append(lineage)
    conflict = bool(reasons)
    level = "L1" if any(r["exit_ip"] for r in ru) else "L0"
    candidates = windows(ru, foreign)
    controlled = any(w[3] is not None for w in candidates)
    repeated = repeat_windows(candidates)
    witnesses = repeated or ([next((w for w in candidates if w[3] is not None), candidates[0])]
                             if candidates else [])
    if candidates:
        level = "L2"
    if repeated and not conflict:
        level = "L3"
        l3_mechanisms = []
        for lineage in independent:
            members = mechanisms[lineage]
            if repeat_windows(windows([r for r in members if r["country"] == "RU"],
                                      [r for r in members if r["country"] != "RU"])):
                l3_mechanisms.append(lineage)
        if len(l3_mechanisms) >= 2:
            level = "L4"
    if not candidates:
        reasons.add("NO_TWO_COMPATIBLE_RU_NETWORKS_IN_WINDOW")
    if not controlled:
        reasons.add("NO_MATCHED_POSITIVE_FOREIGN_CONTROL")
    if not repeated:
        reasons.add("NO_REPEAT_WINDOW_AT_LEAST_6H")
    if level != "L4":
        reasons.add("NO_TWO_INDEPENDENT_L3_MECHANISMS")
    if not eligible:
        reasons.add("NO_ELIGIBLE_OBSERVATIONS")
    status = ("CORROBORATED_PUBLIC_EVIDENCE" if not conflict and controlled
              and level in ("L2", "L3", "L4") else "UNKNOWN")
    if conflict and level in ("L2", "L3", "L4"):
        level = "L1" if any(r["exit_ip"] for r in ru) else "L0"
    if level == "L1":
        reasons.add("L1_VERIFIED_PUBLIC_EXIT_METADATA")
    if level in ("L2", "L3", "L4"):
        reasons.add("L2_DISTINCT_REPORTED_RU_ASNS_AGREE")
    if controlled and not conflict:
        reasons.add("MATCHED_POSITIVE_FOREIGN_CONTROL")
    if level in ("L3", "L4"):
        reasons.add("L3_REPEAT_SAME_RU_ASNS_AT_LEAST_6H")
    if level == "L4":
        reasons.add("L4_DISJOINT_INDEPENDENT_L3_MECHANISMS")
    output.update(SAFETY, level=level, status=status,
                  unique_reported_asns=len(ru_asns), reported_ru_asns=sorted(ru_asns),
                  independent_mechanisms=len(independent), mechanisms=independent,
                  foreign_control="MATCHED" if controlled and not conflict else "UNCONFIRMED",
                  ru_result=next(iter(ru_outcomes)) if len(ru_outcomes) == 1 else "UNKNOWN",
                  reasons=sorted(reasons), windows=[window_summary(w) for w in witnesses]
                  if not conflict else [], rejected=sorted(rejected, key=canonical),
                  deduplicated=sorted({canonical(d): d for d in duplicates}.values(), key=canonical))
    return output


def correlate(artifacts, now):
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("TIMEZONE_AWARE_REFERENCE_CLOCK_REQUIRED")
    if not isinstance(artifacts, list) or len(artifacts) > MAX_ARTIFACTS:
        raise ValueError("ARTIFACT_LIMIT")
    now = now.astimezone(timezone.utc)
    rows, rejected = [], []
    for artifact in artifacts:
        try:
            rows.extend(normalize(artifact))
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            rejected.append({"reason": "INVALID_OR_UNSUPPORTED_ARTIFACT"})
    if len(rows) > MAX_ROWS:
        raise ValueError("OBSERVATION_LIMIT")
    rows.sort(key=canonical)
    auxiliary_rows = [r for r in rows if r["auxiliary"]]
    groups = defaultdict(list)
    for row in rows:
        if not row["auxiliary"]:
            groups[tuple(row[k] for k in GROUP_FIELDS)].append(row)
    invalid_ids = inconsistent_measurement_ids(rows)
    summaries = [group_result(key, values, now, invalid_ids) for key, values in
                 sorted(groups.items(), key=lambda pair: canonical(pair[0]))]
    status = "UNKNOWN"
    if not artifacts or (not rows and not rejected and all(
            isinstance(a, dict) and a.get("status") == "SKIPPED" for a in artifacts)):
        status = "SKIPPED"
    elif not rejected and summaries and all(g["status"] == "CORROBORATED_PUBLIC_EVIDENCE" for g in summaries):
        status = "CORROBORATED_PUBLIC_EVIDENCE"
    return {"schema_version": REPORT_SCHEMA, **SAFETY, "mode": "PUBLIC_DIAGNOSTIC_ONLY",
            "as_of": now.isoformat(), "status": status, **freshness_summary(rows, now),
            "observations": rows, "auxiliary": auxiliary_rows, "groups": summaries,
            "rejected_artifacts": rejected, "parameters": {"max_age_hours": 48,
                "freshness_ttl_hours": FRESHNESS_TTL_HOURS.copy(), "max_clock_skew_seconds": 0,
                "repeat_hours": 6, "control_minutes": 30, "ru_window_minutes": 30}}


def markdown(report):
    lines = ["# Public evidence correlation (advisory only)", "",
             f"Reference time: {report['as_of']}", "",
             "Not attested; not signed RF quorum; no routing or production mutation.", "",
             "| Target | Scope | Type | Level | Status | RU ASNs | Mechanisms | Foreign control |",
             "| --- | --- | --- | --- | --- | ---: | ---: | --- |"]
    for group in report["groups"]:
        lines.append("| " + " | ".join(str(group[k]) for k in (
            "target_id", "target_scope", "measurement_type", "level", "status",
            "unique_reported_asns", "independent_mechanisms", "foreign_control")) + " |")
    for group in report["groups"]:
        lines.extend(["", f"## {group['target_id']} / {group['measurement_type']}",
                      f"Endpoint: {group['target_ip']} / {group['target_domain']} / {group['target_port']}",
                      f"RU result: {group['ru_result']}", "",
                      "Reasons: " + ", ".join(group["reasons"]), "",
                      "Windows: " + canonical(group["windows"]), "",
                      "Rejected: " + canonical(group["rejected"]), "",
                      "Deduplicated: " + canonical(group["deduplicated"])])
    lines.extend(["", f"Auxiliary only: {len(report['auxiliary'])}",
                  f"Rejected artifacts: {len(report['rejected_artifacts'])}", "",
                  "OONI metadata: Open Observatory of Network Interference; CC-BY-NC-SA-4.0.",
                  "See https://github.com/ooni/license/blob/master/data/LICENSE.md.", ""])
    return "\n".join(lines)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def read_artifact(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("ARTIFACT_SIZE_LIMIT")
    return json.loads(raw, object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", required=True, help="Explicit timezone-aware reference time")
    parser.add_argument("--json", required=True, type=Path, dest="json_output")
    parser.add_argument("--markdown", required=True, type=Path, dest="markdown_output")
    parser.add_argument("artifacts", nargs="*", type=Path)
    args = parser.parse_args()
    now = timestamp(args.as_of)
    if now is None or len(args.artifacts) > MAX_ARTIFACTS:
        parser.error("invalid reference time or artifact count")
    if (args.json_output.resolve() == args.markdown_output.resolve() or
            any(p.resolve() in (args.json_output.resolve(), args.markdown_output.resolve())
                for p in args.artifacts)):
        parser.error("outputs must be distinct from inputs")
    try:
        report = correlate([read_artifact(path) for path in args.artifacts], now)
    except (ValueError, OSError, RecursionError) as exc:
        parser.error(f"invalid input: {type(exc).__name__}")
    # Never overwrite an existing artifact (including production files).
    if args.json_output.exists() or args.markdown_output.exists():
        parser.error("outputs must not already exist")
    with args.json_output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    with args.markdown_output.open("x", encoding="utf-8") as stream:
        stream.write(markdown(report))


if __name__ == "__main__":
    main()
