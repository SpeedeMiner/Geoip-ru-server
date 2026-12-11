#!/usr/bin/env python3
"""Bounded public Globalping observations; never a routing or attestation verdict."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import gzip
from http.client import HTTPException
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import tempfile
import time
from urllib import request
from urllib.error import HTTPError

from v41_vpn_exact_probe import load_exact_targets

API = "https://api.globalping.io/v1"
MAX_BODY = 8 * 1024 * 1024
OPTIONS = {"protocol": "TCP", "port": 443, "packets": 1}
ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def api(path, payload=None, *, etag=None):
    if path not in ("/probes", "/measurements") and not re.fullmatch(
        r"/measurements/[A-Za-z0-9_-]{1,128}", path
    ):
        raise ValueError("unexpected API path")
    headers = {"User-Agent": "Geoip-ru-server/42 (public diagnostics)",
               "Accept": "application/json", "Accept-Encoding": "gzip"}
    if etag:
        headers["If-None-Match"] = etag
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    req = request.Request(API + path, data=data, headers=headers)
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=8) as response:
            expected = 202 if payload is not None else 200
            if response.status != expected:
                raise ValueError("unexpected API status")
            raw = response.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("API response too large")
            if response.headers.get("Content-Encoding") == "gzip":
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                    raw = stream.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("decompressed response too large")
            return json.loads(raw, object_pairs_hook=unique), response.headers.get("ETag")
    except HTTPError as exc:
        if exc.code == 304 and etag and payload is None:
            return None, etag
        raise


def approved_target(raw, target_id):
    if not isinstance(raw, str) or not 0 < len(raw.encode()) <= 8192:
        raise ValueError("missing or oversized approved inventory")
    if json.loads(raw, object_pairs_hook=unique) == []:
        return None
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "targets.json"
        path.write_text(raw, encoding="utf-8")
        targets = load_exact_targets(path)
    if any(row["port"] != 443 for row in targets):
        raise ValueError("only TCP/443 is permitted")
    matches = [row for row in targets if row["id"] == target_id]
    return matches[0] if len(matches) == 1 else None


def location_identity(location):
    if not isinstance(location, dict):
        return None
    country, asn, network = (location.get(key) for key in ("country", "asn", "network"))
    if (country not in ("RU", "DE") or type(asn) is not int or not 1 <= asn <= 4294967295
            or not isinstance(network, str) or not 0 < len(network.strip()) <= 160
            or not network.isprintable()):
        return None
    return country, asn, " ".join(network.split()).casefold()


def eyeball(tags):
    return (isinstance(tags, list) and "eyeball-network" in tags
            and "datacenter-network" not in tags)


def select_locations(probes):
    if not isinstance(probes, list):
        raise ValueError("invalid probe inventory")
    candidates = set()
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        ident = location_identity(probe.get("location"))
        if ident and (ident[0] == "DE" or eyeball(probe.get("tags"))):
            candidates.add(ident)
    selected, asns, names = [], set(), set()
    for country in ("RU", "DE"):
        count = 0
        for ident in sorted(candidates):
            cc, asn, network = ident
            if cc != country or asn in asns or network in names:
                continue
            loc = {"country": cc, "asn": asn, "limit": 1}
            if cc == "RU":
                loc["tags"] = ["eyeball-network"]
            selected.append(loc)
            asns.add(asn)
            names.add(network)
            count += 1
            if count == (3 if cc == "RU" else 1):
                break
    if sum(loc["country"] == "RU" for loc in selected) < 2 or not any(
        loc["country"] == "DE" for loc in selected
    ):
        return []
    return selected


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing measurement timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(timezone.utc)


def normalize(data, measurement_id, target, locations, *, started_at):
    if (not isinstance(data, dict) or data.get("id") != measurement_id
            or data.get("type") != "ping" or data.get("target") != target["ip"]
            or data.get("status") != "finished"):
        raise ValueError("measurement identity mismatch")
    created_at, updated_at = (timestamp(data.get(key)) for key in ("createdAt", "updatedAt"))
    now = datetime.now(timezone.utc)
    skew = timedelta(seconds=60)
    if not started_at - skew <= created_at <= updated_at <= now + skew:
        raise ValueError("stale or inconsistent measurement timestamps")
    options = data.get("measurementOptions")
    if not isinstance(options, dict) or any(
        type(options.get(k)) is not type(v) or options.get(k) != v for k, v in OPTIONS.items()
    ):
        raise ValueError("measurement options mismatch")
    rows = data.get("results")
    count = data.get("probesCount")
    if (not isinstance(rows, list) or type(count) is not int
            or count != len(rows) or not 0 <= count <= len(locations)):
        raise ValueError("unexpected result count")
    allowed = {(loc["country"], loc["asn"]) for loc in locations}
    seen, names, observations = set(), set(), []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid observation")
        probe, result = row.get("probe"), row.get("result")
        ident = location_identity(probe)
        if (ident is None or ident[:2] not in allowed or ident[:2] in seen
                or ident[2] in names or (ident[0] == "RU" and not eyeball(probe.get("tags")))
                or not isinstance(result, dict)):
            raise ValueError("unrequested or duplicate vantage")
        seen.add(ident[:2])
        names.add(ident[2])
        outcome = "UNKNOWN"
        if result.get("status") == "finished":
            if result.get("resolvedAddress") != target["ip"]:
                raise ValueError("resolved endpoint mismatch")
            stats = result.get("stats")
            if not isinstance(stats, dict):
                raise ValueError("missing packet statistics")
            total, received, dropped = (stats.get(k) for k in ("total", "rcv", "drop"))
            if (any(type(v) is not int for v in (total, received, dropped))
                    or total != 1 or received not in (0, 1) or dropped != total - received):
                raise ValueError("invalid packet statistics")
            loss = stats.get("loss")
            timings = result.get("timings")
            if (type(loss) not in (int, float) or loss != 100 * dropped
                    or not isinstance(timings, list) or len(timings) != received
                    or any(not isinstance(timing, dict)
                           or type(timing.get("rtt")) not in (int, float)
                           or not math.isfinite(timing["rtt"]) or timing["rtt"] < 0
                           for timing in timings)
                    or not isinstance(result.get("resolvedHostname"), str)
                    or not isinstance(result.get("rawOutput"), str)):
                raise ValueError("incomplete or contradictory packet statistics")
            rtts = [stats.get(key) for key in ("min", "avg", "max")]
            if received:
                if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in rtts):
                    raise ValueError("invalid RTT statistics")
                if not rtts[0] <= rtts[1] <= rtts[2]:
                    raise ValueError("contradictory RTT statistics")
            elif any(key not in stats or stats[key] is not None for key in ("min", "avg", "max")):
                raise ValueError("invalid zero-reply RTT statistics")
            outcome = "TCP_REPLY_OBSERVED" if received else "NO_TCP_REPLY_OBSERVED"
        observations.append({"country": ident[0], "reported_asn": ident[1],
                             "network": ident[2], "outcome": outcome})
    return observations


def collect(raw, target_id, *, transport=api, sleep=time.sleep):
    report = {"schema": "v42-public-globalping-v1", "source": "globalping",
              "classification": "PUBLIC_DIAGNOSTIC_ONLY", "attested": False,
              "eligible_for_signed_quorum": False, "routing_verdict": "UNKNOWN",
              "status": "SKIPPED", "observations": [],
              "collected_at_utc": datetime.now(timezone.utc).isoformat()}
    if not raw:
        report["reason"] = "NO_APPROVED_TARGETS"
        return report
    try:
        target = approved_target(raw, target_id)
        if target is None:
            report["reason"] = "NO_APPROVED_TARGET"
            return report
        report["target"] = target
        inventory, _ = transport("/probes")
        locations = select_locations(inventory)
        if not locations:
            report["reason"] = "INSUFFICIENT_PUBLIC_VANTAGES"
            return report
        payload = {"type": "ping", "target": target["ip"], "locations": locations,
                   "measurementOptions": OPTIONS.copy(), "timeout": 5}
        started_at = datetime.now(timezone.utc)
        created, _ = transport("/measurements", payload)
        mid = created.get("id") if isinstance(created, dict) else None
        if not isinstance(mid, str) or not ID.fullmatch(mid):
            raise ValueError("invalid measurement ID")
        report["measurement_id"] = mid
        count = created.get("probesCount")
        if type(count) is not int or count != len(locations):
            report.update(status="UNKNOWN", reason="CREATE_PROBE_COUNT_MISMATCH")
            return report
        etag = None
        for _ in range(10):
            sleep(2)
            data, etag = transport("/measurements/" + mid, etag=etag)
            if data is None:
                continue
            if not isinstance(data, dict):
                raise ValueError("invalid API result")
            if data.get("status") == "finished":
                rows = normalize(data, mid, target, locations, started_at=started_at)
                report["measurement_created_at_utc"] = data["createdAt"]
                report["measurement_updated_at_utc"] = data["updatedAt"]
                report["observations"] = rows
                report["status"] = "OBSERVED" if len(rows) == len(locations) and all(
                    row["outcome"] != "UNKNOWN" for row in rows
                ) else "UNKNOWN"
                return report
            if data.get("status") != "in-progress":
                raise ValueError("unknown measurement status")
        report.update(status="UNKNOWN", reason="POLL_LIMIT")
    except HTTPError as exc:
        report.update(status="UNKNOWN", reason="RATE_LIMIT" if exc.code == 429 else "HTTP_ERROR",
                      http_status=exc.code)
    except TimeoutError:
        report.update(status="UNKNOWN", reason="TIME_BUDGET")
    except (ValueError, OSError, EOFError, TypeError, OverflowError, HTTPException, RecursionError) as exc:
        report.update(status="UNKNOWN", reason=type(exc).__name__)
    return report


MAX_TESTS = 16


def service_plan(target):
    """Only a separately approved exact tuple can reach this function."""
    domain = target["domain"]
    if not domain:
        return []
    return [
        ("HTTPS", "EXACT_IP", "http", target["ip"],
         {"protocol": "HTTPS", "port": 443, "request": {"host": domain, "method": "HEAD", "path": "/"}}),
        ("DNS_A", "DOMAIN_LEVEL", "dns", domain, {"query": {"type": "A"}}),
        ("DNS_AAAA", "DOMAIN_LEVEL", "dns", domain, {"query": {"type": "AAAA"}}),
    ]


def certificate_matches(tls, domain):
    # Conservative SAN-only matching, no CN fallback or partial-label wildcard.
    subject = tls.get("subject")
    alt = subject.get("alt") if isinstance(subject, dict) else None
    if not isinstance(alt, str) or len(alt) > 16384:
        return False
    for entry in alt.split(", "):
        if not entry.startswith("DNS:"):
            continue
        name = entry[4:].lower()
        if name == domain:
            return True
        if name.startswith("*.") and name.count(".") == domain.count(".") and (
            domain.partition(".")[2] == name[2:]
        ):
            return True
    return False


def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def failure_outcome(result, kind):
    source = result.get("failureSource")
    if source == "internal" or result.get("status") == "offline":
        return "API_PROBE_ERROR"
    timings = result.get("timings")
    if isinstance(timings, dict) and nonnegative(timings.get("total")) and timings["total"] >= 5000:
        return "TIMEOUT_SUSPECTED"
    if source == "resolver":
        return "DNS_FAILURE"
    if kind == "HTTPS" and source == "target" and isinstance(timings, dict) and (
        nonnegative(timings.get("tcp")) and timings.get("tls") is None
    ):
        return "TLS_FAILURE_OR_TIMEOUT"
    return "UNKNOWN"


def service_result(result, kind, target):
    if result.get("status") != "finished":
        return {"outcome": failure_outcome(result, kind), "complete": False}
    if kind == "HTTPS":
        if result.get("resolvedAddress") != target["ip"]:
            raise ValueError("HTTPS destination mismatch")
        code, tls, timings = (result.get(k) for k in ("statusCode", "tls", "timings"))
        if (type(code) is not int or not 200 <= code <= 599
                or not isinstance(timings, dict)
                or any(not nonnegative(timings.get(k)) for k in ("tcp", "tls", "total", "firstByte"))
                or not isinstance(tls, dict) or type(tls.get("authorized")) is not bool
                or not isinstance(tls.get("protocol"), str)
                or not isinstance(result.get("headers"), dict)
                or result.get("truncated") is not False):
            raise ValueError("incomplete HTTPS response")
        cert_ok = tls["authorized"] and not tls.get("error") and certificate_matches(tls, target["domain"])
        redirect = 300 <= code < 400
        return {"outcome": "CERTIFICATE_ERROR" if not cert_ok else (
                    "HTTP_REDIRECT_OBSERVED" if redirect else "HTTP_RESPONSE_OBSERVED"),
                "complete": bool(cert_ok), "http_status": code,
                "tcp_connected": True, "tls_handshake_observed": True,
                "certificate_hostname_and_trust_reported": bool(cert_ok),
                "redirect_response": redirect,
                "destination_ip": target["ip"],
                "requested_hostname": target["domain"]}
    qtype = kind.removeprefix("DNS_")
    code, answers, timings = (result.get(k) for k in ("statusCode", "answers", "timings"))
    if (type(code) is not int or not 0 <= code <= 4095
            or not isinstance(answers, list) or len(answers) > 256
            or not isinstance(result.get("resolver"), str) or not result["resolver"]
            or not isinstance(timings, dict) or not nonnegative(timings.get("total"))):
        raise ValueError("incomplete DNS response")
    aliases, records = {}, []
    for answer in answers:
        if not isinstance(answer, dict) or not isinstance(answer.get("name"), str) or (
            not isinstance(answer.get("value"), str) or answer.get("class") != "IN"
            or type(answer.get("ttl")) is not int or not 0 <= answer["ttl"] <= 4294967295
        ):
            raise ValueError("invalid DNS answer")
        name = answer["name"].rstrip(".").lower()
        if answer.get("type") == "CNAME":
            alias = answer["value"].rstrip(".").lower()
            if name in aliases and aliases[name] != alias:
                raise ValueError("contradictory CNAME")
            aliases[name] = alias
        elif answer.get("type") == qtype:
            address = ipaddress.ip_address(answer["value"])
            if address.version != (4 if qtype == "A" else 6):
                raise ValueError("wrong DNS address family")
            records.append((name, address))
    name, seen = target["domain"], set()
    while name in aliases:
        if name in seen or len(seen) >= 16:
            raise ValueError("invalid CNAME chain")
        seen.add(name)
        name = aliases[name]
    if any(owner != name for owner, _ in records):
        raise ValueError("unrelated DNS answer")
    addresses = {address for _, address in records}
    if code != 0 and addresses:
        raise ValueError("contradictory DNS status")
    return {"outcome": "DNS_FAILURE" if code else ("DNS_ANSWER" if addresses else "DNS_NO_DATA"),
            "complete": code == 0, "dns_status": code, "record_type": qtype,
            "answer_count": len(addresses),
            "approved_ipv4_present": ipaddress.ip_address(target["ip"]) in addresses if qtype == "A" else None,
            "ipv6_transport": "NOT_TESTED"}


def service_options_match(actual, expected, kind):
    # The API removes default-valued fields from its stored response.
    # Fill only documented defaults; a missing non-default Host or AAAA
    # query is still a mismatch, as is any unrecognized option.
    defaults = (
        {"protocol": "HTTPS", "ipVersion": 4,
         "request": {"method": "HEAD", "path": "/", "query": "", "headers": {}}}
        if kind == "HTTPS" else
        {"protocol": "UDP", "port": 53, "trace": False, "ipVersion": 4,
         "query": {"type": "A"}}
    )

    def merge(values, fallback):
        if not isinstance(values, dict):
            raise ValueError("invalid measurement options")
        merged = dict(fallback)
        for key, value in values.items():
            if isinstance(fallback.get(key), dict):
                merged[key] = merge(value, fallback[key])
            else:
                merged[key] = value
        return merged

    def strict_equal(left, right):
        if type(left) is not type(right):
            return False
        if isinstance(left, dict):
            return left.keys() == right.keys() and all(strict_equal(left[k], right[k]) for k in left)
        return left == right

    return strict_equal(merge(actual, defaults), merge(expected, defaults))


def normalize_service(data, mid, target, plan, locations, started_at):
    kind, scope, measurement_type, endpoint, options = plan
    if (not isinstance(data, dict) or data.get("id") != mid
            or data.get("type") != measurement_type or data.get("target") != endpoint
            or data.get("status") != "finished"
            or not service_options_match(data.get("measurementOptions", {}), options, kind)):
        raise ValueError("service measurement identity/options mismatch")
    created, updated = (timestamp(data.get(k)) for k in ("createdAt", "updatedAt"))
    skew = timedelta(seconds=60)
    if not started_at - skew <= created <= updated <= datetime.now(timezone.utc) + skew:
        raise ValueError("stale service measurement")
    rows, count = data.get("results"), data.get("probesCount")
    if not isinstance(rows, list) or type(count) is not int or not 0 <= count == len(rows) <= len(locations):
        raise ValueError("service result count mismatch")
    allowed = {(loc["country"], loc["asn"]) for loc in locations}
    seen, names, observations = set(), set(), []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid service observation")
        probe, result = row.get("probe"), row.get("result")
        ident = location_identity(probe)
        if (ident is None or ident[:2] not in allowed or ident[:2] in seen or ident[2] in names
                or (ident[0] == "RU" and not eyeball(probe.get("tags"))) or not isinstance(result, dict)):
            raise ValueError("unrequested service vantage")
        seen.add(ident[:2])
        names.add(ident[2])
        observations.append({"country": ident[0], "reported_asn": ident[1], "network": ident[2],
                             **service_result(result, kind, target)})
    return {"kind": kind, "scope": scope, "measurement_id": mid,
            "created_at": data["createdAt"], "updated_at": data["updatedAt"],
            "status": "OBSERVED" if len(rows) == len(locations) and all(
                row["complete"] for row in observations
            ) else "UNKNOWN", "observations": observations}


def collect_extended(raw, extended_raw, target_id, *, transport=api, sleep=time.sleep):
    # The P1 inventory alone authorizes TCP only. Extended use needs an exact
    # second tuple approved for HEAD / and DNS A/AAAA, not merely a public IP.
    if not extended_raw:
        return collect(raw, target_id, transport=transport, sleep=sleep)
    try:
        target = approved_target(raw, target_id) if raw else None
        extended = approved_target(extended_raw, target_id)
    except (ValueError, OSError, TypeError, RecursionError):
        target, extended = None, None
    if not target or target != extended or not target["domain"]:
        report = collect("", target_id, transport=transport, sleep=sleep)
        report["reason"] = "NO_MATCHING_EXTENDED_APPROVAL"
        return report

    locations = []
    budget = 0

    def bounded_transport(path, payload=None, **kwargs):
        nonlocal budget
        if path == "/measurements":
            selected = payload["locations"]
            cost = sum(loc["limit"] for loc in selected)
            if not 1 <= cost <= 4 or budget + cost > MAX_TESTS:
                raise ValueError("shared measurement budget exhausted")
            budget += cost  # debit before POST, including rejected/ambiguous POST
            if not locations:
                locations.extend(selected)
        return transport(path, payload, **kwargs)

    report = collect(raw, target_id, transport=bounded_transport, sleep=sleep)
    tcp_status = report["status"]
    report.update(schema="v42-public-globalping-v2", tcp_scope="EXACT_IP",
                  tcp_status=tcp_status, service_measurements=[], max_tests=MAX_TESTS,
                  tests_requested=budget, ipv6_transport="NOT_TESTED")
    if tcp_status != "OBSERVED":
        return report
    # Do not infer cross-protocol agreement or claim the same physical probe.
    # Even identical reported ASNs may select different probe instances.
    report["status"] = "UNKNOWN"
    try:
        for plan in service_plan(target):
            kind, scope, measurement_type, endpoint, options = plan
            started = datetime.now(timezone.utc)
            payload = {"type": measurement_type, "target": endpoint, "locations": locations,
                       "limit": len(locations), "measurementOptions": options, "timeout": 5}
            created, _ = bounded_transport("/measurements", payload)
            mid = created.get("id") if isinstance(created, dict) else None
            if (not isinstance(mid, str) or not ID.fullmatch(mid)
                    or type(created.get("probesCount")) is not int
                    or created["probesCount"] != len(locations)):
                raise ValueError("service creation identity/count mismatch")
            etag = None
            for _ in range(10):
                sleep(2)
                data, etag = bounded_transport("/measurements/" + mid, etag=etag)
                if data is None:
                    continue
                if not isinstance(data, dict):
                    raise ValueError("invalid service result")
                if data.get("status") == "finished":
                    entry = normalize_service(data, mid, target, plan, locations, started)
                    report["service_measurements"].append(entry)
                    break
                if data.get("status") != "in-progress":
                    raise ValueError("unknown service measurement status")
            else:
                report["service_measurements"].append(
                    {"kind": kind, "scope": scope, "status": "UNKNOWN", "reason": "POLL_LIMIT"})
                report["reason"] = "POLL_LIMIT"
                break
        if len(report["service_measurements"]) == 3 and all(
            item["status"] == "OBSERVED" for item in report["service_measurements"]
        ):
            report["status"] = "OBSERVED"
            if any(row.get("approved_ipv4_present") is False
                   for item in report["service_measurements"] for row in item["observations"]):
                report.update(status="UNKNOWN", reason="DNS_IP_DIVERGENCE")
    except HTTPError as exc:
        report.update(reason="RATE_LIMIT" if exc.code == 429 else "HTTP_ERROR", http_status=exc.code)
    except TimeoutError:
        report["reason"] = "TIME_BUDGET"
    except (ValueError, OSError, EOFError, TypeError, OverflowError, HTTPException, RecursionError) as exc:
        report["reason"] = type(exc).__name__
    finally:
        report["tests_requested"] = budget
    return report


def deadline_expired(*_):
    raise TimeoutError("Globalping collection deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-id", required=True)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    # Ubuntu workflow: leave time to write UNKNOWN before its outer watchdog.
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, deadline_expired)
        signal.alarm(210)
    try:
        result = collect_extended(os.environ.get("V42_APPROVED_PROBE_TARGETS", ""),
                                  os.environ.get("V42_APPROVED_GLOBALPING_SERVICE_TARGETS", ""),
                                  args.target_id)
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
    args.report.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
