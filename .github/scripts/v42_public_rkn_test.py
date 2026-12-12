"""Bounded RKN Test domain advisory; never a routing decision or signed evidence."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
from urllib import request
from urllib.error import HTTPError
from urllib.parse import urlencode

API = "https://rkn-test.ru/api/check"
MAX_BODY = 128 * 1024
MAX_INVENTORY = 8192
ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\Z")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError("non-finite JSON")


def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)


def validate_domain(domain):
    if not isinstance(domain, str) or not 1 <= len(domain) <= 253:
        raise ValueError("invalid hostname")
    labels = domain.split(".")
    if (len(labels) < 2 or any(not LABEL.fullmatch(label) for label in labels)
            or not re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", labels[-1])
            or labels[-1] in ("local", "localhost", "internal", "test", "invalid",
                              "example", "onion", "alt", "arpa")):
        raise ValueError("invalid hostname")
    return domain


def approved(raw, target_id):
    if not isinstance(raw, str) or len(raw.encode()) > MAX_INVENTORY:
        raise ValueError("invalid inventory size")
    inventory = decode(raw) if raw else []
    if not isinstance(inventory, list) or len(inventory) > 6:
        raise ValueError("invalid inventory")
    ids = set()
    selected = None
    for item in inventory:
        if not isinstance(item, dict) or set(item) != {"id", "domain"}:
            raise ValueError("invalid inventory row")
        identifier = item["id"]
        if not isinstance(identifier, str) or not ID.fullmatch(identifier) or identifier in ids:
            raise ValueError("invalid or duplicate id")
        ids.add(identifier)
        domain = validate_domain(item["domain"])
        if identifier == target_id:
            selected = domain
    return selected


def fetch_json(domain):
    validate_domain(domain)
    req = request.Request(API + "?" + urlencode({"domain": domain}),
                          method="GET", headers={
                              "Accept": "application/json",
                              "Accept-Encoding": "identity",
                              "User-Agent": "Geoip-ru-server/42 (bounded public diagnostics)",
                          })
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=40) as response:
        if (response.status != 200
                or response.headers.get_content_type() != "application/json"
                or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
            raise ValueError("unexpected HTTP response")
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("oversized response")
        return decode(raw)


def required_bool(data, key):
    value = data.get(key)
    if type(value) is not bool:
        raise ValueError("invalid boolean")
    return value


def optional_int(data, key, minimum, maximum):
    if key not in data:
        raise ValueError("missing documented field")
    value = data[key]
    if value is not None and (type(value) is not int or not minimum <= value <= maximum):
        raise ValueError("invalid numeric field")
    return value


def reported_address(value):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 45:
        raise ValueError("invalid reported IP")
    address = ipaddress.ip_address(value)
    if (not address.is_global or address.is_multicast or address.is_reserved
            or getattr(address, "ipv4_mapped", None) is not None
            or getattr(address, "scope_id", None) is not None):
        raise ValueError("nonpublic reported IP")
    return str(address)


def normalize(data, domain, now):
    if (not isinstance(data, dict) or data.get("success") is not True
            or data.get("domain") != domain
            or data.get("status") not in ("available", "blocked", "partial")):
        raise ValueError("mismatched target or schema")
    cached = required_bool(data, "cached")
    stamp = data.get("checked_at")
    if not isinstance(stamp, str) or not STAMP.fullmatch(stamp):
        raise ValueError("invalid reported timestamp")
    # Documented timestamp has no timezone: validate format, never infer UTC.
    datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    checks = data.get("checks")
    if not isinstance(checks, dict):
        raise ValueError("invalid checks")
    dpi, registry, ip = (checks.get(k) for k in ("dpi", "registry", "ip"))
    if not all(isinstance(x, dict) for x in (dpi, registry, ip)):
        raise ValueError("invalid checks")
    dpi_blocked = required_bool(dpi, "blocked")
    registry_match = required_bool(registry, "in_registry")
    ip_blocked = required_bool(ip, "blocked")
    if registry.get("source") != "rublacklist.net":
        raise ValueError("unrecognized registry lineage")
    flags = (dpi_blocked, registry_match, ip_blocked)
    if (data["status"] == "available") == any(flags):
        raise ValueError("inconsistent reported status")
    if "address" not in ip:
        raise ValueError("missing reported IP")
    return {
        "source": "RKN_TEST", "upstream_source": "RKN_TEST_SINGLE_OPERATOR_PROXY",
        "evidence_type": "REPORTED_DOMAIN_DIAGNOSTIC", "target_type": "DOMAIN_LEVEL",
        "confidence": "UNVERIFIED_PROVIDER_REPORT", "target": domain,
        "reported_status": data["status"], "reported_dpi_blocked": dpi_blocked,
        "registry_match": registry_match, "registry_source": "rublacklist.net",
        "reported_ip": reported_address(ip["address"]), "reported_ip_blocked": ip_blocked,
        "http_code": optional_int(dpi, "http_code", 100, 599),
        "reported_response_time_ms": optional_int(dpi, "response_time", 0, 2**31 - 1),
        "reported_response_size_bytes": optional_int(dpi, "response_size", 0, 2**63 - 1),
        "cached": cached, "reported_checked_at": stamp,
        "requested_at": now.isoformat(), "measurement_id": None, "measurement_time": None,
        "destination_ip": None, "access_asn": None, "access_region": None,
        "reported_country": "RU", "country_verified": False,
        "new_independent_measurement": False,
        "tcp": "UNKNOWN", "tls": "UNKNOWN", "http": "UNKNOWN", "dns": "UNKNOWN",
    }


def collect(raw, target_id, *, approval, now, fetch=fetch_json):
    report = {
        "schema": "v42-rkn-test-advisory-v1", "mode": "PUBLIC_DIAGNOSTIC_ONLY",
        "status": "SKIPPED", "reason": "NOT_APPROVED",
        "routing_verdict": "UNKNOWN", "reachability": "UNKNOWN",
        "attested": False, "eligible_for_signed_quorum": False,
        "independent_vantage_count": 0, "observation": None,
    }
    if not target_id or approval != "yes":
        return report
    if not isinstance(now, datetime) or now.tzinfo is None:
        report.update(status="UNKNOWN", reason="INVALID_CLOCK")
        return report
    try:
        domain = approved(raw, target_id)
    except (ValueError, TypeError, RecursionError):
        report.update(status="UNKNOWN", reason="INVALID_INVENTORY")
        return report
    if domain is None:
        return report
    try:
        data = fetch(domain)
        if isinstance(data, dict) and data.get("success") is False:
            report.update(status="UNKNOWN", reason=(
                "RATE_LIMIT" if data.get("error") == "Rate limit exceeded" else "API_ERROR"))
            return report
        if isinstance(data, dict) and data.get("status") == "error":
            report.update(status="UNKNOWN", reason="API_ERROR")
            return report
        observation = normalize(data, domain, now.astimezone(timezone.utc))
    except HTTPError as exc:
        report.update(status="UNKNOWN", reason="RATE_LIMIT" if exc.code == 429 else "API_ERROR")
        return report
    except (OSError, HTTPException):
        report.update(status="UNKNOWN", reason="API_ERROR")
        return report
    except (ValueError, TypeError, OverflowError, RecursionError):
        report.update(status="UNKNOWN", reason="SCHEMA_OR_CONSISTENCY_ERROR")
        return report
    report.update(status="UNKNOWN", observation=observation, reason=(
        "CACHED_UNVERIFIED" if observation["cached"] else "UNVERIFIED_MEASUREMENT_TIME"))
    return report


def deadline(signum, frame):
    raise TimeoutError("diagnostic deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-id", default="")
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(50)
    try:
        report = collect(os.environ.get("V42_APPROVED_RKN_TEST_TARGETS", ""),
                         args.target_id, approval=os.environ.get("V42_RKN_TEST_OPT_IN", ""),
                         now=datetime.now(timezone.utc))
    finally:
        signal.alarm(0)
    args.report.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n",
                           encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
