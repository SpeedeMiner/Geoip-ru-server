#!/usr/bin/env python3
"""Bounded Cheburcheck list evidence, not a network measurement."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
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

API = "https://cheburcheck.ru/api/v1"
MAX_BODY = 256 * 1024
MAX_INVENTORY = 8192
TTL = timedelta(hours=48)
ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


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


def target_kind(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        raise ValueError("invalid target")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        labels = value.split(".")
        if (len(labels) < 2 or any(not LABEL.fullmatch(label) for label in labels)
                or not re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", labels[-1])
                or labels[-1] in ("local", "localhost", "internal", "test", "invalid", "example")):
            raise ValueError("invalid hostname") from None
        return "Домен", "DOMAIN_LEVEL", None
    if (str(address) != value or not address.is_global or address.is_multicast
            or address.is_reserved or address.is_loopback
            or getattr(address, "ipv4_mapped", None) is not None
            or getattr(address, "scope_id", None) is not None):
        raise ValueError("not a canonical public address")
    return f"IPv{address.version}-адрес", "EXACT_IP_LIST_LOOKUP", value


def approved(raw, target_id):
    if not isinstance(raw, str) or len(raw.encode()) > MAX_INVENTORY:
        raise ValueError("invalid inventory size")
    inventory = decode(raw) if raw else []
    if not isinstance(inventory, list) or len(inventory) > 6:
        raise ValueError("invalid inventory")
    ids = set()
    selected = None
    for item in inventory:
        if not isinstance(item, dict) or set(item) != {"id", "target"}:
            raise ValueError("invalid inventory row")
        identifier = item["id"]
        if not isinstance(identifier, str) or not ID.fullmatch(identifier) or identifier in ids:
            raise ValueError("invalid or duplicate id")
        ids.add(identifier)
        target_kind(item["target"])
        if identifier == target_id:
            selected = item["target"]
    return selected


def fetch_json(path, params=None):
    if path == "/status" and params is None:
        suffix = path
    elif path == "/check" and isinstance(params, dict) and set(params) == {"target"}:
        target_kind(params["target"])
        suffix = path + "?" + urlencode(params)
    else:
        raise ValueError("unapproved API endpoint")
    req = request.Request(API + suffix, method="GET", headers={
        "Accept": "application/json", "Accept-Encoding": "identity",
        "User-Agent": "Geoip-ru-server/42 (bounded public diagnostics)",
    })
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=8) as response:
        if (response.status != 200
                or response.headers.get_content_type() != "application/json"
                or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
            raise ValueError("unexpected HTTP response")
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("oversized response")
        return decode(raw)


def normalize_status(data, now):
    if not isinstance(data, dict):
        raise ValueError("invalid status")
    for key in ("domain_count", "v4_count"):
        if type(data.get(key)) is not int or not 0 < data[key] <= 2**63 - 1:
            raise ValueError("invalid list count")
    version, stamp = data.get("version"), data.get("last_update")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
        raise ValueError("invalid service version")
    if not isinstance(stamp, str) or len(stamp) > 40:
        raise ValueError("invalid last_update")
    updated = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if updated.tzinfo is None or not now - TTL <= updated <= now:
        raise ValueError("missing, stale or future list update")
    return {"version": version, "last_update": updated.astimezone(timezone.utc).isoformat(),
            "domain_count": data["domain_count"], "v4_count": data["v4_count"]}


def normalize_check(data, target, now, api_status):
    expected_type, target_type, address = target_kind(target)
    if (not isinstance(data, dict) or data.get("target") != target
            or data.get("target_type") != expected_type or type(data.get("blocked")) is not bool):
        raise ValueError("mismatched target or schema")
    return {
        "source": "CHEBURCHECK", "upstream_source": "CHEBURCHECK_AGGREGATED_LISTS",
        "provenance": "PUBLIC_LIST_LOOKUP", "evidence_type": "LIST_LOOKUP",
        "confidence": "REPORTED_LIST_METADATA", "target_type": target_type,
        "target": target, "destination_ip": address, "blocked_list_match": data["blocked"],
        "retrieved_at": now.isoformat(), "list_updated_at": api_status["last_update"],
        "measurement_id": None, "measurement_time": None, "reported_asn": None,
        "reported_country": None, "tcp": "UNKNOWN", "tls": "UNKNOWN",
        "http": "UNKNOWN", "dns": "UNKNOWN",
    }


def collect(raw, target_id, *, approval, now, fetch=fetch_json):
    report = {
        "schema": "v42-cheburcheck-advisory-v1", "mode": "PUBLIC_DIAGNOSTIC_ONLY",
        "status": "SKIPPED", "reason": "NOT_APPROVED", "api_status": "NOT_CHECKED",
        "reachability": "UNKNOWN", "routing_verdict": "UNKNOWN",
        "attested": False, "eligible_for_signed_quorum": False,
        "scanners": "SKIPPED", "observation": None,
    }
    if not isinstance(now, datetime) or now.tzinfo is None:
        report.update(status="UNKNOWN", reason="INVALID_CLOCK")
        return report
    now = now.astimezone(timezone.utc)
    if target_id:
        if approval != "yes":
            return report
        try:
            target = approved(raw, target_id)
        except (ValueError, TypeError, RecursionError):
            report.update(status="UNKNOWN", reason="INVALID_INVENTORY")
            return report
        if target is None:
            return report
    else:
        target = None
    try:
        metadata = normalize_status(fetch("/status"), now)
        report.update(api_status="OK", service=metadata)
        if target is None:
            report["reason"] = "STATUS_ONLY"
            return report
        observation = normalize_check(fetch("/check", {"target": target}), target, now, metadata)
    except HTTPError as exc:
        report.update(status="UNKNOWN", reason="RATE_LIMIT" if exc.code == 429 else "API_ERROR")
        return report
    except (OSError, HTTPException):
        report.update(status="UNKNOWN", reason="API_ERROR")
        return report
    except (ValueError, TypeError, OverflowError, RecursionError):
        report.update(status="UNKNOWN", reason="SCHEMA_OR_FRESHNESS_ERROR")
        return report
    report.update(status="OBSERVED", reason="LIST_MATCH_ONLY", observation=observation)
    return report


def deadline(signum, frame):
    raise TimeoutError("diagnostic deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-id", default="")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--require-status", action="store_true")
    args = parser.parse_args()
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(20)
    try:
        report = collect(os.environ.get("V42_APPROVED_CHEBURCHECK_TARGETS", ""),
                         args.target_id, approval=os.environ.get("V42_CHEBURCHECK_LIST_OPT_IN", ""),
                         now=datetime.now(timezone.utc))
    finally:
        signal.alarm(0)
    args.report.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n",
                           encoding="utf-8")
    return int(args.require_status and report["api_status"] != "OK")


if __name__ == "__main__":
    raise SystemExit(main())
