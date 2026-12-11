#!/usr/bin/env python3
"""Read bounded existing public observations; never a routing verdict."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import signal
from urllib import request
from urllib.error import HTTPError
from urllib.parse import urlencode

API = "https://api.ooni.org/api/v1/measurements"
LICENSE = "CC-BY-NC-SA-4.0"
LICENSE_URL = "https://github.com/ooni/license/blob/master/data/LICENSE.md"
LIMIT = 10
MAX_BODY = 256 * 1024
MAX_INVENTORY = 8192
TTL = timedelta(hours=48)
ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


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


def invalid_constant(value):
    raise ValueError("non-finite JSON constant")


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def identifier(value):
    return (isinstance(value, str) and ID.fullmatch(value)
            and value not in (".", ".."))


def domain_from_url(url):
    # Only an exact HTTPS root input. Never resolve or connect to this host.
    if not isinstance(url, str) or not url.startswith("https://") or not url.endswith("/"):
        raise ValueError("invalid service URL")
    domain = url[8:-1]
    labels = domain.split(".")
    if (not 1 <= len(domain) <= 253 or len(labels) < 2
            or any(not LABEL.fullmatch(label) for label in labels)
            or not re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", labels[-1])
            or labels[-1] in ("local", "localhost", "internal", "test", "invalid", "example")):
        raise ValueError("invalid public hostname")
    return domain


def public_asn(value):
    return (type(value) is int and 1 <= value < 4294967295
            and value not in (23456, 65535)
            and not 64512 <= value <= 65534
            and not 4200000000 <= value <= 4294967294)


def approved_target(raw, target_id):
    if not isinstance(raw, str) or len(raw.encode()) > MAX_INVENTORY:
        raise ValueError("invalid inventory size")
    if not raw:
        return None
    inventory = decode(raw)
    if not isinstance(inventory, list) or len(inventory) > 6:
        raise ValueError("invalid inventory")
    ids = set()
    selected = None
    for item in inventory:
        if not isinstance(item, dict) or set(item) != {"id", "url", "networks"}:
            raise ValueError("invalid target")
        target = item["id"]
        if not identifier(target) or target in ids:
            raise ValueError("invalid or duplicate target id")
        ids.add(target)
        domain_from_url(item["url"])
        networks = item["networks"]
        if not isinstance(networks, list) or not 1 <= len(networks) <= 4:
            raise ValueError("invalid network budget")
        seen = set()
        for net in networks:
            if not isinstance(net, dict) or set(net) != {"country", "asn"}:
                raise ValueError("invalid network")
            cc, asn = net["country"], net["asn"]
            if (not isinstance(cc, str) or not re.fullmatch(r"[A-Z]{2}", cc)
                    or cc in ("ZZ", "XX") or not public_asn(asn)
                    or (cc, asn) in seen):
                raise ValueError("invalid or duplicate network")
            seen.add((cc, asn))
        if target == target_id:
            selected = item
    return selected


def fetch_ooni(params):
    """Fixed read-only origin; never follow API-provided links or redirects."""
    req = request.Request(API + "?" + urlencode(params), method="GET", headers={
        "Accept": "application/json", "Accept-Encoding": "identity",
        "User-Agent": "Geoip-ru-server/42 (bounded public diagnostics)",
    })
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=8) as response:
        if (response.status != 200
                or response.headers.get_content_type() != "application/json"
                or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
            raise ValueError("unexpected API response")
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("response too large")
        return decode(raw)


def normalize(row, target, network, now):
    if not isinstance(row, dict):
        raise ValueError("invalid measurement")
    uid = row.get("measurement_uid")
    cc, asn = network["country"], network["asn"]
    if (not identifier(uid) or row.get("probe_cc") != cc
            or row.get("probe_asn") != f"AS{asn}"
            or row.get("input") != target["url"]
            or row.get("test_name") != "web_connectivity"):
        raise ValueError("measurement provenance or target mismatch")
    stamp = row.get("measurement_start_time")
    if not isinstance(stamp, str) or len(stamp) > 40:
        raise ValueError("invalid timestamp")
    observed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if observed.tzinfo is None or not now - TTL <= observed <= now:
        raise ValueError("stale, future or timezone-free measurement")
    flags = [row.get(key) for key in ("failure", "anomaly", "confirmed")]
    if any(type(flag) is not bool for flag in flags):
        raise ValueError("invalid measurement flags")
    failure, anomaly, confirmed = flags
    if confirmed and not anomaly:
        raise ValueError("inconsistent measurement flags")
    if failure:
        outcome = "TEST_FAILURE"
    elif confirmed:
        outcome = "CONFIRMED_ANOMALY_REPORTED"
    elif anomaly:
        outcome = "ANOMALY_REPORTED"
    else:
        outcome = "NO_ANOMALY_REPORTED"
    return {
        "source": "OONI_API", "upstream_source": "OONI_PROBE",
        "provenance": "OONI_MEASUREMENT_METADATA",
        "measurement_id": uid, "evidence_url": "https://explorer.ooni.org/m/" + uid,
        "observed_at": observed.astimezone(timezone.utc).isoformat(),
        "reported_asn": asn, "reported_country": cc, "access_class": "UNVERIFIED",
        "target_id": target["id"], "target_type": "DOMAIN_LEVEL",
        "domain": domain_from_url(target["url"]), "target_url": target["url"],
        "destination_ip": None, "test_name": "web_connectivity",
        "tcp": "UNKNOWN", "tls": "UNKNOWN", "http": "UNKNOWN", "dns": "UNKNOWN",
        "outcome": outcome, "confidence": "REPORTED_DOMAIN_METADATA",
    }


def deduplicate(observations):
    unique_rows = {}
    for obs in observations:
        key = (obs["upstream_source"], obs["measurement_id"])
        if key in unique_rows and unique_rows[key] != obs:
            raise ValueError("conflicting upstream measurement identity")
        unique_rows[key] = obs
    return list(unique_rows.values())


def normalize_page(data, target, network, now):
    if not isinstance(data, dict):
        raise ValueError("invalid API schema")
    metadata, rows = data.get("metadata"), data.get("results")
    if (not isinstance(metadata, dict) or not isinstance(rows, list)
            or len(rows) > LIMIT or type(metadata.get("limit")) is not int
            or metadata["limit"] != LIMIT or type(metadata.get("offset")) is not int
            or metadata["offset"] != 0 or "next_url" not in metadata
            or (metadata["next_url"] is not None and not isinstance(metadata["next_url"], str))):
        raise ValueError("invalid API page")
    observations = deduplicate([normalize(row, target, network, now) for row in rows])
    if not observations:
        reason = "NO_DATA"
    elif len(rows) == LIMIT or metadata["next_url"] is not None:
        reason = "PAGE_LIMIT"
    elif any(obs["outcome"] == "TEST_FAILURE" for obs in observations):
        reason = "TEST_FAILURE"
    elif len({obs["outcome"] for obs in observations}) != 1:
        reason = "CONFLICTING_OUTCOMES"
    else:
        reason = "OBSERVED"
    return observations, reason


def make_report(status, reason):
    return {
        "schema": "v42-external-public-reachability-v1",
        "mode": "PUBLIC_DIAGNOSTIC_ONLY", "status": status, "reason": reason,
        "routing_verdict": "UNKNOWN", "attested": False,
        "eligible_for_signed_quorum": False,
        "sources": {"OONI": status, "RED_ATLAS": "RESEARCH_REQUIRED",
                    "RIPE_ATLAS": "RESEARCH_REQUIRED"},
        "data_attribution": {"OONI": "Open Observatory of Network Interference",
                             "license": LICENSE, "license_url": LICENSE_URL},
        "observations": [], "queries": [],
    }


def collect(raw, target_id, *, approval, now, fetch=fetch_ooni):
    report = make_report("SKIPPED", "NOT_APPROVED")
    if approval != LICENSE:
        return make_report("SKIPPED", "LICENSE_NOT_ACCEPTED")
    try:
        target = approved_target(raw, target_id)
    except (ValueError, TypeError, RecursionError):
        return make_report("UNKNOWN", "INVALID_INVENTORY")
    if target is None:
        return report
    if not isinstance(now, datetime) or now.tzinfo is None:
        return make_report("UNKNOWN", "INVALID_CLOCK")
    now = now.astimezone(timezone.utc)
    report = make_report("UNKNOWN", "INCOMPLETE")
    report["target_id"] = target["id"]
    report["collected_at"] = now.isoformat()
    for network in target["networks"]:
        params = {
            "input": target["url"], "probe_cc": network["country"],
            "probe_asn": f"AS{network['asn']}", "test_name": "web_connectivity",
            "since": (now - TTL).strftime("%Y-%m-%dT%H:%M:%S"),
            "until": now.strftime("%Y-%m-%dT%H:%M:%S"),
            "limit": LIMIT, "offset": 0, "order_by": "measurement_start_time", "order": "desc",
        }
        query = {**network, "status": "UNKNOWN", "reason": "API_ERROR"}
        report["queries"].append(query)
        try:
            observations, reason = normalize_page(fetch(params), target, network, now)
            report["observations"] = deduplicate(report["observations"] + observations)
        except HTTPError as exc:
            query["reason"] = "RATE_LIMIT" if exc.code == 429 else "API_ERROR"
            return report
        except (OSError, HTTPException):
            return report
        except (ValueError, TypeError, OverflowError, RecursionError):
            report["observations"] = []
            query["reason"] = "SCHEMA_OR_PROVENANCE_ERROR"
            return report
        query["reason"] = reason
        if reason == "OBSERVED":
            query["status"] = "OBSERVED"
    if all(query["status"] == "OBSERVED" for query in report["queries"]):
        outcomes = {obs["outcome"] for obs in report["observations"]}
        if len(outcomes) > 1:
            # Different networks can legitimately observe different outcomes.
            # Preserve their evidence without reporting aggregate agreement.
            report["reason"] = "MIXED_NETWORK_OUTCOMES"
        elif len(outcomes) == 1:
            report.update(status="OBSERVED", reason="REPORTED_METADATA_ONLY")
            report["sources"]["OONI"] = "OBSERVED"
    return report


def deadline(signum, frame):
    raise TimeoutError("collection deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-id", required=True)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    # Linux GitHub-hosted diagnostic runner. Bound slow reads, not just connect.
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(45)
    try:
        result = collect(os.environ.get("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS", ""),
                         args.target_id, approval=os.environ.get("V42_OONI_NONCOMMERCIAL", ""),
                         now=datetime.now(timezone.utc))
    except TimeoutError:
        result = make_report("UNKNOWN", "DEADLINE")
    finally:
        signal.alarm(0)
    args.report.write_text(json.dumps(result, ensure_ascii=True, indent=2) + "\n",
                           encoding="utf-8")


if __name__ == "__main__":
    main()
