#!/usr/bin/env python3
"""Bounded, read-only GitHub release pin and Globalping history for P7."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import signal
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path
from urllib import request
from urllib.error import HTTPError
from urllib.parse import urlsplit

import v42_public_evidence_correlation as p6
from verify_v41_snapshot_replay import load_manifest

REPO = "SpeedeMiner/Geoip-ru-server"
API = f"https://api.github.com/repos/{REPO}"
WORKFLOW = "v42-public-reachability-review.yml"
MAX_RUNS = 8
MAX_JSON = 128 * 1024
MAX_API = 256 * 1024
MAX_ZIP = 128 * 1024
SCHEMA = "v42-public-review-history-v1"
SHA = re.compile(r"[0-9a-f]{40}\Z")
CHECKSUM = re.compile(r"[0-9a-f]{64}\Z")
RUN = re.compile(r"[1-9][0-9]{0,19}\Z")
NETWORK = re.compile(r"n-[0-9a-f]{64}\Z")
STATUSES = {"OBSERVED", "UNKNOWN", "SKIPPED"}
OUTCOMES = {
    "TCP_REPLY_OBSERVED", "NO_TCP_REPLY_OBSERVED", "UNKNOWN",
    "CERTIFICATE_ERROR", "HTTP_RESPONSE_OBSERVED", "HTTP_REDIRECT_OBSERVED",
    "TLS_FAILURE_OR_TIMEOUT", "TIMEOUT_SUSPECTED", "DNS_FAILURE", "API_PROBE_ERROR",
    "DNS_ANSWER", "DNS_NO_DATA",
}
BOOL_FIELDS = ("complete", "tcp_connected", "tls_handshake_observed",
               "certificate_hostname_and_trust_reported", "redirect_response",
               "approved_ipv4_present")
INT_FIELDS = ("http_status", "dns_status", "answer_count")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def decode_json(raw):
    if not 0 < len(raw) <= MAX_JSON:
        raise ValueError("HISTORY_JSON_SIZE")
    data = json.loads(raw, object_pairs_hook=p6.unique_object)
    if not isinstance(data, dict):
        raise ValueError("HISTORY_JSON_OBJECT")
    return data


def status(value):
    if value not in STATUSES:
        raise ValueError("INVALID_GLOBALPING_STATUS")
    return value


def project_row(row, target, projected):
    if not isinstance(row, dict):
        raise ValueError("INVALID_GLOBALPING_ROW")
    name = p6.network(row.get("network"))
    if not name or (projected and not NETWORK.fullmatch(name)):
        raise ValueError("INVALID_GLOBALPING_NETWORK")
    outcome = row.get("outcome")
    if outcome not in OUTCOMES or row.get("country") not in ("RU", "DE"):
        raise ValueError("INVALID_GLOBALPING_RESULT")
    number = p6.asn(row.get("reported_asn"))
    # P6 rejects reserved ASNs, but retaining the reported integer allows P6
    # to report the rejected observation rather than silently discarding it.
    if number is None and type(row.get("reported_asn")) is not int:
        raise ValueError("INVALID_GLOBALPING_ASN")
    result = {"country": row["country"], "reported_asn": row["reported_asn"],
              "network": name if projected else "n-" + hashlib.sha256(name.encode()).hexdigest(),
              "outcome": outcome}
    if row.get("upstream_source", "GLOBALPING") != "GLOBALPING":
        raise ValueError("INVALID_GLOBALPING_LINEAGE")
    for key in BOOL_FIELDS:
        if key in row:
            if row[key] is not None and type(row[key]) is not bool:
                raise ValueError("INVALID_GLOBALPING_BOOLEAN")
            result[key] = row[key]
    for key in INT_FIELDS:
        if key in row:
            if type(row[key]) is not int or not 0 <= row[key] <= 4095:
                raise ValueError("INVALID_GLOBALPING_INTEGER")
            result[key] = row[key]
    for key, expected in (("destination_ip", target["ip"]),
                          ("requested_hostname", target["domain"]),
                          ("ipv6_transport", "NOT_TESTED")):
        if key in row:
            if row[key] != expected:
                raise ValueError("INVALID_GLOBALPING_BINDING")
            result[key] = expected
    if "record_type" in row:
        if row["record_type"] not in ("A", "AAAA"):
            raise ValueError("INVALID_GLOBALPING_RECORD_TYPE")
        result["record_type"] = row["record_type"]
    return result


def project_globalping(report, target, extended, *, projected=False):
    """Explicit allowlist of adapter fields; no raw response or probe name/IP."""
    if (not p6.safe_envelope(report) or report.get("source") != "globalping"
            or report.get("target") != target
            or report.get("upstream_source", "GLOBALPING") != "GLOBALPING"):
        raise ValueError("GLOBALPING_TARGET_OR_ENVELOPE")
    schema = report.get("schema")
    if schema not in ("v42-public-globalping-v1", "v42-public-globalping-v2"):
        raise ValueError("GLOBALPING_SCHEMA")
    if schema.endswith("-v2") and not extended:
        raise ValueError("EXTENDED_NOT_APPROVED")
    result = {"schema": schema, "source": "globalping", "classification": "PUBLIC_DIAGNOSTIC_ONLY",
              "target": target.copy(), "status": status(report.get("status")),
              **p6.SAFETY}
    for key in ("measurement_id",):
        if key in report:
            if not p6.ident(report[key]):
                raise ValueError("GLOBALPING_MEASUREMENT_ID")
            result[key] = report[key]
    for key in ("measurement_created_at_utc", "measurement_updated_at_utc"):
        if key in report:
            result[key] = p6.stamp(report[key])
    result["observations"] = [project_row(row, target, projected)
                              for row in p6.objects(report.get("observations", []), 4)]
    if schema.endswith("-v2"):
        result["tcp_status"] = status(report.get("tcp_status"))
        result["service_measurements"] = []
        for batch in p6.objects(report.get("service_measurements", []), 3):
            kind = batch.get("kind")
            if kind not in ("HTTPS", "DNS_A", "DNS_AAAA"):
                raise ValueError("GLOBALPING_SERVICE_KIND")
            scope = "EXACT_IP" if kind == "HTTPS" else "DOMAIN_LEVEL"
            if batch.get("scope") != scope:
                raise ValueError("GLOBALPING_SERVICE_SCOPE")
            entry = {"kind": kind, "scope": scope, "status": status(batch.get("status")),
                     "observations": [project_row(row, target, projected)
                                      for row in p6.objects(batch.get("observations", []), 4)]}
            if "measurement_id" in batch:
                if not p6.ident(batch["measurement_id"]):
                    raise ValueError("GLOBALPING_SERVICE_ID")
                entry["measurement_id"] = batch["measurement_id"]
            for key in ("created_at", "updated_at"):
                if key in batch:
                    entry[key] = p6.stamp(batch[key])
            result["service_measurements"].append(entry)
    p6.normalize(result)
    return result


def valid_identity(pin, run_id, source_sha):
    return (isinstance(pin, dict) and set(pin) == {"release_commit", "manifest_sha256"}
            and isinstance(pin["release_commit"], str) and SHA.fullmatch(pin["release_commit"])
            and isinstance(pin["manifest_sha256"], str) and CHECKSUM.fullmatch(pin["manifest_sha256"])
            and isinstance(run_id, str) and RUN.fullmatch(run_id)
            and isinstance(source_sha, str) and SHA.fullmatch(source_sha))


def history_document(report, target, pin, extended, run_id, source_sha):
    if not valid_identity(pin, run_id, source_sha):
        return None
    projected = project_globalping(report, target, extended)
    if not p6.normalize(projected):
        return None
    return {"schema": SCHEMA, "snapshot": pin, "target": target, "run_id": run_id,
            "source_commit": source_sha, "report": projected}


def validate_document(document, target, pin, extended, run_id, source_sha):
    if (not isinstance(document, dict)
            or set(document) != {"schema", "snapshot", "target", "run_id", "source_commit", "report"}
            or document["schema"] != SCHEMA or document["snapshot"] != pin
            or document["target"] != target or document["run_id"] != run_id
            or document["source_commit"] != source_sha or not valid_identity(pin, run_id, source_sha)):
        raise ValueError("HISTORY_BINDING_MISMATCH")
    projected = project_globalping(document["report"], target, extended, projected=True)
    if projected != document["report"] or not p6.normalize(projected):
        raise ValueError("HISTORY_NOT_SANITIZED")
    return projected


@contextmanager
def deadline(seconds):
    # All production invocation is on a Linux hosted runner; socket timeouts
    # alone do not bound a slow streaming response.
    def expired(*_):
        raise TimeoutError("GITHUB_READ_DEADLINE")
    old_handler = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


def transfer(url, token, cap, *, archive=False):
    headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity",
               "User-Agent": "Geoip-ru-server-v42-public-review",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        if not url.startswith(API + "/"):
            raise ValueError("GITHUB_TOKEN_ORIGIN")
        headers["Authorization"] = "Bearer " + token
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    req = request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=8) as response:
            if (response.status != 200
                    or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                raise ValueError("GITHUB_READ_RESPONSE")
            raw = response.read(cap + 1)
    except HTTPError as exc:
        if not archive or exc.code != 302:
            raise
        # Only the GitHub archive endpoint may redirect. Never forward a
        # token, cookies or response-provided request headers to storage.
        location = exc.headers.get("Location", "")
        exc.close()
        parsed = urlsplit(location)
        host = parsed.hostname or ""
        if (parsed.scheme != "https" or parsed.username or parsed.password
                or parsed.port not in (None, 443)
                or not (host.endswith(".blob.core.windows.net")
                        or host.endswith(".actions.githubusercontent.com"))):
            raise ValueError("GITHUB_ARCHIVE_REDIRECT") from None
        return transfer(location, "", cap)
    if len(raw) > cap or not raw:
        raise ValueError("GITHUB_READ_SIZE")
    return raw


def api_json(path, token):
    data = json.loads(transfer(API + path, token, MAX_API), object_pairs_hook=p6.unique_object)
    if not isinstance(data, dict):
        raise ValueError("GITHUB_API_OBJECT")
    return data


def load_release_pin(env):
    token = env.get("GH_TOKEN", "")
    with deadline(30):
        commit = api_json("/branches/release", token)["commit"]["sha"]
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise ValueError("RELEASE_COMMIT")
        body = api_json("/contents/geoip_RU_v41_release_manifest.json?ref=" + commit, token)
        if body.get("encoding") != "base64" or not isinstance(body.get("content"), str):
            raise ValueError("RELEASE_MANIFEST_ENCODING")
        raw = base64.b64decode("".join(body["content"].split()), validate=True)
        if not 0 < len(raw) <= 16384 or body.get("size") != len(raw):
            raise ValueError("RELEASE_MANIFEST_SIZE")
        checksum = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_bytes(raw)
            load_manifest(path, checksum)
        return {"release_commit": commit, "manifest_sha256": checksum}


def eligible_runs(rows, now, current_run):
    if not isinstance(rows, list) or len(rows) > MAX_RUNS:
        raise ValueError("HISTORY_RUN_LIMIT")
    result = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        created = p6.timestamp(row.get("created_at"))
        repo = row.get("head_repository")
        if (type(row.get("id")) is int and RUN.fullmatch(str(row["id"]))
                and str(row["id"]) != current_run
                and isinstance(row.get("head_sha"), str) and SHA.fullmatch(row["head_sha"])
                and created and now - p6.TTL <= created <= now
                and row.get("head_branch") == "main" and row.get("event") in ("schedule", "workflow_dispatch")
                and row.get("status") == "completed" and row.get("conclusion") == "success"
                and isinstance(repo, dict) and repo.get("full_name") == REPO):
            result.append(row)
    return result


def read_zip(raw):
    if not 0 < len(raw) <= MAX_ZIP:
        raise ValueError("HISTORY_ZIP_SIZE")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if (len(entries) != 1 or entries[0].filename != "history.json"
                or entries[0].is_dir() or not 0 < entries[0].file_size <= MAX_JSON):
            raise ValueError("HISTORY_ZIP_CONTENTS")
        with archive.open(entries[0]) as stream:
            return decode_json(stream.read(MAX_JSON + 1))


def load_history(env, target, pin, extended, now):
    token = env.get("GH_TOKEN", "")
    run_id = env.get("GITHUB_RUN_ID", "")
    if not token or not RUN.fullmatch(run_id):
        return [], "UNAVAILABLE"
    reports, failed = [], False
    try:
        with deadline(75):
            data = api_json(f"/actions/workflows/{WORKFLOW}/runs?branch=main&status=success&per_page={MAX_RUNS}",
                            token)
            for row in eligible_runs(data["workflow_runs"], now, run_id):
                rid = str(row["id"])
                try:
                    data = api_json(f"/actions/runs/{rid}/artifacts?per_page=10", token)
                    artifacts = data["artifacts"]
                    if not isinstance(artifacts, list) or len(artifacts) > 10:
                        raise ValueError("HISTORY_ARTIFACT_LIMIT")
                    matches = [a for a in artifacts if isinstance(a, dict)
                               and a.get("name") == "v42-public-review-history-" + rid
                               and a.get("expired") is False]
                    if not matches:
                        continue
                    if len(matches) != 1:
                        raise ValueError("HISTORY_ARTIFACT_IDENTITY")
                    artifact = matches[0]
                    aid = artifact["id"]
                    size = artifact["size_in_bytes"]
                    if (type(aid) is not int or aid <= 0 or type(size) is not int
                            or not 0 < size <= MAX_ZIP):
                        raise ValueError("HISTORY_ARTIFACT_SIZE")
                    raw = transfer(f"{API}/actions/artifacts/{aid}/zip", token, MAX_ZIP, archive=True)
                    document = read_zip(raw)
                    # Different target or release: expected, not a corrupt artifact.
                    if document.get("target") != target or document.get("snapshot") != pin:
                        continue
                    if not extended and document.get("report", {}).get("schema") == "v42-public-globalping-v2":
                        continue
                    reports.append(validate_document(document, target, pin, extended, rid, row["head_sha"]))
                except HTTPError as exc:
                    failed = True
                    if exc.code == 429:
                        break
                except TimeoutError:
                    raise
                except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError,
                        zipfile.BadZipFile, RecursionError):
                    failed = True
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        failed = True
    return reports, "PARTIAL" if failed else ("AVAILABLE" if reports else "NO_COMPATIBLE_HISTORY")
