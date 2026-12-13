#!/usr/bin/env python3
"""Read-only review of one exact historical export candidate; never authorize or seed."""
from contextlib import contextmanager
import base64
import csv
from functools import partial
import gzip
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

import v42_cas_acceptance as acceptance
import v42_locked_inputs_cas as cas
from verify_v41_ipverse_archive import BoundedTarInput, StrictTarInfo
from verify_v41_snapshot_replay import PROVENANCE, load_manifest, restore_inputs
from v41_release_manifest import MANIFEST

CHUNK = 1 << 20
OVERLAP = 1024
MAX_MEMBER = 256 * 1024**2
MAX_EXPANDED = 2 * 1024**3
MAX_MEMBERS = 1_000_000
SECRET = re.compile(
    rb"(?P<private_key>-----BEGIN (?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----)"
    rb"|(?P<github_token>gh[pousr]_[A-Za-z0-9]{30,255})"
    rb"|(?P<github_pat>github_pat_[A-Za-z0-9_]{30,255})"
    rb"|(?P<aws_access_key>(?:AKIA|ASIA)[A-Z0-9]{16})"
    rb"|(?P<slack_token>xox[baprs]-[A-Za-z0-9-]{10,200})"
    rb"|(?P<google_api_key>AIza[0-9A-Za-z_-]{35})"
    rb"|(?P<bearer_header>(?i:authorization[ \t]*[:=][ \t]*bearer[ \t]+)[A-Za-z0-9._~+/-]{12,200})"
)
RESTRICTED = re.compile(rb"(?i:ipinfo(?:[._ -]lite|\.io)|iplocate(?:\.io|[._ -])|discovery[-_ /]cache)")
COMPRESSED = (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00",
              b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd")
ARCHIVES = {
    "as-ip-blocks.tar.gz", "v41-block-inputs.tar.gz", "v41-registry-inputs.tar.gz",
    "v41-riswhois-inputs.tar.gz", "v41-upstream-inputs.tar.gz",
}
RIS_GZIP = {"riswhoisdump.IPv4.gz", "riswhoisdump.IPv6.gz"}
EXPECTED_PROVENANCE = {
    "hydra-geoip.dat", "loyalsoldier-by.dat", "loyalsoldier-private.dat",
    "loyalsoldier-ru.dat", "v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum",
    "w1zardz-ru-ipv4.txt", "telegram-official-cidrs.txt", "delegated-afrinic-latest",
    "delegated-apnic-latest", "delegated-arin-extended-latest", "delegated-lacnic-latest",
    "delegated-ripencc-latest", "iana-ipv4-special-registry.csv",
    "iana-ipv6-special-registry.csv", "as-ip-blocks.tar.gz", "antifilter-ip.lst",
    "antifilter-ipresolve.lst", "geoip_RU_v38_approved_blocked_baseline.txt",
    "geoip_RU_v38_pinned_antifilter-ip.lst", "geoip_RU_v38_pinned_antifilter-ipresolve.lst",
    "geoip_RU_v38_pinned_antifilter-subnet.lst", "antifilter-subnet.lst",
    "antifilter-ipsum.lst", "antifilter-community.lst", "refilter-ipsum.lst",
}


class AuditFailure(ValueError):
    """Failure with a diagnostic constructed only from trusted static labels."""


def require(condition, reason):
    if not condition:
        raise AuditFailure(reason)


def failure_reason(exc):
    # Do not serialize arbitrary third-party exception messages or filenames.
    return str(exc) if type(exc) is AuditFailure else type(exc).__name__


@contextmanager
def audit_stage(stage):
    try:
        yield
    except Exception as exc:
        raise AuditFailure(f"{stage}: {failure_reason(exc)}") from None


def credential_json_context(data, match):
    """Classify a complete small JSON member using only fixed output labels."""
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        return "unknown"
    if not isinstance(obj, dict):
        return "unknown"
    # A raw match is never waived by its context. Do not log dynamic keys,
    # scalar values, excerpts, or fingerprints of potentially secret bytes.
    found = set()
    pending = [(obj, "other")]
    while pending:
        value, context = pending.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                label = context
                if value is obj:
                    label = key if key in {"metadata", "prefixes", "asn"} else "other"
                if match in key.encode("utf-8", errors="surrogatepass"):
                    found.add(label + "-key")
                pending.append((child, label))
        elif isinstance(value, list):
            pending.extend((child, context) for child in value)
        elif isinstance(value, str) and match in value.encode("utf-8", errors="surrogatepass"):
            found.add(context + "-value")
    return next(iter(found)) if len(found) == 1 else "unknown"


def aws_metadata_evidence(data, match):
    """Describe only documented fields and lexical shape, never their values."""
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        return "field=unknown shape=unknown origin=unknown"
    metadata = obj.get("metadata") if isinstance(obj, dict) else None
    if not isinstance(metadata, dict):
        return "field=unknown shape=unknown origin=unknown"
    fields = {"handle", "description", "countryCode", "country", "origin",
              "category", "networkRole"}
    findings = set()
    for field, value in metadata.items():
        if not isinstance(value, str):
            continue
        raw = value.encode("utf-8", errors="surrogatepass")
        for hit in re.finditer(re.escape(match), raw):
            left, right = hit.span()
            if raw == match:
                shape = "whole-field"
            elif ((left > 0 and re.fullmatch(rb"[A-Za-z0-9]", raw[left-1:left]))
                  or (right < len(raw) and re.fullmatch(rb"[A-Za-z0-9]", raw[right:right+1]))):
                shape = "embedded-alphanumeric"
            else:
                shape = "delimited"
            findings.add((field if field in fields else "other", shape))
    field, shape = next(iter(findings)) if len(findings) == 1 else ("unknown", "unknown")
    origin = "authoritative" if metadata.get("origin") == "authoritative" else "other"
    return f"field={field} shape={shape} origin={origin}"


def upstream_member_evidence(data, name, commit):
    """Compare with an exact upstream GitHub object, not a rolling master ref.

    The archive's Git commit comment may be absent. Never guess a commit or
    query a credential provider. This is lineage evidence, not secret clearance.
    """
    if not isinstance(commit, str) or not cas.COMMIT.fullmatch(commit):
        return "NO_PIN"
    parts = name.parts
    if (len(parts) != 4 or parts[-3] != "as" or parts[-1] not in {"aggregated.json", "ipv4-aggregated.txt", "ipv6-aggregated.txt"}
            or not re.fullmatch(r"[1-9][0-9]{0,9}", parts[-2])
            or int(parts[-2]) > 0xFFFFFFFF):
        return "UNSUPPORTED_MEMBER"
    url = ("https://api.github.com/repos/ipverse/as-ip-blocks/contents/"
           f"as/{parts[-2]}/{parts[-1]}?ref={commit}")
    try:
        response = subprocess.run(
            ["curl", "--disable", "--silent", "--show-error", "--fail",
             "--proto", "=https", "--connect-timeout", "10", "--max-time", "30",
             "--max-filesize", str(2 * CHUNK), url],
            capture_output=True, check=True, timeout=35,
        )
        obj = json.loads(response.stdout)
        if (not isinstance(obj, dict) or obj.get("encoding") != "base64"
                or obj.get("type") != "file" or obj.get("size") != len(data)):
            return "INVALID_RESPONSE"
        raw = base64.b64decode("".join(obj["content"].split()), validate=True)
        return "MATCH" if raw == data else "MISMATCH"
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            AttributeError, RecursionError):
        return "UNAVAILABLE"


def ipverse_handle_span(data, name, known_handles):
    """Locate only an authoritative registry handle, never an arbitrary metadata value."""
    parts = name.parts
    if (len(parts) != 4 or parts[-3] != "as" or not re.fullmatch(r"[1-9][0-9]{0,9}", parts[-2])
            or int(parts[-2]) > 0xFFFFFFFF):
        return None
    asn = int(parts[-2])
    if parts[-1] == "aggregated.json":
        try:
            obj = json.loads(data, object_pairs_hook=cas.unique_object)
        except (ValueError, UnicodeError, RecursionError):
            return None
        if not isinstance(obj, dict) or type(obj.get("asn")) is not int or obj["asn"] != asn:
            return None
        metadata = obj.get("metadata")
        if not isinstance(metadata, dict) or metadata.get("origin") != "authoritative":
            return None
        handle = metadata.get("handle")
        if not isinstance(handle, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", handle):
            return None
        fields = list(re.finditer(rb'"handle"\s*:\s*"([A-Za-z0-9_.-]+)"', data))
        if len(fields) != 1 or fields[0].group(1) != handle.encode("ascii"):
            return None
        left, right = fields[0].span(1)
        return asn, left, right, fields[0].group(1)
    if parts[-1] in {"ipv4-aggregated.txt", "ipv6-aggregated.txt"}:
        header = re.match(rb"\A# AS([1-9][0-9]{0,9}) \(([A-Za-z0-9_.-]+)\)\r?\n", data)
        if header and int(header.group(1)) == asn and known_handles.get(asn) == header.group(2):
            left, right = header.span(2)
            return asn, left, right, header.group(2)
    return None


def review_ipverse_handle(data, hit, *, name, evidence, known_handles, reviewed):
    """Classify an embedded AWS-shaped substring only with exact upstream evidence.

    Standalone tokens, other fields, unknown provenance and partial members
    continue to fail closed. No raw handle or match is ever logged.
    """
    span = ipverse_handle_span(data, name, known_handles)
    if span is None:
        return False
    asn, left, right, handle = span
    start, end = hit.span()
    if not left <= start < end <= right:
        return False
    embedded = ((start > left and re.fullmatch(rb"[A-Za-z0-9]", data[start-1:start]))
                or (end < right and re.fullmatch(rb"[A-Za-z0-9]", data[end:end+1])))
    if not embedded or evidence(data) != "MATCH":
        return False
    if name.name == "aggregated.json":
        known_handles[asn] = handle
    reviewed[0] += 1
    return True


def check_bytes(data, *, complete_json=False, evidence=None, handle_review=None):
    # Never print matched content. Detection is heuristic, not proof of absence.
    position = 0
    while hit := SECRET.search(data, position):
        if (hit.lastgroup == "aws_access_key" and handle_review is not None
                and handle_review(data, hit)):
            # Recheck overlapping candidates and every subsequent secret rule.
            position = hit.start() + 1
            continue
        context = credential_json_context(data, hit.group()) if complete_json else "unknown"
        detail = ""
        if evidence is not None and hit.lastgroup == "aws_access_key" and context == "metadata-value":
            detail = " " + aws_metadata_evidence(data, hit.group()) + " upstream=" + evidence(data)
        raise AuditFailure(f"credential signature detected rule={hit.lastgroup} context={context}{detail}")
    require(not RESTRICTED.search(data), "restricted provider/lineage marker detected")


def scan_stream(stream, budget, cap=MAX_MEMBER, *, json_size=None, evidence=None,
                member_size=None, handle_review=None):
    """Scan expanded bytes with bounded reads and overlap for split signatures."""
    total = 0
    tail = b""
    first = True
    while chunk := stream.read(CHUNK):
        if first:
            require(not any(chunk.startswith(magic) for magic in COMPRESSED)
                        and chunk[257:262] != b"ustar", "unsupported nested archive")
            first = False
        total += len(chunk)
        budget[0] -= len(chunk)
        require(total <= cap and budget[0] >= 0, "scan byte limit exceeded")
        data = tail + chunk
        complete_member = member_size is not None and total == len(chunk) == member_size
        check_bytes(data, complete_json=json_size is not None and json_size == len(chunk)
                    and total == len(chunk) and json_size <= CHUNK, evidence=evidence,
                    handle_review=handle_review if complete_member else None)
        tail = data[-OVERLAP:]
    return total


def check_provenance(path):
    seen = set()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        require(reader.fieldnames == ["SOURCE", "LOCAL_FILE", "FETCH_URL",
                                         "SHA256", "BYTES", "STATUS"], "unknown provenance schema")
        for row in reader:
            require(None not in row and all(value is not None for value in row.values()),
                        "malformed provenance row")
            name = row["LOCAL_FILE"]
            require(name in EXPECTED_PROVENANCE and name not in seen
                        and row["STATUS"] == "downloaded", "unexpected provenance member")
            url = urlsplit(row["FETCH_URL"])
            require(url.scheme == "https" and url.hostname and not url.username
                        and not url.password and not url.query and not url.fragment,
                        "unexpected or credential-bearing provenance URL")
            check_bytes(json.dumps(row).encode())
            seen.add(name)
    require(seen == EXPECTED_PROVENANCE, "incomplete provenance inventory")
    return len(seen)


def scan_archive(path, budget, reviewed=None):
    count = 0
    seen = set()
    known_handles = {}
    if reviewed is None:
        reviewed = [0]
    with gzip.open(path, "rb") as compressed:
        bounded = BoundedTarInput(compressed, MAX_EXPANDED)
        with tarfile.open(fileobj=bounded, mode="r|", bufsize=1 << 18,
                          tarinfo=StrictTarInfo) as archive:
            for member in archive:
                count += 1
                name = PurePosixPath(member.name)
                require(count <= MAX_MEMBERS and not name.is_absolute()
                            and ".." not in name.parts and "\\" not in member.name
                            and (member.isfile() or member.isdir())
                            and member.name not in seen, "unsafe or duplicate archive member")
                seen.add(member.name)
                with audit_stage(f"member-{count}-metadata"):
                    check_bytes(json.dumps([member.name, member.pax_headers]).encode())
                if member.isdir():
                    continue
                with audit_stage(f"member-{count}-payload"):
                    require(0 <= member.size <= MAX_MEMBER, "archive member too large")
                    with archive.extractfile(member) as payload:
                        if path.name == "v41-riswhois-inputs.tar.gz" and member.name in RIS_GZIP:
                            with gzip.GzipFile(fileobj=payload) as raw:
                                scan_stream(raw, budget)
                        else:
                            require(not member.name.lower().endswith(
                                (".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".zst")),
                                "unexpected nested archive filename")
                            json_size = member.size if (path.name == "as-ip-blocks.tar.gz"
                                                        and name.suffix == ".json") else None
                            evidence = handle_review = None
                            if (path.name == "as-ip-blocks.tar.gz" and name.name in
                                    {"aggregated.json", "ipv4-aggregated.txt", "ipv6-aggregated.txt"}):
                                commit = archive.pax_headers.get("comment")
                                evidence = partial(upstream_member_evidence, name=name, commit=commit)
                                handle_review = partial(review_ipverse_handle, name=name, evidence=evidence,
                                                        known_handles=known_handles, reviewed=reviewed)
                            require(scan_stream(payload, budget, json_size=json_size, evidence=evidence,
                                                member_size=member.size, handle_review=handle_review) == member.size,
                                    "archive member size mismatch")
            require(archive.fileobj.read(512) == bytes(512), "incomplete tar footer")
            while data := archive.fileobj.read(1 << 18):
                require(not any(data), "unexpected data after tar footer")
    require(count > 0, "empty archive")
    return count


def audit_snapshot(snapshot, source, work):
    manifest = load_manifest(snapshot / MANIFEST, acceptance.PIN)
    require(manifest["source_commit"] == acceptance.BASE, "wrong historical source")
    require(set(manifest["assets"]) | {MANIFEST} == {p.name for p in snapshot.iterdir()},
                "snapshot asset inventory mismatch")
    require(ARCHIVES <= set(manifest["assets"]), "expected archive inventory missing")
    with audit_stage("provenance"):
        rows = check_provenance(snapshot / PROVENANCE)
    # The existing replay verifier checks hashes, bundle schemas and exact source catalog.
    with audit_stage("replay-verifier"):
        restore_inputs(manifest, snapshot, source, work / "verified-inputs")
    budget = [MAX_EXPANDED]
    members = 0
    reviewed = [0]
    for index, path in enumerate(sorted(snapshot.iterdir()), 1):
        # Manifest validation fixes the top-level inventory. Never log member names.
        with audit_stage(f"asset-{index}:{path.name}"):
            if path.name in ARCHIVES:
                members += scan_archive(path, budget, reviewed)
            else:
                with path.open("rb") as stream:
                    scan_stream(stream, budget)
    print(f"CAS_EXPORT_CONTENT_SCAN: PASS assets={len(manifest['assets']) + 1} "
          f"archives={len(ARCHIVES)} members={members} provenance_rows={rows} "
          f"scanned_bytes={MAX_EXPANDED - budget[0]} manifest={acceptance.PIN} "
          f"verified_embedded_registry_handle_matches={reviewed[0]}", flush=True)
    print("CAS_LICENSE_REVIEW: NOT_RUN (owner-requested exception); "
          "CAS_EXPORT_AUTHORIZATION: PENDING_REVIEW; CAS_SERVICE_WRITE: NOT_RUN", flush=True)


def main():
    require(os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
                and os.environ.get("GITHUB_REPOSITORY") == cas.REPO
                and os.environ.get("GITHUB_HEAD_REF") == "chore/v42-cas-bootstrap"
                and os.environ.get("PR_BASE") == acceptance.BASE,
                "bootstrap audit requires exact read-only PR base")
    workspace = Path(os.environ["GITHUB_WORKSPACE"])
    for side, sha in (("base", acceptance.BASE), ("head", os.environ["PR_HEAD"])):
        actual = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(workspace / side), "rev-parse", "HEAD"],
            text=True).strip()
        require(actual == sha and cas.COMMIT.fullmatch(sha), "checkout identity mismatch")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
        work = Path(directory)
        snapshot = acceptance.historical_fixture(work)
        os.environ.pop("GH_TOKEN", None)
        os.environ.pop("GITHUB_TOKEN", None)
        audit_snapshot(snapshot, workspace / "base", work)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not leak archive contents, matched strings or subprocess arguments.
        print(f"CAS_EXPORT_CONTENT_SCAN: BLOCKED ({failure_reason(exc)})", file=sys.stderr)
        sys.exit(1)
