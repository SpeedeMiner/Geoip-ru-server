"""Validate immutable archive bytes and keep HTTP metadata revalidation private."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


ARCHIVE_CAP = 128 << 20
METADATA_CAP = 4 << 20
MAX_VALIDATOR_AGE = 15 * 60
SHA256 = re.compile(r"[0-9a-f]{64}")
UPSTREAM = "v41-upstream-inputs.tar.gz"
BLOCK = "v41-block-inputs.tar.gz"
REGISTRY = "v41-registry-inputs.tar.gz"
RAW = ("as-ip-blocks.tar.gz", "v41-riswhois-inputs.tar.gz")


def regular_file(path):
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError("invalid cache file type")
    return stream


def copy_verified(source, destination, size, digest):
    with regular_file(source) as reader, destination.open("xb") as writer:
        sha = hashlib.sha256()
        remaining = size
        while remaining and (chunk := reader.read(min(1 << 20, remaining))):
            sha.update(chunk)
            writer.write(chunk)
            remaining -= len(chunk)
        if remaining or reader.read(1) or sha.hexdigest() != digest:
            raise ValueError("SHA-256 or size mismatch")


def acquire_archive(name, spec, url, destination, store, *, use_cas=False):
    """The pinned manifest supplies both bounds and content identity on every use."""
    size, digest = spec["bytes"], spec["sha256"]
    if type(size) is not int or not 0 < size <= ARCHIVE_CAP or not SHA256.fullmatch(digest):
        raise ValueError("invalid previous archive identity")
    with TemporaryDirectory(dir=destination.parent) as directory:
        stage = Path(directory)
        verified = stage / "verified"
        obj = store / digest if store is not None else None
        try:
            if obj is None:
                raise FileNotFoundError
            copy_verified(obj, verified, size, digest)
        except FileNotFoundError:
            payload = stage / "download"
            if use_cas:
                from v42_locked_inputs_cas import PUBLIC, TAG, object_name, public_fetch

                try:
                    if public_fetch(f"{PUBLIC}/{TAG}/{object_name(spec)}", payload, size, allow_missing=True):
                        copy_verified(payload, verified, size, digest)
                        print(f"CAS archive HIT: {name}", flush=True)
                    else:
                        print(f"CAS archive MISS: {name}", flush=True)
                except (OSError, ValueError, subprocess.SubprocessError):
                    verified.unlink(missing_ok=True)
                    print(f"CAS archive UNAVAILABLE_OR_INVALID: {name}; using pinned snapshot", flush=True)
            if not verified.exists():
                payload.unlink(missing_ok=True)
                subprocess.run(
                    ["curl", "--fail", "--location", "--silent", "--show-error",
                     "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
                     "--max-time", "90", "--max-filesize", str(size), url, "-o", str(payload)],
                    check=True,
                )
                copy_verified(payload, verified, size, digest)
            if obj is not None:
                with TemporaryDirectory(dir=store) as staging:
                    blob = Path(staging) / "blob"
                    copy_verified(verified, blob, size, digest)
                    try:
                        os.link(blob, obj)
                    except FileExistsError:
                        # A concurrent writer must have published the same bytes.
                        copy_verified(obj, stage / "concurrent", size, digest)
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid immutable archive cache object for {name}") from exc
        verified.replace(destination)


def restore_snapshot_archives(scripts, url, manifest, output, previous_provenance, candidate_provenance,
                              candidate_upstream, candidate_block, candidate_registry, reduced, store=None, use_cas=False):
    sizes = json.loads(manifest.read_bytes())["assets"]
    names = (UPSTREAM, BLOCK, REGISTRY, *RAW) if reduced else (UPSTREAM, BLOCK)
    paths = {name: output / name for name in names}
    if store is not None:
        store.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not stat.S_ISDIR(store.lstat().st_mode):
            raise ValueError("invalid immutable archive cache directory")

    def fetch(name):
        try:
            acquire_archive(name, sizes[name], f"{url}/{name}", paths[name], store, use_cas=use_cas)
        except (KeyError, TypeError, OSError, ValueError) as exc:
            label = "upstream archive" if name == UPSTREAM else "mandatory source archive"
            raise ValueError(f"previous {label} does not match release manifest: {name} ({exc})") from exc

    def restore(kind, side, provenance, archive):
        command = ["python3", str(scripts / "bundle_v41_registry_inputs.py")]
        if kind == "upstream":
            command.extend(("--upstream-catalog", str(scripts.parent / "data/v41-upstream-sources.json")))
        if kind == "block":
            command.append("--block-inputs")
        subprocess.run([*command, "restore", str(provenance), str(archive), str(output / f"{side}-{kind}")],
                       check=True)

    jobs = [("upstream", UPSTREAM, candidate_upstream), ("block", BLOCK, candidate_block)]
    if reduced:
        jobs.append(("registry", REGISTRY, candidate_registry))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(fetch, names))
        restores = []
        for kind, name, candidate in jobs:
            restores.append(pool.submit(restore, kind, "previous", previous_provenance, paths[name]))
            restores.append(pool.submit(restore, kind, "candidate", candidate_provenance, candidate))
        for future in restores:
            future.result()


def load_http_record(path):
    try:
        with regular_file(path) as stream:
            raw = stream.read(2 * METADATA_CAP)
    except FileNotFoundError:
        return None
    doc = json.loads(raw)
    body = base64.b64decode(doc["body"], validate=True)
    if (not 0 < len(body) <= METADATA_CAP or hashlib.sha256(body).hexdigest() != doc["sha256"]
            or not isinstance(json.loads(body), dict)):
        raise ValueError("invalid cached upstream metadata")
    validators = doc["validators"]
    if not validators or any(name not in ("etag", "last-modified") or not valid_header(value)
                             for name, value in validators.items()):
        raise ValueError("invalid cached HTTP validators")
    return doc["fetched_at"], validators, body


def valid_header(value):
    return isinstance(value, str) and 0 < len(value) <= 1024 and all(" " <= char <= "~" for char in value)


def response_headers(raw):
    # curl includes interim responses and redirects. Only the final response
    # can revalidate the payload downloaded from this request URL.
    headers = {}
    for line in raw.splitlines():
        if line.startswith(b"HTTP/"):
            headers.clear()
        elif b":" in line:
            name, value = line.decode("latin-1").split(":", 1)
            headers[name.lower()] = value.strip()
    return headers


def conditional_metadata(url, output, cache_dir, transfer, *, clock=time.time):
    """Use a private, URL/auth-scoped validator record only after an HTTPS response."""
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = cache_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("HTTP metadata cache must be private to the build user")
    token_scope = hashlib.sha256(os.environ.get("GH_TOKEN", "").encode()).hexdigest()
    key = hashlib.sha256(f"v41-http-metadata-v1\0{token_scope}\0{url}".encode()).hexdigest()
    record_path = cache_dir / key
    record = load_http_record(record_path)
    now = clock()
    validators = {}
    if record is not None and 0 <= now - record[0] <= MAX_VALIDATOR_AGE:
        validators = record[1]
    conditional = {"If-None-Match": validators["etag"]} if "etag" in validators else (
        {"If-Modified-Since": validators["last-modified"]} if "last-modified" in validators else {})
    status, raw_headers = transfer(url, output, conditional)
    headers = response_headers(raw_headers)
    if status == 304:
        if (not conditional or not 0 <= clock() - record[0] <= MAX_VALIDATOR_AGE
                or any(headers.get(key, value) != value for key, value in validators.items())
                or "no-store" in headers.get("cache-control", "").lower()):
            raise ValueError("unverified or stale HTTP 304 for upstream metadata")
        output.write_bytes(record[2])
        return
    if status != 200:
        raise ValueError("unexpected HTTP status for upstream metadata")
    body = output.read_bytes()
    if not isinstance(json.loads(body), dict):
        raise ValueError("invalid upstream metadata object")
    fresh = {name: headers[name] for name in ("etag", "last-modified") if valid_header(headers.get(name))}
    if not fresh or "no-store" in headers.get("cache-control", "").lower():
        record_path.unlink(missing_ok=True)
        return
    document = {"fetched_at": now, "validators": fresh, "body": base64.b64encode(body).decode("ascii"),
                "sha256": hashlib.sha256(body).hexdigest()}
    with TemporaryDirectory(dir=cache_dir) as directory:
        part = Path(directory) / "record"
        part.write_text(json.dumps(document), encoding="ascii")
        part.replace(record_path)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path)
    parser.add_argument("--cas", dest="use_cas", action="store_true", help="Try public CAS for pinned archive bytes")
    parser.add_argument("--reduced", action="store_true")
    parser.add_argument("url")
    for name in ("manifest", "output", "previous_provenance", "candidate_provenance",
                 "candidate_upstream", "candidate_block", "candidate_registry"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        restore_snapshot_archives(Path(__file__).resolve().parent, **vars(args))
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")
