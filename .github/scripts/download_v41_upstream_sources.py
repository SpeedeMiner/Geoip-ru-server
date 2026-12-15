#!/usr/bin/env python3
"""Resolve published data upstream once per build, verify and record the exact bytes."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import quote

from v41_diagnostic_sources import HXEHEX_FILES, HXEHEX_REPO, STATUS, placeholder, advisory_group, advisory_url

METADATA_CAP = 4 << 20
MAX_VALIDATOR_AGE = 15 * 60


def _regular_file(path):
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError("invalid cache file type")
    return stream


def _valid_header(value):
    return isinstance(value, str) and 0 < len(value) <= 1024 and all(" " <= char <= "~" for char in value)


def _response_headers(raw):
    headers = {}
    for line in raw.splitlines():
        if line.startswith(b"HTTP/"):
            headers.clear()
        elif b":" in line:
            name, value = line.decode("latin-1").split(":", 1)
            headers[name.lower()] = value.strip()
    return headers


def _load_http_record(path):
    try:
        with _regular_file(path) as stream:
            raw = stream.read(2 * METADATA_CAP)
    except FileNotFoundError:
        return None
    doc = json.loads(raw)
    body = base64.b64decode(doc["body"], validate=True)
    if (not 0 < len(body) <= METADATA_CAP or hashlib.sha256(body).hexdigest() != doc["sha256"]
            or not isinstance(json.loads(body), dict)):
        raise ValueError("invalid cached upstream metadata")
    validators = doc["validators"]
    if not validators or any(name not in ("etag", "last-modified") or not _valid_header(value)
                             for name, value in validators.items()):
        raise ValueError("invalid cached HTTP validators")
    return doc["fetched_at"], validators, body


def conditional_metadata(url, output, cache_dir, transfer, *, clock=time.time):
    """Use a private, URL/auth-scoped validator record only after an HTTPS response."""
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = cache_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("HTTP metadata cache must be private to the build user")
    token_scope = hashlib.sha256(os.environ.get("GH_TOKEN", "").encode()).hexdigest()
    key = hashlib.sha256(f"v41-http-metadata-v1\0{token_scope}\0{url}".encode()).hexdigest()
    record_path = cache_dir / key
    record = _load_http_record(record_path)
    now = clock()
    validators = {}
    if record is not None and 0 <= now - record[0] <= MAX_VALIDATOR_AGE:
        validators = record[1]
    conditional = {"If-None-Match": validators["etag"]} if "etag" in validators else (
        {"If-Modified-Since": validators["last-modified"]} if "last-modified" in validators else {})
    status, raw_headers = transfer(url, output, conditional)
    headers = _response_headers(raw_headers)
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
    fresh = {name: headers[name] for name in ("etag", "last-modified") if _valid_header(headers.get(name))}
    if not fresh or "no-store" in headers.get("cache-control", "").lower():
        record_path.unlink(missing_ok=True)
        return
    document = {"fetched_at": now, "validators": fresh, "body": base64.b64encode(body).decode("ascii"),
                "sha256": hashlib.sha256(body).hexdigest()}
    with TemporaryDirectory(dir=cache_dir) as directory:
        part = Path(directory) / "record"
        part.write_text(json.dumps(document), encoding="ascii")
        part.replace(record_path)

CAP = 64 * 1024 * 1024
PART = re.compile(r"[A-Za-z0-9_.-]+")
SHA1 = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
API = "https://api.github.com/repos/"

# Family and conservative distinct-CIDR floors. Published v41 baseline counts:
# Escapingworm 88, Kyoresuas v4/v6 635/74, W1ZARDZ 953. A correct commit or asset
# hash proves identity, not that the publisher returned a complete list.
TEXT_PREFIX_FEEDS = {
    "escapingworm-operator-cidr.txt": (None, 40),
    "kyoresuas-ru-standard-ipv4.txt": (4, 300),
    "kyoresuas-ru-standard-ipv6.txt": (6, 35),
    "w1zardz-ru-ipv4.txt": (4, 450),
}


def validate_text_prefix_feed(name, data):
    family, minimum = TEXT_PREFIX_FEEDS[name]
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{name}: expected UTF-8 CIDR feed") from exc
    networks = set()
    for line_number, raw in enumerate(text.splitlines(), 1):
        token = raw.partition("#")[0].strip()
        if not token:
            continue
        try:
            addr, sep, bits = token.partition("/")
            if not sep or "%" in addr or not bits.isascii() or not bits.isdigit():
                raise ValueError
            net = ipaddress.ip_network(token, strict=True)
            if net.prefixlen == 0 or (family is not None and net.version != family):
                raise ValueError
        except ValueError:
            expected = f"IPv{family} CIDR" if family else "IPv4/IPv6 CIDR"
            raise ValueError(f"{name}:{line_number}: expected an aligned non-default {expected}") from None
        networks.add(net)
    if len(networks) < minimum:
        raise ValueError(f"{name}: only {len(networks)} distinct CIDRs; minimum={minimum}")
    return tuple(sum(net.version == version for net in networks) for version in (4, 6))


def safe_path(value):
    return isinstance(value, str) and all(
        PART.fullmatch(p) and p not in (".", "..") for p in value.split("/")
    )


class TransferError(RuntimeError):
    """A remote fetch failed, distinct from malformed metadata or a wrong hash."""

    def __init__(self, url):
        super().__init__(f"upstream transfer failed: {url}")
        self.url = url


def _transfer(url, output, cap, *, metadata=False, headers=(), header_path=None):
    cmd = ["curl", "--fail", "--location", "--silent", "--show-error",
           "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
           "--max-time", "150", "--retry", "3", "--retry-all-errors",
           "--retry-max-time", "180", "--max-filesize", str(cap)]
    if header_path is not None:
        cmd += ["--dump-header", str(header_path), "--write-out", "%{http_code}"]
    for name, value in headers:
        cmd += ["--header", f"{name}: {value}"]
    token = os.environ.get("GH_TOKEN") if metadata else None
    if token:
        # Header via stdin, never printed or sent to the raw/asset origin.
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", token):
            raise ValueError("invalid GitHub API token format")
        cmd += ["--header", "@-"]
    try:
        result = subprocess.run([*cmd, "--output", str(output), url],
                       input=f"Authorization: Bearer {token}\n".encode() if token else None,
                       check=True, timeout=240, stdout=subprocess.PIPE)
        if header_path is not None:
            status = int(result.stdout)
            if status == 304:
                return status
    except subprocess.CalledProcessError as exc:
        # Local write, invocation and TLS trust failures are not source outages.
        if exc.returncode in {5, 6, 7, 16, 18, 22, 28, 52, 55, 56, 92, 95, 96}:
            raise TransferError(url) from exc
        raise
    if output.stat().st_size == 0:
        raise TransferError(url)
    if output.stat().st_size > cap:
        raise ValueError(f"oversized response: {url}")
    return int(result.stdout) if header_path is not None else None


def download(url, output, cap, *, metadata=False):
    _transfer(url, output, cap, metadata=metadata)


def revalidate(url, output, headers):
    header_path = output.with_suffix(".headers")
    status = _transfer(url, output, METADATA_CAP, metadata=True, header_path=header_path,
                       headers=[("Cache-Control", "no-cache"), *headers.items()])
    return status, header_path.read_bytes()


def resolve(group, get):
    repo, files = group["repository"], group["files"]
    if not safe_path(repo) or repo.count("/") != 1 or not isinstance(files, dict) or not files:
        raise ValueError("invalid source repository or files")
    if any(not safe_path(k) or "/" in k or not safe_path(v) for k, v in files.items()):
        raise ValueError(f"invalid source path in {repo}")
    if set(group) == {"repository", "branch", "files"} and safe_path(group["branch"]):
        branch = get(f"{API}{repo}/branches/{quote(group['branch'], safe='')}")
        commit = branch["commit"]["sha"]
        root = branch["commit"]["commit"]["tree"]["sha"]
        if not SHA1.fullmatch(commit) or not SHA1.fullmatch(root):
            raise ValueError(f"invalid Git commit/tree in {repo}")
        cache = {}

        def entry(tree, path):
            for i, component in enumerate(path.split("/")):
                if tree not in cache:
                    listing = get(f"{API}{repo}/git/trees/{tree}")
                    if listing.get("truncated") or listing.get("sha") != tree:
                        raise ValueError(f"unusable Git tree in {repo}")
                    cache[tree] = {x["path"]: x for x in listing["tree"]}
                x = cache[tree][component]
                if i + 1 == len(path.split("/")):
                    return x
                if x["type"] != "tree" or not SHA1.fullmatch(x["sha"]):
                    raise ValueError(f"not a Git directory: {repo}/{path}")
                tree = x["sha"]

        for local, path in files.items():
            x = entry(root, path)
            if x["type"] != "blob" or x["mode"] not in {"100644", "100755"} or not SHA1.fullmatch(x["sha"]):
                raise ValueError(f"not an ordinary Git blob: {repo}/{path}")
            yield local, f"https://raw.githubusercontent.com/{repo}/{commit}/{path}", x["size"], x["sha"], None
    elif set(group) == {"repository", "release", "files"} and group["release"] == "latest":
        release = get(f"{API}{repo}/releases/latest")
        tag = release["tag_name"]
        if not safe_path(tag) or tag == "latest" or release["draft"] or release["prerelease"]:
            raise ValueError(f"invalid stable release in {repo}")
        assets = {x["name"]: x for x in release["assets"]}
        for local, path in files.items():
            x = assets[path]
            url = f"https://github.com/{repo}/releases/download/{quote(tag, safe='')}/{path}"
            digest = x.get("digest", "")
            if (x["browser_download_url"] != url or x["state"] != "uploaded"
                    or not isinstance(digest, str) or not digest.startswith("sha256:")
                    or not SHA256.fullmatch(digest[7:])):
                raise ValueError(f"no verifiable release asset in {repo}: {path}")
            yield local, url, x["size"], None, digest[7:]
    else:
        raise ValueError(f"invalid upstream selector in {repo}")


def fetch(catalog, provenance, root=Path("."), *, transfer=download, profile="legacy"):
    groups = json.loads(catalog.read_text(encoding="utf-8"))
    if not isinstance(groups, list) or not groups:
        raise ValueError("empty upstream catalog")
    from v42_sources import select
    groups = select(groups, profile)
    names = [name for group in groups for name in group["files"]]
    if len(set(names)) != len(names) or any(not safe_path(name) or "/" in name for name in names):
        raise ValueError("duplicate or invalid source filename")
    seen = set(names)
    with TemporaryDirectory(dir=root) as directory:
        staging = Path(directory)
        cache_dir = os.environ.get("V41_HTTP_CACHE_DIR")

        def fetch_group(task):
            position, group = task
            rows = []

            def get(url):
                path = staging / f"metadata-{position}.json"
                if cache_dir and transfer is download:
                    conditional_metadata(url, path, Path(cache_dir), revalidate)
                else:
                    transfer(url, path, METADATA_CAP, metadata=True)
                return json.loads(path.read_bytes())

            def unavailable(name, url):
                (staging / name).write_bytes(placeholder(url))
                rows.append(f"ROLLING {name}\t{name}\t{url}\t-\t0\t{STATUS}\n")
                print(f"::warning::{name}: diagnostic input unavailable, no routing change", flush=True)

            advisory = advisory_group(group)
            diagnostic = group == {"repository": HXEHEX_REPO, "branch": "main", "files": HXEHEX_FILES}
            # Resolve all paths together, so a metadata outage cannot mix commits
            # or leave partially staged output for this publisher.
            try:
                entries = list(resolve(group, get))
            except (TransferError, KeyError, ValueError) as exc:
                if not advisory and (not diagnostic or not isinstance(exc, TransferError)):
                    raise
                for name in group["files"]:
                    unavailable(name, advisory_url(name) if advisory else exc.url)
                return rows
            for name, url, size, git_hash, release_hash in entries:
                if advisory and type(size) is int and 0 <= size <= 100:
                    unavailable(name, advisory_url(name))
                    continue
                if type(size) is not int or not 0 < size <= CAP:
                    raise ValueError(f"duplicate or invalid source: {name}")
                part = staging / name
                try:
                    transfer(url, part, size)
                except TransferError:
                    if not (diagnostic or advisory):
                        raise
                    unavailable(name, advisory_url(name) if advisory else url)
                    continue
                data = part.read_bytes()
                actual = hashlib.sha256(data).hexdigest()
                if (len(data) != size or (release_hash and actual != release_hash)
                        or (git_hash and hashlib.sha1(f"blob {size}\0".encode() + data).hexdigest() != git_hash)):
                    if advisory:
                        unavailable(name, advisory_url(name))
                        continue
                    raise ValueError(f"upstream identity mismatch: {name} ({url})")
                if advisory:
                    from build_v41_overlay import parse_geoip_dat
                    try:
                        categories = parse_geoip_dat(part)
                        if not any(categories.values()):
                            raise ValueError("empty advisory DAT")
                    except (ValueError, UnicodeError, OSError):
                        unavailable(name, advisory_url(name))
                        continue
                if name in TEXT_PREFIX_FEEDS:
                    count4, count6 = validate_text_prefix_feed(name, data)
                    print(f"{name}: validated distinct CIDRs IPv4={count4}, IPv6={count6}", flush=True)
                rows.append(f"ROLLING {name}\t{name}\t{url}\t{actual}\t{size}\tdownloaded\n")
                print(f"{name}: {size} bytes sha256={actual} {url}", flush=True)
            return rows

        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(fetch_group, enumerate(groups)))
        # This independent upstream sidecar must match the DAT from the same release.
        if {"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"} <= seen:
            sidecar = (staging / "v2fly-geoip.dat.sha256sum").read_text(encoding="ascii").split()
            if (len(sidecar) != 2 or sidecar[1] not in ("geoip.dat", "*geoip.dat")
                    or sidecar[0] != hashlib.sha256((staging / "v2fly-geoip.dat").read_bytes()).hexdigest()):
                raise ValueError("v2fly checksum sidecar does not match its GeoIP DAT")
        for name in sorted(seen):
            (staging / name).replace(root / name)
        with provenance.open("a", encoding="utf-8") as out:
            out.writelines(row for reply in replies for row in reply)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog", type=Path, required=True)
    p.add_argument("--provenance", type=Path, required=True)
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--profile", default="legacy")
    a = p.parse_args()
    fetch(a.catalog, a.provenance, a.root, profile=a.profile)
