#!/usr/bin/env python3
"""Resolve published data upstream once per build, verify and record the exact bytes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import quote

from v41_download_cache import METADATA_CAP, conditional_metadata
from v41_diagnostic_sources import HXEHEX_FILES, HXEHEX_REPO, STATUS, placeholder, advisory_group, advisory_url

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
    discovery = profile == "discovery-v42"
    header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
    if discovery and (any((root / name).exists() or (root / name).is_symlink() for name in seen)
                      or provenance.is_symlink() or (provenance.exists()
                                                     and provenance.read_text(encoding="utf-8") != header)):
        raise ValueError("Discovery requires fresh output and provenance")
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

            def discovery_unavailable(error):
                # The entire publisher group shares one observation. Discard
                # any partially fetched members (especially the v2fly pair).
                for name in group["files"]:
                    (staging / name).unlink(missing_ok=True)
                return [f"ROLLING {name}\t{name}\t{error.url}\t-\t0\tdiscovery-unavailable\n"
                        for name in group["files"]]

            advisory = advisory_group(group)
            diagnostic = group == {"repository": HXEHEX_REPO, "branch": "main", "files": HXEHEX_FILES}
            # Resolve all paths together, so a metadata outage cannot mix commits
            # or leave partially staged output for this publisher.
            try:
                entries = list(resolve(group, get))
            except (TransferError, KeyError, ValueError) as exc:
                if discovery and isinstance(exc, TransferError):
                    return discovery_unavailable(exc)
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
                except TransferError as exc:
                    if discovery:
                        return discovery_unavailable(exc)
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
        available = {name for name in seen if (staging / name).is_file()} if discovery else seen
        pair = {"v2fly-geoip.dat", "v2fly-geoip.dat.sha256sum"}
        if discovery and available & pair and not pair <= available:
            raise ValueError("partial Discovery v2fly pair")
        # This independent upstream sidecar must match the DAT from the same release.
        if pair <= available:
            sidecar = (staging / "v2fly-geoip.dat.sha256sum").read_text(encoding="ascii").split()
            if (len(sidecar) != 2 or sidecar[1] not in ("geoip.dat", "*geoip.dat")
                    or sidecar[0] != hashlib.sha256((staging / "v2fly-geoip.dat").read_bytes()).hexdigest()):
                raise ValueError("v2fly checksum sidecar does not match its GeoIP DAT")
        for name in sorted(available):
            (staging / name).replace(root / name)
        write_header = discovery and not provenance.exists()
        with provenance.open("a", encoding="utf-8") as out:
            if write_header:
                out.write(header)
            out.writelines(row for reply in replies for row in reply)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog", type=Path, required=True)
    p.add_argument("--provenance", type=Path, required=True)
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--profile", default="legacy")
    a = p.parse_args()
    fetch(a.catalog, a.provenance, a.root, profile=a.profile)
