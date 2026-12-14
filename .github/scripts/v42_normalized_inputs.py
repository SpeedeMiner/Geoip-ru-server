"""Read the v42 normalized contract. Counts before normalization include duplicates."""

import gzip
import hashlib
import ipaddress
import json
import re
from pathlib import Path


def _check(condition):
    if not condition:
        raise ValueError("invalid v42 normalized manifest or data")


def _digest(value):
    _check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))


# The Core normalized inventory is deliberately smaller than the complete
# routing input inventory (RIR, BGP, hard masks and registries are separate).
CORE_FILES = {
    "iana-global-exceptions": "geoip_RU_iana_global_exceptions.txt",
    "iana-non-global": "geoip_RU_iana_non_global_prefixes.txt",
    "loyalsoldier-private": "loyalsoldier-private.dat",
}
CORE_CATEGORIES = {
    "iana-global-exceptions": "text",
    "iana-non-global": "text",
    "loyalsoldier-private": "PRIVATE",
    "private": "PRIVATE",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _check(key not in result)
        result[key] = value
    return result


def _verified_bytes(path, size, digest):
    _check(type(size) is int and size > 0)
    _digest(digest)
    _check(path.resolve() == path and path.is_file())
    _check(path.stat().st_size == size)
    data = path.read_bytes()
    _check(len(data) == size)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch for {path}")
    return data


class NormalizedInputs:
    def __init__(self, directory, *, raw_dir=None):
        self.root = Path(directory).resolve()
        self.index = {}
        manifest_path = self.root / "manifest.json"
        data = manifest_path.read_bytes()
        manifest = json.loads(data)
        self.schema_version = manifest.get("schema_version") if isinstance(manifest, dict) else None
        if self.schema_version == "v42-core-v1":
            _check(raw_dir is not None and manifest_path.resolve() == manifest_path)
            self._read_core(json.loads(data, object_pairs_hook=_unique_object), Path(raw_dir).resolve())
            return
        _check(raw_dir is None)
        try:
            _check(manifest["schema_version"] == "v42-normalized-v1")
            sources = set()
            for item in manifest["inputs"]:
                source = item["source_id"]
                _check(re.fullmatch("[a-z0-9-]+", source))
                _check(source not in sources and source != "private")
                sources.add(source)
                _digest(item["input_sha256"])
                _check(item["status"] == "ok")
                for field in ("invalid", "skipped"):
                    _check(type(item[field]) is int and item[field] >= 0)
            _check(sources)
            for item in manifest["sets"]:
                source, cat = item["source_id"], item["raw_category"]
                _check(isinstance(cat, str))
                key = source, cat
                _check(key not in self.index)
                if key == ("private", "PRIVATE"):
                    expected = "private.cidr.gz"
                else:
                    _check(source in sources)
                    expected = f"{source}/c-{hashlib.sha256(cat.encode()).hexdigest()}.cidr.gz"
                _check(item["path"] == expected)
                _digest(item["normalized_sha256"])
                for stage in ("before", "after"):
                    for family in ("ipv4", "ipv6"):
                        stats = item[stage][family]
                        _check(type(stats["cidrs"]) is int and stats["cidrs"] >= 0)
                        _check(re.fullmatch("[0-9]+", stats["addresses"]))
                self.index[key] = item
            _check(("private", "PRIVATE") in self.index)
            _check({s for s, _ in self.index} == sources | {"private"})
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed normalized manifest") from exc

    def _read_core(self, manifest, raw_dir):
        _check(set(manifest) == {"schema_version", "source_profile", "inputs", "sets"})
        _check(manifest["source_profile"] == "core-v42")
        _check(isinstance(manifest["inputs"], list) and isinstance(manifest["sets"], list))
        sources = set()
        try:
            for item in manifest["inputs"]:
                _check(set(item) == {"source_id", "raw_path", "input_bytes", "input_sha256",
                                     "status", "invalid", "skipped"})
                source = item["source_id"]
                _check(source in CORE_FILES and source not in sources)
                _check(item["raw_path"] == CORE_FILES[source])
                _check(item["status"] == "ok" and type(item["invalid"]) is int and item["invalid"] == 0)
                _check(type(item["skipped"]) is int and item["skipped"] >= 0)
                _verified_bytes(raw_dir / CORE_FILES[source], item["input_bytes"], item["input_sha256"])
                sources.add(source)
            _check(sources == CORE_FILES.keys())
            for item in manifest["sets"]:
                source, cat = item["source_id"], item["raw_category"]
                key = source, cat
                _check(source in CORE_CATEGORIES and cat == CORE_CATEGORIES[source] and key not in self.index)
                fields = {"source_id", "raw_category", "path", "normalized_sha256",
                          "normalized_bytes", "before", "after"}
                if source != "private":
                    fields |= {"min_bits_32", "min_bits_128"}
                _check(set(item) == fields)
                expected = ("private.cidr.gz" if source == "private" else
                            f"{source}/c-{hashlib.sha256(cat.encode()).hexdigest()}.cidr.gz")
                _check(item["path"] == expected)
                _digest(item["normalized_sha256"])
                _check(type(item["normalized_bytes"]) is int and item["normalized_bytes"] > 0)
                for stage in ("before", "after"):
                    _check(set(item[stage]) == {"ipv4", "ipv6"})
                    for family in ("ipv4", "ipv6"):
                        stats = item[stage][family]
                        _check(set(stats) == {"cidrs", "addresses"})
                        _check(type(stats["cidrs"]) is int and stats["cidrs"] >= 0)
                        _check(isinstance(stats["addresses"], str) and re.fullmatch("[0-9]+", stats["addresses"]))
                        _check((stats["cidrs"] == 0) == (int(stats["addresses"]) == 0))
                for version, bits in ((4, 32), (6, 128)):
                    pre, post = (item[stage][f"ipv{version}"] for stage in ("before", "after"))
                    _check(int(pre["addresses"]) >= int(post["addresses"]))
                    if source != "private":
                        _check(pre["cidrs"] >= post["cidrs"])
                    if source != "private":
                        minimum = item[f"min_bits_{bits}"]
                        _check(type(minimum) is int and
                               (0 <= minimum <= bits if pre["cidrs"] else minimum == bits + 1))
                self.index[key] = item
            _check(self.index.keys() == {(s, c) for s, c in CORE_CATEGORIES.items()})
            # A Core reader is an integrity boundary, not a lazy inventory check.
            for key in self.index:
                nets = self.load(*key)
                _check(nets)
                if key[0] in {"private", "loyalsoldier-private"}:
                    _check({n.version for n in nets} == {4, 6})
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed Core normalized manifest") from exc

    def load(self, source_id, raw_category):
        item = self.index[source_id, raw_category]
        if self.schema_version == "v42-core-v1":
            path = self.root / item["path"]
            data = _verified_bytes(path, item["normalized_bytes"], item["normalized_sha256"])
        else:
            path = (self.root / item["path"]).resolve()
            _check(path.is_relative_to(self.root))
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != item["normalized_sha256"]:
                raise ValueError(f"SHA-256 mismatch for {path}")
        nets = tuple(ipaddress.ip_network(s) for s in gzip.decompress(data).decode("ascii").splitlines())
        for version in (4, 6):
            group = [n for n in nets if n.version == version]
            stats = item["after"][f"ipv{version}"]
            _check(len(group) == stats["cidrs"])
            _check(sum(n.num_addresses for n in group) == int(stats["addresses"]))
            if self.schema_version == "v42-core-v1":
                _check(group == list(ipaddress.collapse_addresses(group)))
        return nets

    def private(self):
        return self.load("private", "PRIVATE")
