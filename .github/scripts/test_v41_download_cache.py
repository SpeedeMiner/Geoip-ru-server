import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from v41_download_cache import MAX_VALIDATOR_AGE, acquire_archive, conditional_metadata


def test_snapshot_cache_deduplicates_content_but_checks_each_role(tmp_path, monkeypatch):
    store = tmp_path / "cache"
    store.mkdir()
    payload = b"pinned compressed bytes"
    spec = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    calls = []

    def curl(command, *, check):
        assert check
        calls.append(command[-3])
        Path(command[-1]).write_bytes(payload)

    monkeypatch.setattr("v41_download_cache.subprocess.run", curl)
    first, second = tmp_path / "first", tmp_path / "second"
    acquire_archive("role1", spec, "https://example.org/one", first, store)
    acquire_archive("role2", spec, "https://example.org/two", second, store)
    assert calls == ["https://example.org/one"]
    assert first.read_bytes() == second.read_bytes() == payload
    assert first.stat().st_ino != second.stat().st_ino

    (store / spec["sha256"]).write_bytes(b"X" * len(payload))
    with pytest.raises(ValueError, match="invalid immutable archive cache object"):
        acquire_archive("role2", spec, "https://example.org/two", tmp_path / "invalid", store, use_cas=True)
    assert not (tmp_path / "invalid").exists()
    assert len(calls) == 1


@pytest.mark.parametrize("case", ["hit", "miss", "error", "timeout", "digest", "size"])
def test_cas_only_on_local_miss_and_reuses_verified_bytes(tmp_path, monkeypatch, case):
    store = tmp_path / "cache"
    store.mkdir()
    payload = b"pinned compressed bytes"
    spec = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    source = "https://example.org/pinned/archive"
    calls = []

    def cas_fetch(url, target, cap, *, allow_missing):
        assert url == ("https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/"
                       f"locked-inputs-cas/sha256-{spec['sha256']}")
        assert cap == len(payload) and allow_missing
        calls.append("cas")
        if case == "miss":
            target.write_bytes(b"404")
            return False
        if case == "error":
            raise subprocess.CalledProcessError(22, "curl")
        if case == "timeout":
            target.write_bytes(b"partial")
            raise subprocess.TimeoutExpired("curl", 1)
        target.write_bytes({"digest": b"X" * len(payload), "size": payload[:-1]}.get(case, payload))
        return True

    def curl(command, *, check):
        assert check and command[-3] == source
        calls.append("source")
        Path(command[-1]).write_bytes(payload)

    monkeypatch.setattr("v42_locked_inputs_cas.public_fetch", cas_fetch)
    monkeypatch.setattr("v41_download_cache.subprocess.run", curl)
    for name in ("first", "second"):
        acquire_archive(name, spec, source, tmp_path / name, store, use_cas=True)
        assert (tmp_path / name).read_bytes() == payload
    assert calls == (["cas"] if case == "hit" else ["cas", "source"])
    assert (store / spec["sha256"]).read_bytes() == payload


@pytest.mark.parametrize("use_cas", [False, True])
def test_mismatched_download_sha_is_never_published(tmp_path, monkeypatch, use_cas):
    store = tmp_path / "cache"
    store.mkdir()

    def cas_fetch(url, target, cap, *, allow_missing):
        assert use_cas
        target.write_bytes(b"x")
        return True

    def curl(command, *, check):
        Path(command[-1]).write_bytes(b"x")

    monkeypatch.setattr("v42_locked_inputs_cas.public_fetch", cas_fetch)
    monkeypatch.setattr("v41_download_cache.subprocess.run", curl)
    with pytest.raises(ValueError, match="SHA-256"):
        acquire_archive("archive", {"bytes": 1, "sha256": "a" * 64}, "https://example.org/asset",
                        tmp_path / "out", store, use_cas=use_cas)
    assert not list(store.iterdir())
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(("validator", "value", "request_header"), [
    ("ETag", '"version1"', "If-None-Match"),
    ("Last-Modified", "Sun, 13 Dec 2026 10:05:05 GMT", "If-Modified-Since"),
])
def test_304_requires_a_fresh_verified_body(tmp_path, validator, value, request_header):
    output, cache = tmp_path / "download", tmp_path / "http"
    url = "https://api.github.com/repos/example/geoip/branches/main"
    data = b'{"commit": {}}'

    def initial(url, target, headers):
        assert not headers
        target.write_bytes(data)
        return 200, f"HTTP/2 200\r\n{validator}: {value}\r\n".encode()

    def unchanged(url, target, headers):
        assert headers == {request_header: value}
        return 304, f"HTTP/2 304\r\n{validator}: {value}\r\n".encode()

    conditional_metadata(url, output, cache, initial, clock=lambda: 1000)
    output.unlink()
    conditional_metadata(url, output, cache, unchanged, clock=lambda: 1001)
    assert output.read_bytes() == data

    def stale(url, target, headers):
        assert not headers
        return 304, b"HTTP/2 304\r\n"

    output.unlink()
    with pytest.raises(ValueError, match="stale HTTP 304"):
        conditional_metadata(url, output, cache, stale, clock=lambda: 1001 + MAX_VALIDATOR_AGE)
    assert not output.exists()

    record, = cache.iterdir()
    metadata = json.loads(record.read_bytes())
    metadata["sha256"] = "0" * 64
    record.write_text(json.dumps(metadata))
    with pytest.raises(ValueError, match="invalid cached upstream metadata"):
        conditional_metadata(url, output, cache, unchanged, clock=lambda: 1001)
    assert not output.exists()
