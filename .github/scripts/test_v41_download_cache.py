import hashlib
import json
from pathlib import Path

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
        acquire_archive("role2", spec, "https://example.org/two", tmp_path / "invalid", store)
    assert not (tmp_path / "invalid").exists()
    assert len(calls) == 1


def test_mismatched_download_sha_is_never_published(tmp_path, monkeypatch):
    store = tmp_path / "cache"
    store.mkdir()

    def curl(command, *, check):
        Path(command[-1]).write_bytes(b"x")

    monkeypatch.setattr("v41_download_cache.subprocess.run", curl)
    with pytest.raises(ValueError, match="SHA-256"):
        acquire_archive("archive", {"bytes": 1, "sha256": "a" * 64}, "https://example.org/asset",
                        tmp_path / "out", store)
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
