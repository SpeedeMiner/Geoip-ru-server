import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import v42_locked_inputs_cas as cas
from v41_release_manifest import RIS_SNAPSHOT, CORE, MANIFEST


class LockedInputsCASTest(unittest.TestCase):
    def setUp(self):
        self.tag = "geoip-v41-snapshot-123.1"
        self.commit = "a" * 40
        self.source = "b" * 40
        self.payload = {name: name.encode() for name in RIS_SNAPSHOT}
        for name in CORE[::2]:
            self.payload[name + ".sha256sum"] = (
                hashlib.sha256(self.payload[name]).hexdigest() + "  " + name + "\n"
            ).encode()
        self.payload[MANIFEST] = json.dumps({
            "schema": 3, "source_commit": self.source, "run_attempt": 1,
            "workflow_run": f"https://github.com/{cas.REPO}/actions/runs/123",
            "assets": {name: self.spec(data) for name, data in self.payload.items()},
        }).encode()
        self.digest = self.spec(self.payload[MANIFEST])["sha256"]
        self.index = {"schema": 1, "snapshot_tag": self.tag, "release_commit": self.commit,
                      "release_manifest_sha256": self.digest, "source_commit": self.source,
                      "objects": {name: self.spec(data) for name, data in self.payload.items()}}
        self.name = cas.index_name(self.commit, self.digest)
        self.urls = {
            f"https://api.github.com/repos/{cas.REPO}/git/ref/tags/{self.tag}": json.dumps({
                "ref": f"refs/tags/{self.tag}", "object": {"type": "commit", "sha": self.commit}
            }).encode(),
            f"{cas.RAW}/{self.commit}/{MANIFEST}": self.payload[MANIFEST],
            f"{cas.PUBLIC}/{cas.TAG}/{self.name}": cas.canonical(self.index),
        }
        for name, data in self.payload.items():
            self.urls[f"{cas.PUBLIC}/{cas.TAG}/{cas.object_name(self.index['objects'][name])}"] = data

    @staticmethod
    def spec(data):
        return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def fetch(self, url, dest, cap):
        data = self.urls[url]
        if len(data) > cap:
            raise ValueError("oversized fixture")
        dest.write_bytes(data)

    def run_restore(self, dest):
        cas.restore(self.tag, self.commit, self.digest, dest, self.fetch)

    def test_restore_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "restored"
            self.run_restore(dest)
            self.assertEqual({p.name: p.read_bytes() for p in dest.iterdir()}, self.payload)
            with self.assertRaises(ValueError):
                self.run_restore(dest)

    def test_corrupt_object_and_missing_index_fail_closed(self):
        obj = cas.object_name(self.index["objects"]["as-ip-blocks.tar.gz"])
        self.urls[f"{cas.PUBLIC}/{cas.TAG}/{obj}"] = b"wrong"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "restored"
            with self.assertRaises(ValueError):
                self.run_restore(dest)
            self.assertFalse(dest.exists())
            del self.urls[f"{cas.PUBLIC}/{cas.TAG}/{self.name}"]
            with self.assertRaises(KeyError):
                self.run_restore(dest)
            self.assertFalse(dest.exists())

    def test_self_consistent_forged_index_rejected(self):
        self.index["source_commit"] = "c" * 40
        self.urls[f"{cas.PUBLIC}/{cas.TAG}/{self.name}"] = cas.canonical(self.index)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "trusted manifest"):
                self.run_restore(Path(tmp) / "restored")

    def test_wrong_pin_and_rolling_rejected(self):
        for tag, commit, digest in (("latest-geoip-client-v41", self.commit, self.digest),
                                    (self.tag, "main", self.digest),
                                    (self.tag, self.commit, "0" * 64)):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    cas.restore(tag, commit, digest, Path(tmp) / "out", self.fetch)

    def test_duplicate_json_and_bad_object_name(self):
        with self.assertRaises(ValueError):
            cas.parse_json(b'{"a":1,"a":2}')
        self.index["objects"]["../escape"] = self.spec(b"x")
        with self.assertRaises(ValueError):
            cas.parse_index(cas.canonical(self.index), self.name)

    def test_capacity_exact_and_overflow(self):
        assets = {"existing": {"size": cas.MAX_TOTAL - 1}}
        self.assertEqual(cas.capacity(assets, {"new": {"bytes": 1}}), {"new": {"bytes": 1}})
        with self.assertRaises(ValueError):
            cas.capacity(assets, {"new": {"bytes": 2}})
        with patch.object(cas, "MAX_ASSETS", 1):
            with self.assertRaises(ValueError):
                cas.capacity(assets, {"new": {"bytes": 1}})

    def test_gc_boundary_and_references(self):
        now = datetime(2026, 12, 13, tzinfo=timezone.utc)
        names = ["sha256-" + c * 64 for c in "abcd"]
        old = (now - timedelta(days=7, seconds=1)).isoformat()
        assets = {name: {"created_at": old} for name in names}
        assets[names[3]]["created_at"] = (now - timedelta(days=7)).isoformat()
        self.assertEqual(cas.orphan_names(assets, {names[0]}, {names[1]}, now), [names[2]])

    def test_gc_refuses_missing_referenced_object(self):
        raw = cas.canonical(self.index)
        asset = {"state": "uploaded", "size": len(raw), "digest": "sha256:" + self.spec(raw)["sha256"]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "broken stored snapshot"):
                cas.referenced_objects({self.name: asset}, Path(tmp), self.fetch)

    def test_writer_context(self):
        with patch.dict(cas.os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                cas.require_writer()
        with patch.dict(cas.os.environ, {
            "GITHUB_REPOSITORY": cas.REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": self.commit,
            "GITHUB_WORKFLOW_REF": f"{cas.REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main",
        }, clear=True):
            cas.require_writer()
            with patch.dict(cas.os.environ, {"GITHUB_REF": "refs/heads/feature"}):
                with self.assertRaises(ValueError):
                    cas.require_writer()


if __name__ == "__main__":
    unittest.main()
