#!/usr/bin/env python3
"""Fault injection for immutable publication generations and missing snapshot assets."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from v41_publication_generation import discover_pending, reconcile_snapshot


class SnapshotRecoveryTests(unittest.TestCase):
    def test_resume_after_each_interrupted_write_without_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ("a", "b", "c")]
            for path in paths:
                path.write_bytes(path.name.encode())
            for stop in range(1, 6):
                with self.subTest(stop=stop):
                    metadata = None
                    writes = []
                    calls = 0

                    def interrupted():
                        nonlocal calls
                        calls += 1
                        if calls == stop:
                            raise RuntimeError("lost response after successful mutation")

                    def read():
                        return copy.deepcopy(metadata)

                    def create():
                        nonlocal metadata
                        self.assertIsNone(metadata)
                        metadata = {"tagName": "v41.3", "isDraft": True, "isPrerelease": False, "assets": []}
                        writes.append("create")
                        interrupted()

                    def upload(path):
                        self.assertNotIn(path.name, {a["name"] for a in metadata["assets"]})
                        metadata["assets"].append({"name": path.name, "digest": hashlib.sha256(path.read_bytes()).hexdigest()})
                        writes.append(path.name)
                        interrupted()

                    def publish():
                        self.assertTrue(metadata["isDraft"])
                        metadata["isDraft"] = False
                        writes.append("publish")
                        interrupted()

                    def verify(path, asset):
                        if asset["digest"] != hashlib.sha256(path.read_bytes()).hexdigest():
                            raise ValueError("wrong bytes")

                    args = dict(read=read, create=create, upload=upload, publish=publish, verify=verify,
                                sleep=lambda _: None)
                    with self.assertRaises(RuntimeError):
                        reconcile_snapshot("v41.3", paths, **args)
                    reconcile_snapshot("v41.3", paths, **args)
                    reconcile_snapshot("v41.3", paths, **args)
                    self.assertEqual(writes, ["create", "a", "b", "c", "publish"])
                    self.assertFalse(metadata["isDraft"])

    def test_snapshot_never_replaces_wrong_or_unknown_existing_assets(self):
        path = Path("test")
        for asset in ({"name": "test", "digest": "wrong"}, {"name": "foreign"}):
            writes = []
            with self.assertRaises(ValueError):
                reconcile_snapshot(
                    "v41.3", [path],
                    read=lambda: {"tagName": "v41.3", "isDraft": True, "isPrerelease": False, "assets": [asset]},
                    create=lambda: writes.append("create"),
                    upload=lambda p: writes.append(p.name),
                    publish=lambda: writes.append("publish"),
                    verify=lambda p, a: (_ for _ in ()).throw(ValueError("wrong digest")),
                )
            self.assertEqual(writes, [])

    def test_delayed_create_upload_and_publish_readback_never_repeats_writes(self):
        tag = "v41.3"
        actual = None
        visible = None
        lag = 0
        writes = []
        delays = []

        def mutate(operation):
            nonlocal visible, lag
            visible = copy.deepcopy(actual)
            lag = 2
            writes.append(operation)

        def read():
            nonlocal lag
            if lag:
                lag -= 1
                return copy.deepcopy(visible)
            return copy.deepcopy(actual)

        def create():
            nonlocal actual
            self.assertIsNone(actual)
            mutate("create")
            actual = {"tagName": tag, "isDraft": True, "isPrerelease": False, "assets": []}

        def upload(path):
            self.assertFalse(actual["assets"])
            mutate("upload")
            actual["assets"].append({"name": path.name, "state": "uploaded"})

        def publish():
            self.assertTrue(actual["isDraft"])
            mutate("publish")
            actual["isDraft"] = False

        reconcile_snapshot(tag, [Path("a")], read=read, create=create, upload=upload,
                           publish=publish, verify=lambda p, a: None, sleep=delays.append)
        self.assertEqual(writes, ["create", "upload", "publish"])
        self.assertFalse(actual["isDraft"])
        self.assertGreaterEqual(len(delays), 6)

    def test_absent_readback_is_bounded_and_does_not_repeat_create(self):
        writes = []
        delays = []
        with self.assertRaisesRegex(ValueError, "snapshot creation not observed"):
            reconcile_snapshot("v41.3", [Path("a")], read=lambda: None,
                               create=lambda: writes.append("create"),
                               upload=lambda p: writes.append("upload"),
                               publish=lambda: writes.append("publish"),
                               verify=lambda p, a: None, sleep=delays.append)
        self.assertEqual(writes, ["create"])
        self.assertEqual(delays, [2, 4, 2, 4, 8, 8, 8])

    def test_delayed_existing_draft_is_not_created_again(self):
        tag = "v41.3"
        metadata = {"tagName": tag, "isDraft": False, "isPrerelease": False,
                    "assets": [{"name": "a"}]}
        observations = iter([None, None, metadata, metadata])
        writes = []
        reconcile_snapshot(tag, [Path("a")], read=lambda: next(observations),
                           create=lambda: writes.append("create"),
                           upload=lambda p: writes.append("upload"),
                           publish=lambda: writes.append("publish"),
                           verify=lambda p, a: None, sleep=lambda _: None)
        self.assertEqual(writes, [])

    def test_wrong_asset_during_readback_fails_closed_without_publish(self):
        tag = "v41.3"
        metadata = {"tagName": tag, "isDraft": True, "isPrerelease": False, "assets": []}
        writes = []

        def upload(path):
            writes.append("upload")
            metadata["assets"].append({"name": "foreign", "state": "uploaded"})

        with self.assertRaisesRegex(ValueError, "unexpected existing snapshot asset"):
            reconcile_snapshot(tag, [Path("a")], read=lambda: copy.deepcopy(metadata),
                               create=lambda: writes.append("create"), upload=upload,
                               publish=lambda: writes.append("publish"),
                               verify=lambda p, a: None, sleep=lambda _: None)
        self.assertEqual(writes, ["upload"])

    def test_pending_generation_binds_original_artifact_and_parent(self):
        repo = "example/geoip"
        sha, parent, source, tree = "a" * 40, "b" * 40, "c" * 40, "d" * 40
        tag = "geoip-v41-snapshot-123.2"
        raw = json.dumps({"source_commit": source, "workflow_run": f"https://github.com/{repo}/actions/runs/123",
                          "run_attempt": 2}).encode()
        digest = hashlib.sha256(raw).hexdigest()
        payloads = {
            "actions/runs/123/attempts/2": {"id": 123, "run_attempt": 2, "head_sha": source,
                                          "head_branch": "main", "path": ".github/workflows/geoip-v41.yml", "event": "push"},
            f"git/ref/tags/{tag}": {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": sha}},
            f"git/commits/{sha}": {"sha": sha, "parents": [{"sha": parent}], "tree": {"sha": tree},
                                    "message": f"publish\n\nV41-Candidate-Artifact: 55\n\nV41-Manifest-SHA256: {digest}"},
            "actions/artifacts/55": {"id": 55, "name": "geoip-direct-rukzby-v41-candidate", "expired": False,
                                      "workflow_run": {"id": 123}},
            "git/ref/heads/release": {"object": {"sha": parent}},
            f"git/trees/{tree}": {"tree": [{"path": "normalized", "type": "tree"}]},
        }

        def fetch(url, timeout):
            return (tag + "\n").encode() if url.endswith("_tag.txt") else raw

        def api(path):
            return payloads[path.removeprefix(f"repos/{repo}/")]

        result = discover_pending(repo, sha, fetch=fetch, api=api)
        self.assertEqual(result["pending_artifact_id"], "55")
        self.assertEqual(result["pending_digest"], digest)
        self.assertEqual(result["pending_parent"], parent)
        self.assertEqual(result["pending_mode"], "v42")
        payloads["git/ref/heads/release"]["object"]["sha"] = sha
        self.assertEqual(discover_pending(repo, sha, fetch=fetch, api=api), result)
        payloads["git/ref/heads/release"]["object"]["sha"] = "e" * 40
        with self.assertRaises(ValueError):
            discover_pending(repo, sha, fetch=fetch, api=api)
        payloads["git/ref/heads/release"]["object"]["sha"] = parent
        payloads["actions/artifacts/55"]["workflow_run"]["id"] = 124
        with self.assertRaises(ValueError):
            discover_pending(repo, sha, fetch=fetch, api=api)


if __name__ == "__main__":
    unittest.main()
