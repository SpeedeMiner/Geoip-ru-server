#!/usr/bin/env python3
"""Fault injection for immutable publication generations and missing snapshot assets."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from v41_publication_generation import (
    SnapshotAssetVerifier, describe, discover_pending, reconcile_snapshot, reconcile_snapshot_live,
)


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

                    def upload(batch):
                        for path in batch:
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
                    upload=lambda batch: writes.extend(p.name for p in batch),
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

        def upload(batch):
            self.assertFalse(actual["assets"])
            mutate("upload")
            actual["assets"].extend({"name": path.name, "state": "uploaded"} for path in batch)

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

    def test_batch_partial_response_loss_resume_and_idempotence(self):
        tag = "v41.3"
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / f"asset-{i}" for i in range(17)]
            for path in paths:
                path.write_bytes(path.name.encode())
            metadata = {"tagName": tag, "isDraft": True, "isPrerelease": False, "assets": []}
            batches = []
            reads = []

            def read(repo, observed_tag):
                self.assertEqual((repo, observed_tag), ("owner/repo", tag))
                reads.append(1)
                return copy.deepcopy(metadata)

            def command(repo, action, observed_tag, *args):
                self.assertEqual((repo, observed_tag), ("owner/repo", tag))
                if action == "upload":
                    self.assertNotIn("--clobber", args)
                    self.assertTrue(metadata["isDraft"])
                    names = [Path(arg).name for arg in args]
                    self.assertFalse(set(names) & {asset["name"] for asset in metadata["assets"]})
                    batches.append(names)
                    # First response is lost after a partial upload; the
                    # second is unconfirmed too, but all remaining bytes arrive.
                    uploaded = args[:7] if len(batches) == 1 else args
                    metadata["assets"].extend(
                        {"name": Path(arg).name, "size": Path(arg).stat().st_size,
                         "digest": "sha256:" + hashlib.sha256(Path(arg).read_bytes()).hexdigest(),
                         "state": "uploaded"} for arg in uploaded
                    )
                elif action == "edit":
                    self.assertEqual(len(metadata["assets"]), len(paths))
                    metadata["isDraft"] = False
                else:
                    self.fail(f"unexpected command {action}")

            with (patch("v41_publication_generation.release_view", side_effect=read),
                  patch("v41_publication_generation.release_command", side_effect=command)):
                with self.assertRaisesRegex(ValueError, "incomplete inventory"):
                    reconcile_snapshot_live("owner/repo", tag, paths, sleep=lambda _: None)
                self.assertTrue(metadata["isDraft"])
                self.assertEqual(len(batches), 1)
                self.assertEqual(len(metadata["assets"]), 7)
                reads.clear()
                reconcile_snapshot_live("owner/repo", tag, paths, sleep=lambda _: None)
                self.assertEqual(len(batches[1]), 10)
                self.assertEqual(len(reads), 6)
                self.assertFalse(metadata["isDraft"])
                reconcile_snapshot_live("owner/repo", tag, paths, sleep=lambda _: None)
                self.assertEqual(len(batches), 2)

    def test_batch_ref_or_remote_change_stops_writes(self):
        tag = "v41.3"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset"
            path.write_bytes(b"good")
            draft = {"tagName": tag, "isDraft": True, "isPrerelease": False, "assets": []}
            published = dict(draft, isDraft=False)
            for changed in (published, dict(draft, assets=[{"name": "foreign"}]),
                            dict(draft, assets=[{"name": "asset", "size": 4, "digest": "sha256:bad"}])):
                with self.subTest(changed=changed):
                    with (patch("v41_publication_generation.release_view", side_effect=[draft, changed]),
                          patch("v41_publication_generation.release_command") as command):
                        with self.assertRaises(ValueError):
                            reconcile_snapshot_live("owner/repo", tag, [path])
                        command.assert_not_called()
            with (patch("v41_publication_generation.release_view", return_value=draft),
                  patch("v41_publication_generation.release_command") as command):
                checks = iter([None, ValueError("ref moved")])

                def check_ref():
                    error = next(checks)
                    if error:
                        raise error

                with self.assertRaisesRegex(ValueError, "ref moved"):
                    reconcile_snapshot_live("owner/repo", tag, [path], check_ref=check_ref)
                command.assert_not_called()

    def test_snapshot_local_hash_once_and_remote_fallback_is_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset"
            path.write_bytes(b"good")
            asset = {"name": path.name, "size": 4, "digest": "sha256:" + hashlib.sha256(b"good").hexdigest()}
            remote = b"good"

            def download(args, **kwargs):
                (Path(args[args.index("--dir") + 1]) / path.name).write_bytes(remote)

            with patch("v41_publication_generation.describe", wraps=describe) as hashed:
                verifier = SnapshotAssetVerifier([path])
                for _ in range(17):
                    verifier.verify("owner/repo", "v41.3", path, asset)
                self.assertEqual(hashed.call_count, 1)
                with patch("v41_publication_generation.subprocess.run", side_effect=download):
                    verifier.verify("owner/repo", "v41.3", path, dict(asset, digest=None))
                    remote = b"evil"
                    with self.assertRaisesRegex(ValueError, "asset bytes mismatch"):
                        verifier.verify("owner/repo", "v41.3", path, dict(asset, digest=None))
                path.write_bytes(b"evil")
                with self.assertRaisesRegex(ValueError, "local snapshot asset changed"):
                    verifier.verify("owner/repo", "v41.3", path, asset)

    def test_local_hash_must_match_the_bound_manifest_before_remote_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset"
            path.write_bytes(b"good")
            expected = {path.name: describe(path)}
            self.assertEqual(SnapshotAssetVerifier([path], expected).check(path), expected[path.name])
            path.write_bytes(b"evil")
            with (patch("v41_publication_generation.release_view") as read,
                  patch("v41_publication_generation.release_command") as write):
                with self.assertRaisesRegex(ValueError, "asset differs from manifest"):
                    reconcile_snapshot_live("owner/repo", "v41.3", [path], expected_assets=expected)
                read.assert_not_called()
                write.assert_not_called()
            with self.assertRaisesRegex(ValueError, "inventory differs from manifest"):
                SnapshotAssetVerifier([path], {})

    def test_concurrent_existing_asset_change_during_batch_blocks_publication(self):
        tag = "v41.3"
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ("a", "b")]
            for path in paths:
                path.write_bytes(path.name.encode())

            def asset(path):
                return {"name": path.name, "size": 1, "state": "uploaded",
                        "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}

            metadata = {"tagName": tag, "isDraft": True, "isPrerelease": False,
                        "assets": [asset(paths[0])]}
            writes = []

            def command(repo, action, observed_tag, *args):
                self.assertEqual((repo, observed_tag), ("owner/repo", tag))
                writes.append(action)
                self.assertEqual(action, "upload")
                self.assertEqual(args, (str(paths[1]),))
                metadata["assets"][0]["digest"] = "sha256:" + "0" * 64
                metadata["assets"].append(asset(paths[1]))

            with (patch("v41_publication_generation.release_view", side_effect=lambda *_: copy.deepcopy(metadata)),
                  patch("v41_publication_generation.release_command", side_effect=command)):
                with self.assertRaisesRegex(ValueError, "asset digest mismatch"):
                    reconcile_snapshot_live("owner/repo", tag, paths, sleep=lambda _: None)
            self.assertEqual(writes, ["upload"])
            self.assertTrue(metadata["isDraft"])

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
