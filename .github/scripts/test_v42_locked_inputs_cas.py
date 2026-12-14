import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import subprocess
import unittest
import zipfile
from unittest.mock import patch

import v42_locked_inputs_cas as cas
import v42_cas_acceptance as acceptance
from v41_release_manifest import RIS_SNAPSHOT, CORE, MANIFEST
from verify_v41_snapshot_replay import SCHEMAS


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
        self.pin = (self.tag, self.commit, self.digest)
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
        assets = {name: {"created_at": old, "updated_at": old} for name in names}
        assets[names[3]]["updated_at"] = (now - timedelta(days=7)).isoformat()
        self.assertEqual(cas.orphan_names(assets, {names[0]}, {names[1]}, now), [names[2]])

    def test_gc_refuses_missing_referenced_object(self):
        raw = cas.canonical(self.index)
        asset = {"state": "uploaded", "size": len(raw), "digest": "sha256:" + self.spec(raw)["sha256"]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "broken stored snapshot"):
                cas.referenced_objects({self.name: asset}, Path(tmp), self.fetch)

    def test_inventory_create_only_on_404_and_paginate(self):
        release = dict(tag_name=cas.TAG, prerelease=True, draft=False, immutable=False, id=1)
        a = dict(name="sha256-" + "a" * 64, id=1, size=1, state="uploaded")
        b = dict(name="sha256-" + "b" * 64, id=2, size=2, state="starter")
        for exists in (True, False):
            with patch.object(cas, "service_release_exists", return_value=exists), patch.dict(
                cas.os.environ, {"GITHUB_SHA": self.commit}
            ), patch.object(cas, "gh", side_effect=lambda *args: (
                json.dumps(release) if args[:1] == ("api",) and "--paginate" not in args
                else json.dumps([[a], [b]]) if "--paginate" in args else ""
            )) as gh:
                self.assertEqual(set(cas.inventory(create=True)), {a["name"], b["name"]})
                self.assertEqual(any(c.args[:2] == ("release", "create") for c in gh.call_args_list), not exists)
        with patch.object(cas, "service_release_exists", side_effect=ValueError("HTTP 403")), patch.object(cas, "gh") as gh:
            with self.assertRaises(ValueError):
                cas.inventory(create=True)
            gh.assert_not_called()
        for pages in ([], [[a], [a]], [[a], [dict(b, id=1)]], {"not": "pages"}):
            with patch.object(cas, "gh", side_effect=[json.dumps(release), json.dumps(pages)]):
                with self.assertRaises(ValueError):
                    cas.inventory()

    def test_authenticated_service_metadata_requires_exact_http_status(self):
        cases = ((0, "HTTP/2.0 200 OK\n", True),
                 (1, "HTTP/2.0 404 Not Found\n", False),
                 (1, "HTTP/2.0 403 Forbidden\n", None),
                 (1, "HTTP/2.0 429 Too Many Requests\n", None),
                 (1, "HTTP/2.0 500 Internal Server Error\n", None),
                 (0, "HTTP/2.0 404 Not Found\n", None),
                 (1, "HTTP/2.0 200 OK\n", None),
                 (1, "failure: 404\n", None))
        for rc, output, expected in cases:
            with self.subTest(rc=rc, output=output), patch.object(
                cas.subprocess, "run", return_value=subprocess.CompletedProcess([], rc, stdout=output)
            ) as run:
                if expected is None:
                    with self.assertRaises(ValueError):
                        cas.service_release_exists()
                else:
                    self.assertIs(cas.service_release_exists(), expected)
                self.assertEqual(run.call_args.args[0],
                                 ["gh", "api", "--include", "--method", "GET", f"{cas.API}/tags/{cas.TAG}"])

    def test_public_git_tag_lookup_exact_no_credentials(self):
        ref = f"refs/tags/{self.tag}"
        good = f"{self.commit}\t{ref}\n"
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with patch.dict(cas.os.environ, {"GH_TOKEN": "dummy", "GITHUB_TOKEN": "dummy",
                                            "GIT_CONFIG_COUNT": "99"}), patch.object(
                cas.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=good)
            ) as run:
                self.assertEqual(cas.public_tag_commit(self.tag, work), self.commit)
                args, kwargs = run.call_args
                self.assertIn("--refs", args[0])
                self.assertIn(f"https://github.com/{cas.REPO}.git", args[0])
                self.assertEqual(args[0][-1], ref)
                self.assertEqual(kwargs["cwd"], work)
                self.assertNotIn("GH_TOKEN", kwargs["env"])
                self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
                self.assertEqual(kwargs["env"]["GIT_CONFIG_COUNT"], "0")
                self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
            for rc, output in ((2, ""), (128, good), (0, ""), (0, good + good),
                               (0, good.replace(ref, ref + "^{}")),
                               (0, good.replace(ref, ref + "x")),
                               (0, good.replace(self.commit, "f" * 39))):
                with self.subTest(rc=rc, output=output), patch.object(
                    cas.subprocess, "run", return_value=subprocess.CompletedProcess([], rc, stdout=output)
                ):
                    with self.assertRaises(ValueError):
                        cas.public_tag_commit(self.tag, work)
            with patch.object(cas.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    cas.public_tag_commit("latest", work)
                run.assert_not_called()

    def test_public_tag_wrong_object_blocks_before_manifest(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            cas, "public_tag_commit", return_value=self.source
        ), patch.object(cas.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "snapshot tag target mismatch"):
                cas.pinned_index(self.tag, self.commit, self.digest, Path(tmp))
            run.assert_not_called()

    def test_inventory_ignores_download_count_but_detects_identity_changes(self):
        release = dict(tag_name=cas.TAG, prerelease=True, draft=False, immutable=False, id=1)
        a = dict(name="sha256-" + "a" * 64, id=1, size=1, state="uploaded",
                 digest="sha256:" + "a" * 64, download_count=0)
        with patch.object(cas, "gh", side_effect=[
            json.dumps(release), json.dumps([[a]]),
            json.dumps(release), json.dumps([[dict(a, download_count=10)]]),
            json.dumps(release), json.dumps([[dict(a, digest="sha256:" + "b" * 64)]])
        ]):
            first = cas.inventory()
            self.assertEqual(first, cas.inventory())
            self.assertNotEqual(first, cas.inventory())

    def test_duplicate_original_alias_is_verified_before_any_write(self):
        entries = dict(self.index["objects"])
        first, second = "as-ip-blocks.tar.gz", "geoip_RU_quality_report.txt"
        entries[second] = entries[first]
        expected = dict(self.index, objects=entries)
        urls = {f"{cas.PUBLIC}/{self.tag}/{name}": self.payload[name] for name in entries}
        del urls[f"{cas.PUBLIC}/{self.tag}/{second}"]
        def fetch(url, dest, cap):
            data = urls[url]
            self.assertLessEqual(len(data), cap)
            dest.write_bytes(data)
        with patch.object(cas, "require_writer"), patch.object(cas, "APPROVED_SEED_PINS", {self.pin}), patch.object(
            cas, "pinned_index", return_value=expected
        ), patch.object(cas, "inventory") as inventory:
            with self.assertRaises(KeyError):
                cas.seed(self.tag, self.commit, self.digest, fetch)
            inventory.assert_not_called()

    def test_public_redirect_checks_before_request(self):
        url = f"{cas.PUBLIC}/{cas.TAG}/{self.name}"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "asset"
            for target in ("https://evil.example/asset", "http://github.com/asset",
                           "https://github.com@evil.example/asset"):
                with patch.object(cas.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, stdout="302\n" + target
                )) as run:
                    with self.assertRaisesRegex(ValueError, "host"):
                        cas.public_fetch(url, dest, 10)
                    self.assertEqual(run.call_count, 1)
            dest.write_bytes(b"123")
            with patch.object(cas.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout="302\nhttps://release-assets.githubusercontent.com/asset"),
                subprocess.CompletedProcess([], 0, stdout="200\n"),
            ]) as run:
                self.assertTrue(cas.public_fetch(url, dest, 3))
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    self.assertNotIn("--location", call.args[0])
                    self.assertNotIn("--header", call.args[0])
            with patch.object(cas.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="404\n"
            )):
                self.assertFalse(cas.public_fetch(url, dest, 3, allow_missing=True))
                with self.assertRaises(ValueError):
                    cas.public_fetch(url, dest, 3)

    def test_writer_orchestration(self):
        # Fake service starts empty; original Release remains independent.
        for filename, data in self.payload.items():
            self.urls[f"{cas.PUBLIC}/{self.tag}/{filename}"] = data
        for url in list(self.urls):
            if url.startswith(f"{cas.PUBLIC}/{cas.TAG}/"):
                del self.urls[url]
        assets = {}
        uploads = []
        fault = [None]
        def inventory(create=False):
            if fault[0] == "race" and not create:
                return {"unexpected": {}}
            return dict(assets)

        def gh(*args):
            self.assertEqual(args[:3], ("release", "upload", cas.TAG))
            self.assertNotIn("--clobber", args)
            path = Path(args[3])
            self.assertNotIn(path.name, assets)
            if fault[0] == "fail":
                raise subprocess.CalledProcessError(1, args)
            raw = path.read_bytes()
            uploads.append(path.name)
            assets[path.name] = dict(size=len(raw), state="uploaded",
                                     digest="sha256:" + self.spec(raw)["sha256"])
            self.urls[f"{cas.PUBLIC}/{cas.TAG}/{path.name}"] = raw
            if fault[0] == "lost":
                raise subprocess.CalledProcessError(1, args)
            return ""

        def seed():
            cas.seed(self.tag, self.commit, self.digest, self.fetch)

        with patch.object(cas, "require_writer"), patch.object(cas, "APPROVED_SEED_PINS", {self.pin}), patch.object(
            cas, "inventory", side_effect=inventory
        ), patch.object(cas, "gh", side_effect=gh):
            fault[0] = "race"
            with self.assertRaisesRegex(ValueError, "inventory changed"):
                seed()
            self.assertEqual(uploads, [])
            fault[0] = "fail"
            with self.assertRaises(subprocess.CalledProcessError):
                seed()
            self.assertNotIn(self.name, assets)
            fault[0] = "lost"
            with self.assertRaises(subprocess.CalledProcessError):
                seed()
            self.assertEqual(len(uploads), 1)
            self.assertNotIn(self.name, assets)
            fault[0] = None
            seed()
            self.assertEqual(uploads[-1], self.name)
            self.assertEqual(len(uploads), len(assets))
            before = list(uploads)
            seed()
            self.assertEqual(uploads, before)
            # A corrupt existing object never gets overwritten.
            obj = uploads[0]
            self.urls[f"{cas.PUBLIC}/{cas.TAG}/{obj}"] = b"corrupt"
            with self.assertRaises(ValueError):
                seed()
            self.assertEqual(uploads, before)

    def test_missing_object_and_wrong_tag_target(self):
        obj = cas.object_name(self.index["objects"]["as-ip-blocks.tar.gz"])
        del self.urls[f"{cas.PUBLIC}/{cas.TAG}/{obj}"]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "out"
            with self.assertRaises(KeyError):
                self.run_restore(dest)
            self.assertFalse(dest.exists())
            url = f"https://api.github.com/repos/{cas.REPO}/git/ref/tags/{self.tag}"
            self.urls[url] = json.dumps({
                "ref": f"refs/tags/{self.tag}", "object": {"type": "commit", "sha": self.source}
            }).encode()
            with self.assertRaisesRegex(ValueError, "tag target"):
                self.run_restore(dest)
            self.assertFalse(dest.exists())

    def test_candidate_artifact_matches_current_pr_branch_and_head(self):
        head = "c" * 40
        branch = "fix/v42-cas-public-transport"
        payload = b"candidate fixture"
        good = dict(id=12, run_attempt=1, head_sha=head, event="pull_request",
                    head_branch=branch, status="completed", conclusion="success")
        runs = [good, dict(good, id=13, head_branch="chore/v42-cas-bootstrap"),
                dict(good, id=14, head_sha="d" * 40), dict(good, id=15, event="push")]
        asset = dict(id=20, name="geoip-direct-rukzby-v41-candidate", expired=False,
                     size_in_bytes=len(payload), digest="sha256:" + self.spec(payload)["sha256"])

        def download(*args, **kwargs):
            kwargs["stdout"].write(payload)

        with tempfile.TemporaryDirectory() as tmp, patch.object(
            acceptance, "api", side_effect=[{"workflow_runs": runs}, {"artifacts": [asset]}]
        ) as api, patch.object(acceptance.subprocess, "run", side_effect=download):
            path = acceptance.candidate_artifact(head, Path(tmp), branch)
            self.assertEqual(path.read_bytes(), payload)
            self.assertIn("/runs/12/artifacts?", api.call_args.args[0])
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            acceptance, "api", return_value={"workflow_runs": runs[1:]}
        ) as api, patch.object(acceptance.time, "monotonic", side_effect=[0, 0, 7201]), patch.object(
            acceptance.time, "sleep"
        ), patch.object(acceptance.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "did not complete"):
                acceptance.candidate_artifact(head, Path(tmp), branch)
            api.assert_called_once()
            run.assert_not_called()
        with patch.object(acceptance, "api") as api:
            with self.assertRaisesRegex(ValueError, "missing PR head branch"):
                acceptance.candidate_artifact(head, Path("."), "")
            api.assert_not_called()

    def test_candidate_zip_verifies_pinned_asset_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "candidate.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in self.payload.items():
                    archive.writestr(name, data)
            digest, manifest = acceptance.extract_candidate(path, root / "candidate")
            self.assertEqual(digest, self.digest)
            self.assertEqual(manifest["source_commit"], self.source)
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in self.payload.items():
                    archive.writestr(name, b"corrupt" if name == "geoip_RU.dat" else data)
            with self.assertRaises(ValueError):
                acceptance.extract_candidate(path, root / "corrupt")

    def test_restore_refuses_concurrent_empty_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "restored"
            calls = []
            def fetch(url, dest, cap):
                self.fetch(url, dest, cap)
                calls.append(url)
                if len(calls) == len(self.payload) + 3:
                    output.mkdir()
            with self.assertRaises(FileExistsError):
                cas.restore(self.tag, self.commit, self.digest, output, fetch)
            self.assertEqual(list(output.iterdir()), [])

    def test_unapproved_pin_cannot_export_even_with_valid_manifest(self):
        # Integrity alone does not establish license/lineage or reviewer approval.
        with patch.object(cas, "require_writer"), patch.object(cas, "APPROVED_SEED_PINS", frozenset()), patch.object(
            cas, "inventory"
        ) as inventory, patch.object(cas, "gh") as gh, patch.object(cas, "pinned_index") as pinned:
            with self.assertRaisesRegex(ValueError, "not approved"):
                cas.seed(*self.pin, self.fetch)
            pinned.assert_not_called()
            inventory.assert_not_called()
            gh.assert_not_called()
        with patch.object(cas, "require_writer"), patch.object(cas, "APPROVED_SEED_PINS", {self.pin}), patch.object(
            cas, "inventory"
        ) as inventory:
            for pin in ((self.tag, self.source, self.digest), (self.tag, self.commit, "0" * 64),
                        ("geoip-v41-snapshot-124.1", self.commit, self.digest)):
                with self.assertRaisesRegex(ValueError, "not approved"):
                    cas.seed(*pin, self.fetch)
            inventory.assert_not_called()

    def test_reviewed_production_pin_and_near_misses(self):
        pin = ("geoip-v41-snapshot-49141398004.1",
               "a98546dfc097dbbc289a2a5f60dcda0709000e08",
               "acc130a23d194b1d19d4a99f11a947342d35e0d951e98352cb947e1f3e5d6556")
        self.assertIn(pin, cas.APPROVED_SEED_PINS)
        cas.validate_pin(*pin)
        with (patch.object(cas, "require_writer"),
              patch.object(cas, "pinned_index", side_effect=ValueError("pin reached")) as pinned,
              patch.object(cas, "inventory") as inventory,
              patch.object(cas, "gh") as gh):
            with self.assertRaisesRegex(ValueError, "pin reached"):
                cas.seed(*pin, self.fetch)
            pinned.assert_called_once()
            self.assertEqual(pinned.call_args.args[:3], pin)
            pinned.reset_mock()
            for rejected in (
                ("geoip-v41-snapshot-49141398004.2", pin[1], pin[2]),
                (pin[0], "0" + pin[1][1:], pin[2]),
                (pin[0], pin[1], pin[2][:-1] + "0"),
                self.pin,
            ):
                with self.assertRaisesRegex(ValueError, "not approved"):
                    cas.seed(*rejected, self.fetch)
            for malformed in (
                (pin[0], pin[1][:-1], pin[2]),
                (pin[0], pin[1], pin[2] + "0"),
                (pin[0] + "/", pin[1], pin[2]),
            ):
                with self.assertRaisesRegex(ValueError, "exact snapshot tag"):
                    cas.seed(*malformed, self.fetch)
            pinned.assert_not_called()
            inventory.assert_not_called()
            gh.assert_not_called()

    def test_historical_schemas_and_unknown_or_mixed_inventory(self):
        # Use the real replay validator's inventory, not a parallel CAS schema.
        self.assertTrue({1, 2, 3}.issubset(SCHEMAS))
        for schema in (1, 2, 3, 999):
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as tmp:
                core, names = SCHEMAS.get(schema, SCHEMAS[3])
                payload = {name: name.encode() for name in names}
                for name in core[::2]:
                    payload[name + ".sha256sum"] = (
                        hashlib.sha256(payload[name]).hexdigest() + "  " + name + "\n"
                    ).encode()
                manifest = dict(schema=schema, source_commit=self.source, run_attempt=1,
                                workflow_run=f"https://github.com/{cas.REPO}/actions/runs/123",
                                assets={name: self.spec(raw) for name, raw in payload.items()})
                raw = json.dumps(manifest).encode()
                digest = self.spec(raw)["sha256"]
                self.urls[f"{cas.RAW}/{self.commit}/{MANIFEST}"] = raw
                root = Path(tmp)
                if schema == 999:
                    with self.assertRaises(ValueError):
                        cas.pinned_index(self.tag, self.commit, digest, root, self.fetch)
                    continue
                payload[MANIFEST] = raw
                index = cas.pinned_index(self.tag, self.commit, digest, root, self.fetch)
                name = cas.index_name(self.commit, digest)
                self.urls[f"{cas.PUBLIC}/{cas.TAG}/{name}"] = cas.canonical(index)
                for filename, data in payload.items():
                    obj = cas.object_name(index["objects"][filename])
                    self.urls[f"{cas.PUBLIC}/{cas.TAG}/{obj}"] = data
                output = root / "out"
                cas.restore(self.tag, self.commit, digest, output, self.fetch)
                self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, payload)
                for forbidden in ("ipinfo-lite.csv.gz", "iplocation.mmdb", "discovery-cache.tar.gz"):
                    mixed = dict(index, objects={**index["objects"], forbidden: self.spec(b"restricted")})
                    with self.assertRaises(ValueError):
                        cas.parse_index(cas.canonical(mixed), name)
                manifest["assets"]["discovery-cache.tar.gz"] = self.spec(b"restricted")
                raw = json.dumps(manifest).encode()
                self.urls[f"{cas.RAW}/{self.commit}/{MANIFEST}"] = raw
                with self.assertRaises(ValueError):
                    cas.pinned_index(self.tag, self.commit, self.spec(raw)["sha256"], root, self.fetch)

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
            with patch.dict(cas.os.environ, {"GITHUB_EVENT_NAME": "workflow_run"}):
                with self.assertRaises(ValueError):
                    cas.require_writer()
            with patch.dict(cas.os.environ, {"GITHUB_EVENT_NAME": "pull_request"}):
                with self.assertRaises(ValueError):
                    cas.require_writer()
            with patch.dict(cas.os.environ, {"GITHUB_REF": "refs/heads/feature"}):
                with self.assertRaises(ValueError):
                    cas.require_writer()



    def test_automatic_export_rejection_precedes_inventory(self):
        import v42_cas_auto_seed as auto

        for name, data in self.payload.items():
            self.urls[f"{cas.PUBLIC}/{self.tag}/{name}"] = data
        with (patch.dict(cas.os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch",
                                         "CAS_AUTOMATIC_SEED": "true"}),
              patch.object(cas, "require_writer"),
              patch.object(auto, "authorize_export", side_effect=ValueError("unknown source")) as authorize,
              patch.object(cas, "inventory") as inventory):
            with self.assertRaisesRegex(ValueError, "public CAS export policy rejected"):
                cas.seed(*self.pin, self.fetch)
            authorize.assert_called_once()
            inventory.assert_not_called()

    def test_publication_marker_pair(self):
        import v42_cas_auto_seed as auto

        stamp = "2026-12-13T17:48:58.1707080Z "
        candidate = stamp + "PUBLICATION_GENERATION: CANDIDATE_VERIFIED " + " ".join(self.pin)
        complete = stamp + "PUBLICATION_GENERATION: VERIFIED " + " ".join(self.pin[:2])
        self.assertEqual(auto.publication_pin(candidate + "\n" + complete), self.pin)
        for bad in (candidate, complete, complete + "\n" + candidate,
                    candidate + "\n" + complete + "\n" + complete,
                    candidate + "\n" + complete.replace(self.commit, "b" * 40),
                    candidate.replace(self.digest, "c" * 63) + "\n" + complete,
                    candidate + "\n" + complete.replace("Z ", "Z echo ")):
            with self.subTest(bad=bad[:60]), self.assertRaises(ValueError):
                auto.publication_pin(bad)

    def test_publication_evidence_retry_and_safe_failure(self):
        import v42_cas_auto_seed as auto

        path = "actions/jobs/789/logs"
        candidate = ("2026-12-14T08:40:43.2580374Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED "
                     + " ".join(self.pin))
        complete = ("2026-12-14T08:41:18.3042045Z PUBLICATION_GENERATION: VERIFIED "
                    + " ".join(self.pin[:2]))
        log = candidate + "\n" + complete + "\n"
        failure = subprocess.CalledProcessError(1, ["gh"], stderr="untrusted response (HTTP 404)")
        with (patch.object(cas, "gh", side_effect=[failure, candidate, log]) as gh,
              patch.object(auto.time, "sleep") as sleep):
            self.assertEqual(auto.read_evidence(path, auto.publication_pin, "publication job log"), self.pin)
            self.assertEqual(gh.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            for call in gh.call_args_list:
                self.assertEqual(call.args, ("api", f"repos/{cas.REPO}/{path}"))
        with (patch.object(cas, "gh", side_effect=failure) as gh,
              patch.object(auto.time, "sleep") as sleep,
              self.assertRaisesRegex(auto.ResolutionFailure, "publication job log: CalledProcessError HTTP 404")):
            auto.read_evidence(path, auto.publication_pin, "publication job log")
        self.assertEqual(gh.call_count, 4)
        self.assertEqual(sleep.call_count, 3)
        for bad in (log + complete, candidate + "\n" + complete.replace(self.commit, "c" * 40)):
            with (patch.object(cas, "gh", return_value=bad) as gh,
                  patch.object(auto.time, "sleep") as sleep,
                  self.assertRaises(auto.ResolutionFailure)):
                auto.read_evidence(path, auto.publication_pin, "publication job log")
            gh.assert_called_once()
            sleep.assert_not_called()
        with (patch.object(cas, "gh", side_effect=["not JSON", '{"id": 456}']) as gh,
              patch.object(auto.time, "sleep") as sleep):
            self.assertEqual(auto.api("actions/runs/456/attempts/2"), {"id": 456})
            self.assertEqual(gh.call_count, 2)
            sleep.assert_called_once_with(10)
        with (patch.dict(cas.os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch"}),
              patch.object(auto, "resolve_dispatch", side_effect=failure),
              self.assertRaisesRegex(SystemExit, r"^CAS publication resolution: BLOCKED \(CalledProcessError\)$")):
            auto.main()

    def test_job_log_https_redirect_without_forwarding_api_token(self):
        from urllib.error import HTTPError
        from urllib.request import Request

        import v42_cas_auto_seed as auto

        path = "actions/jobs/789/logs"
        log = ("2026-12-14T09:08:00.1300287Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED "
               + " ".join(self.pin) + "\n"
               + "2026-12-14T09:09:15.1725403Z PUBLICATION_GENERATION: VERIFIED "
               + " ".join(self.pin[:2]) + "\n")
        with (patch.dict(cas.os.environ, {"GH_TOKEN": "fixture-api-token"}),
              patch.object(auto, "build_opener") as opener):
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = log.encode()
            self.assertEqual(auto.download_job_log(path), log)
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, f"https://api.github.com/repos/{cas.REPO}/{path}")
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-api-token")
            handler = opener.call_args.args[0]
            redirected = handler.redirect_request(
                request, None, 302, "Found", {}, "https://logs.example.com/job?signature=fixture",
            )
            self.assertIsInstance(redirected, Request)
            self.assertFalse(redirected.has_header("Authorization"))
            self.assertNotIn("fixture-api-token", str(redirected.header_items()))
            for url in ("http://logs.example.com/job", "https://user@logs.example.com/job",
                        "https://logs.example.com:444/job"):
                with self.assertRaises(auto.ResolutionFailure):
                    handler.redirect_request(request, None, 302, "Found", {}, url)
            opener.reset_mock()
            with self.assertRaises(auto.ResolutionFailure):
                auto.download_job_log("actions/jobs/789/logs?extra=true")
            opener.assert_not_called()
        failure = HTTPError("https://logs.example.com/?secret=fixture", 403, "denied", {}, None)
        with (patch.object(auto, "download_job_log", side_effect=[failure, log]) as fetch,
              patch.object(auto.time, "sleep") as sleep):
            self.assertEqual(auto.read_evidence(path, auto.publication_pin, "publication job log",
                                                fetch=fetch), self.pin)
            self.assertEqual(fetch.call_count, 2)
            sleep.assert_called_once_with(10)
        with (patch.object(auto, "download_job_log", side_effect=failure) as fetch,
              patch.object(auto.time, "sleep"),
              self.assertRaisesRegex(auto.ResolutionFailure, r"^publication job log: HTTPError HTTP 403 after 4 reads$")):
            auto.read_evidence(path, auto.publication_pin, "publication job log", fetch=fetch)

    def test_resolve_verified_attempt_and_resume(self):
        import v42_cas_auto_seed as auto

        # Completing run 456 may resume original generation 123.
        run = {"id": 456, "run_attempt": 2, "path": auto.WORKFLOW,
               "head_branch": "main", "head_sha": self.source,
               "repository": {"full_name": cas.REPO}, "head_repository": {"full_name": cas.REPO},
               "event": "schedule", "status": "completed", "conclusion": "success"}
        publish = {"id": 789, "name": "publish", "status": "completed", "conclusion": "success",
                   "steps": [{"name": step, "conclusion": "success"}
                             for step in (auto.STAGE_STEP, auto.COMPLETE_STEP)]}
        jobs = {"total_count": 1, "jobs": [publish]}
        commit = {"sha": self.commit, "commit": {"message": f"V41-Manifest-SHA256: {self.digest}"}}
        base = "actions/runs/456/attempts/2"
        with (patch.object(auto, "api", side_effect=lambda path: {
                base: run, base + "/jobs?per_page=100": jobs, f"commits/{self.commit}": commit
              }[path]),
              patch.object(auto, "download_job_log", return_value="fixture") as fetch,
              patch.object(auto, "publication_pin", return_value=self.pin)):
            self.assertEqual(auto.resolve(run), self.pin)
            fetch.assert_called_once_with("actions/jobs/789/logs")
            fetch.reset_mock()
            publish["conclusion"] = "skipped"
            self.assertIsNone(auto.resolve(run))
            fetch.assert_not_called()
            publish["conclusion"] = "success"
            publish["steps"][1]["conclusion"] = "skipped"
            with self.assertRaises(ValueError):
                auto.resolve(run)
            publish["steps"][1]["conclusion"] = "success"
            commit["commit"]["message"] = f"V41-Manifest-SHA256: {'c' * 64}"
            with self.assertRaises(ValueError):
                auto.resolve(run)
            jobs["total_count"] = 2
            with self.assertRaises(ValueError):
                auto.resolve(run)

        for change in ({"event": "pull_request"}, {"head_branch": "feature"},
                       {"head_repository": {"full_name": "fork/repo"}},
                       {"path": ".github/workflows/other.yml"}, {"conclusion": "failure"}):
            with patch.object(auto, "api") as api, self.assertRaises(ValueError):
                auto.resolve({**run, **change})
            api.assert_not_called()

    def test_dispatch_pin_modes_and_completion_race(self):
        import v42_cas_auto_seed as auto

        empty = ("", "", "")
        with patch.object(auto, "api") as api:
            self.assertEqual(auto.resolve_dispatch("", "", self.pin), self.pin)
            for run_id, attempt, pin in (
                ("", "", empty), ("456", "", empty), ("", "2", empty),
                ("046", "2", empty), ("456", "0", empty), ("456/attempts", "2", empty),
                ("456", "2", self.pin), ("456", "2", (self.tag, "", "")),
            ):
                with self.subTest(run_id=run_id, attempt=attempt, pin=pin), self.assertRaises(ValueError):
                    auto.resolve_dispatch(run_id, attempt, pin)
            api.assert_not_called()

        run = {"id": 456, "run_attempt": 2, "status": "completed", "conclusion": "success"}
        pending = {**run, "status": "in_progress", "conclusion": None}
        path = "actions/runs/456/attempts/2"
        with (patch.object(auto, "api", side_effect=[pending, run]) as api,
              patch.object(auto.time, "sleep") as sleep,
              patch.object(auto, "resolve", return_value=self.pin) as resolve):
            self.assertEqual(auto.resolve_dispatch("456", "2", empty), self.pin)
            self.assertEqual([call.args for call in api.call_args_list], [(path,), (path,)])
            sleep.assert_called_once_with(10)
            resolve.assert_called_once_with(run)

        for changed in ({**run, "id": 457}, {**run, "run_attempt": 3}):
            with (patch.object(auto, "api", return_value=changed),
                  patch.object(auto, "resolve") as resolve, self.assertRaises(ValueError)):
                auto.resolve_dispatch("456", "2", empty)
                resolve.assert_not_called()
        with (patch.object(auto, "api", return_value={**run, "conclusion": "failure"}),
              self.assertRaises(ValueError)):
            auto.resolve_dispatch("456", "2", empty)
        with (patch.object(auto, "api", return_value=pending) as api,
              patch.object(auto.time, "sleep") as sleep, self.assertRaisesRegex(ValueError, "timeout")):
            auto.resolve_dispatch("456", "2", empty)
            self.assertEqual(api.call_count, 13)
            self.assertEqual(sleep.call_count, 12)

    def test_public_export_accepts_new_catalog_source(self):
        import v42_cas_auto_seed as auto

        upstream = ("new-feed.dat", "telegram-official-cidrs.txt")
        names = (auto.IPVERSE, *auto.MEMBERS, *upstream, *auto.BLOCK_MEMBERS)
        header = "\t".join(auto.HEADER) + "\n"
        rows = "".join("\t".join(("NEW LABEL", name, "https://new.example/data",
                                  "a" * 64, "1", "downloaded")) + "\n" for name in names)
        catalog = json.dumps([{"repository": "new-owner/new-repo", "files": {"new-feed.dat": "data"}}])
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp)
            for name, data in self.payload.items():
                (staged / cas.object_name(self.index["objects"][name])).write_bytes(data)
            provenance = staged / cas.object_name(self.index["objects"][auto.PROVENANCE])
            provenance.write_text(header + rows)
            self.urls[f"{cas.RAW}/{self.source}/{auto.CATALOG}"] = catalog.encode()
            with (patch.object(auto, "verify_archive") as archive,
                  patch.object(auto, "validate_ipverse") as validate,
                  patch.object(auto, "verify") as verify,
                  patch.object(auto, "verify_bundle") as ris):
                auto.authorize_export(self.index, staged, self.fetch)
                archive.assert_called_once()
                validate.assert_called_once()
                self.assertEqual([call.kwargs["members"] for call in verify.call_args_list],
                                 [auto.MEMBERS, upstream, auto.BLOCK_MEMBERS])
                ris.assert_called_once()
                for bad in (header, header + rows + rows,
                            header + rows.replace("\tnew-feed.dat\t", "\tprivate-discovery.dat\t"),
                            header + rows.replace("\tnew-feed.dat\t", "\t../new-feed.dat\t"),
                            header + rows + "broken\n"):
                    provenance.write_text(bad)
                    verify.reset_mock()
                    with self.assertRaises(ValueError):
                        auto.authorize_export(self.index, staged, self.fetch)
                    verify.assert_not_called()
                provenance.write_text(header + rows)
                verify.side_effect = ValueError("corrupt bundle")
                with self.assertRaisesRegex(ValueError, "corrupt bundle"):
                    auto.authorize_export(self.index, staged, self.fetch)

    def test_export_accepts_catalog_change_and_optional_status(self):
        import v42_cas_auto_seed as auto

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provenance.tsv"
            header = "\t".join(auto.HEADER) + "\n"
            rows = ("IPVERSE\t" + auto.IPVERSE + "\thttps://example.org/archive\t" + "a" * 64
                    + "\t1\tdownloaded\n"
                    + "Optional\tnew-feed.txt\thttps://example.org/new\t-\t0\tunavailable\n")
            path.write_text(header + rows)
            # The shared bundle validator, not a CAS-specific policy, decides
            # whether a status is permitted for this particular input.
            auto.check_export_provenance(path, (("new-feed.txt",),))
            with self.assertRaisesRegex(ValueError, "colliding"):
                auto.check_export_provenance(path, (("new-feed.txt",), ("new-feed.txt",)))


class BootstrapAuditTest(unittest.TestCase):
    def test_safe_failure_diagnostics(self):
        import v42_cas_bootstrap_audit as audit

        with audit.audit_stage("provenance"):
            audit.require(True, "unused")
        with self.assertRaises(audit.AuditFailure) as caught:
            with audit.audit_stage("replay-verifier"):
                raise ValueError("arbitrary input must not be disclosed")
        self.assertEqual(audit.failure_reason(caught.exception), "replay-verifier: ValueError")
        self.assertEqual(audit.failure_reason(OSError("private path")), "OSError")

    def test_provenance_requires_exact_public_source_inventory(self):
        import v42_cas_bootstrap_audit as audit

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provenance.tsv"
            header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
            row = "example\tdata.txt\thttps://example.org/data\t" + "a" * 64 + "\t1\tdownloaded\n"
            with patch.object(audit, "EXPECTED_PROVENANCE", {
                "data.txt": ("example", "https://example.org/data"),
            }):
                path.write_text(header + row)
                self.assertEqual(audit.check_provenance(path), 1)
                for bad in (header, header + row + row,
                            header + row.replace("example\t", "unknown\t", 1),
                            header + row.replace("/data", "/other"),
                            header + row.replace("https://", "https://user:pass@"),
                            header + row.replace("/data", "/data?query=1"),
                            header + row.replace("a" * 64, "b" * 63),
                            header + row.replace("\t1\t", "\t0\t"),
                            header + row.replace("downloaded", "skipped")):
                    path.write_text(bad)
                    with self.assertRaises(ValueError):
                        audit.check_provenance(path)

    def test_audit_reuses_format_aware_validators(self):
        import contextlib
        import io
        import v42_cas_bootstrap_audit as audit

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "snapshot"
            snapshot.mkdir()
            (snapshot / audit.MANIFEST).touch()
            # MRS uses a Zstandard frame; exact bytes are checked here and
            # semantic client validation belongs to the replay acceptance.
            content = bytes.fromhex("28b52ffd") + b"fixture"
            (snapshot / "geoip_RU.mrs").write_bytes(content)
            spec = cas.hash_file(snapshot / "geoip_RU.mrs", len(content))
            manifest = {"source_commit": audit.acceptance.BASE,
                        "assets": {"geoip_RU.mrs": spec}}
            with (patch.object(audit, "load_manifest", return_value=manifest),
                  patch.object(audit, "check_provenance", return_value=26),
                  patch.object(audit, "restore_inputs") as restore,
                  patch.object(audit, "validate_ipverse") as validate,
                  contextlib.redirect_stdout(io.StringIO()) as output):
                audit.audit_snapshot(snapshot, root, root)
                restore.assert_called_once_with(manifest, snapshot, root, root / "verified-inputs")
                validate.assert_called_once_with(snapshot / audit.IPVERSE)
                self.assertIn("CAS_SNAPSHOT_INTEGRITY_PROVENANCE: PASS", output.getvalue())
                self.assertIn("CAS_LICENSE_REVIEW: NOT_RUN", output.getvalue())
                (snapshot / "geoip_RU.mrs").write_bytes(b"x" * len(content))
                with self.assertRaisesRegex(audit.AuditFailure, "asset-integrity"):
                    audit.audit_snapshot(snapshot, root, root)
                (snapshot / "geoip_RU.mrs").write_bytes(content)
                (snapshot / "unexpected").touch()
                with self.assertRaisesRegex(audit.AuditFailure, "inventory"):
                    audit.audit_snapshot(snapshot, root, root)
                (snapshot / "unexpected").unlink()
                validate.side_effect = ValueError("malformed fixture")
                with self.assertRaisesRegex(audit.AuditFailure, "replay-verifier: ValueError"):
                    audit.audit_snapshot(snapshot, root, root)


if __name__ == "__main__":
    unittest.main()
