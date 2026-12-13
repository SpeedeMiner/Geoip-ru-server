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
            with patch.object(cas, "public_fetch", return_value=exists), patch.dict(
                cas.os.environ, {"GITHUB_SHA": self.commit}
            ), patch.object(cas, "gh", side_effect=lambda *args: (
                json.dumps(release) if args[:1] == ("api",) and "--paginate" not in args
                else json.dumps([[a], [b]]) if "--paginate" in args else ""
            )) as gh:
                self.assertEqual(set(cas.inventory(create=True)), {a["name"], b["name"]})
                self.assertEqual(any(c.args[:2] == ("release", "create") for c in gh.call_args_list), not exists)
        with patch.object(cas, "public_fetch", side_effect=ValueError("HTTP 403")), patch.object(cas, "gh") as gh:
            with self.assertRaises(ValueError):
                cas.inventory(create=True)
            gh.assert_not_called()
        for pages in ([], [[a], [a]], [[a], [dict(b, id=1)]], {"not": "pages"}):
            with patch.object(cas, "gh", side_effect=[json.dumps(release), json.dumps(pages)]):
                with self.assertRaises(ValueError):
                    cas.inventory()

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
            with patch.dict(cas.os.environ, {"GITHUB_REF": "refs/heads/feature"}):
                with self.assertRaises(ValueError):
                    cas.require_writer()




class BootstrapAuditTest(unittest.TestCase):
    def test_safe_failure_diagnostics(self):
        import v42_cas_bootstrap_audit as audit

        with audit.audit_stage("provenance"):
            audit.require(True, "unused")
        with self.assertRaises(audit.AuditFailure) as caught:
            with audit.audit_stage("asset-1"):
                with audit.audit_stage("member-1-payload"):
                    audit.check_bytes(b"ghp_" + b"a" * 36)
        self.assertEqual(audit.failure_reason(caught.exception),
                         "asset-1: member-1-payload: credential signature detected "
                         "rule=github_token context=unknown")
        with self.assertRaises(audit.AuditFailure) as caught:
            with audit.audit_stage("replay-verifier"):
                raise ValueError("do-not-disclose arbitrary input")
        self.assertEqual(audit.failure_reason(caught.exception), "replay-verifier: ValueError")
        self.assertEqual(audit.failure_reason(OSError("private path")), "OSError")

    def test_secret_rule_and_json_context_remain_fail_closed(self):
        import io
        import json
        import v42_cas_bootstrap_audit as audit

        token = "AKIA" + "X" * 16
        for obj, expected in (
            ({"metadata": {"name": token}}, "metadata-value"),
            ({"metadata": {token: "example"}}, "metadata-key"),
            ({"prefixes": [token]}, "prefixes-value"),
            ({"metadata": token, "prefixes": token}, "unknown"),
            ({"unexpected": token}, "other-value"),
        ):
            data = json.dumps(obj).encode()
            with self.assertRaises(audit.AuditFailure) as caught:
                audit.scan_stream(io.BytesIO(data), [len(data)], json_size=len(data))
            self.assertEqual(audit.failure_reason(caught.exception),
                             f"credential signature detected rule=aws_access_key context={expected}")
            self.assertNotIn(token, audit.failure_reason(caught.exception))
        data = json.dumps({"metadata": token}).encode()
        with self.assertRaisesRegex(audit.AuditFailure, "context=unknown"):
            audit.scan_stream(io.BytesIO(data), [len(data)], json_size=len(data) + 1)
        with self.assertRaisesRegex(audit.AuditFailure, "context=unknown"):
            audit.check_bytes(token.encode(), complete_json=True)
        clean = b'{"metadata":{"name":"example"}}'
        self.assertEqual(audit.scan_stream(io.BytesIO(clean), [len(clean)], json_size=len(clean)),
                         len(clean))

    def test_aws_metadata_evidence_does_not_waive_or_disclose(self):
        import io
        import json
        import v42_cas_bootstrap_audit as audit

        token = "ASIA" + "X" * 16
        for field, value, shape in (
            ("handle", token, "whole-field"),
            ("handle", token + "Z", "embedded-alphanumeric"),
            ("description", "example " + token + " end", "delimited"),
            ("unrecognized", token, "whole-field"),
        ):
            data = json.dumps({"metadata": {field: value, "origin": "authoritative"}}).encode()
            with self.assertRaises(audit.AuditFailure) as caught:
                audit.scan_stream(io.BytesIO(data), [len(data)], json_size=len(data),
                                  evidence=lambda _: "MATCH")
            reason = audit.failure_reason(caught.exception)
            self.assertIn("field=" + (field if field != "unrecognized" else "other"), reason)
            self.assertIn("shape=" + shape, reason)
            self.assertIn("origin=authoritative upstream=MATCH", reason)
            self.assertNotIn(token, reason)

    def test_upstream_comparison_requires_pin_and_exact_bytes(self):
        import base64
        import json
        from pathlib import PurePosixPath
        import v42_cas_bootstrap_audit as audit

        data = b"example"
        name = PurePosixPath("as-ip-blocks-master/as/1234/aggregated.json")
        pin = "a" * 40
        with patch.object(audit.subprocess, "run") as run:
            self.assertEqual(audit.upstream_member_evidence(data, name, None), "NO_PIN")
            self.assertEqual(audit.upstream_member_evidence(data, name, "master"), "NO_PIN")
            self.assertEqual(audit.upstream_member_evidence(data, PurePosixPath("other"), pin),
                             "UNSUPPORTED_MEMBER")
            run.assert_not_called()
            for raw, expected in ((data, "MATCH"), (b"another", "MISMATCH")):
                run.return_value.stdout = json.dumps({
                    "type": "file", "encoding": "base64", "size": len(data),
                    "content": base64.b64encode(raw).decode(),
                }).encode()
                self.assertEqual(audit.upstream_member_evidence(data, name, pin), expected)
            self.assertTrue(run.call_args.args[0][-1].endswith("?ref=" + pin))
            run.return_value.stdout = b"not JSON"
            self.assertEqual(audit.upstream_member_evidence(data, name, pin), "UNAVAILABLE")

    def test_verified_ipverse_handle_boundaries_and_mirrors(self):
        from functools import partial
        import io
        import json
        from pathlib import PurePosixPath
        import v42_cas_bootstrap_audit as audit

        token = "ASIA" + "X" * 16
        handle = token + "Z"
        name = PurePosixPath("as-ip-blocks-master/as/1234/aggregated.json")
        mirror = name.with_name("ipv4-aggregated.txt")
        known, reviewed = {}, [0]

        def scan(data, path=name, upstream="MATCH", size=None):
            review = partial(audit.review_ipverse_handle, name=path, evidence=lambda _: upstream,
                             known_handles=known, reviewed=reviewed)
            return audit.scan_stream(io.BytesIO(data), [len(data)], member_size=len(data) if size is None else size,
                                     handle_review=review)

        def record(value, **extra):
            return json.dumps({"asn": 1234, "metadata": {"handle": value,
                               "origin": "authoritative", **extra}}).encode()

        text = f"# AS1234 ({handle})\n# Example\n".encode()
        with self.assertRaises(audit.AuditFailure):
            scan(text, mirror)  # No confirmed JSON registry handle yet.
        for value in (token, token + "-NET", "NET-" + token):
            with self.assertRaises(audit.AuditFailure):
                scan(record(value))
        clean = record(handle)
        for upstream in ("NO_PIN", "UNAVAILABLE", "MISMATCH"):
            with self.assertRaises(audit.AuditFailure):
                scan(clean, upstream=upstream)
        with self.assertRaises(audit.AuditFailure):
            scan(clean, size=len(clean) + 1)
        with self.assertRaises(audit.AuditFailure):
            scan(clean, name.with_name("unknown.json"))
        with self.assertRaises(audit.AuditFailure):
            scan(record(handle, origin="unknown"))
        with self.assertRaises(audit.AuditFailure):
            scan(record(handle, description=token))
        with self.assertRaises(audit.AuditFailure):
            scan(record(handle, description="ghp_" + "a" * 36))
        with self.assertRaises(audit.AuditFailure):
            scan(record(handle, description="ipinfo.io"))
        reviewed[0] = 0
        self.assertEqual(scan(clean), len(clean))
        self.assertEqual(scan(text, mirror), len(text))
        self.assertEqual(reviewed[0], 2)
        with self.assertRaises(audit.AuditFailure):
            scan(text + token.encode(), mirror)
        with self.assertRaises(audit.AuditFailure):
            scan(text, mirror, upstream="UNAVAILABLE")
        with self.assertRaises(audit.AuditFailure):
            audit.check_bytes(clean)  # No context or upstream review outside this archive.

    def test_stream_accepts_clean_and_exact_limit(self):
        import io
        import v42_cas_bootstrap_audit as audit

        budget = [4]
        self.assertEqual(audit.scan_stream(io.BytesIO(b"abcd"), budget, cap=4), 4)
        self.assertEqual(budget, [0])
        with self.assertRaises(ValueError):
            audit.scan_stream(io.BytesIO(b"abcde"), [5], cap=4)
        with self.assertRaises(ValueError):
            audit.scan_stream(io.BytesIO(b"abcd"), [3], cap=4)

    def test_signatures_and_nested_archive_fail_closed(self):
        import io
        import v42_cas_bootstrap_audit as audit

        for data in (b"-----BEGIN PRIVATE KEY-----",
                     b"ghp_" + b"a" * 36, b"ipinfo.io", b"IPLocate.io",
                     b"PK\x03\x04arbitrary", b"\x1f\x8bhidden"):
            with self.subTest(kind=data[:4]), self.assertRaises(ValueError):
                audit.scan_stream(io.BytesIO(data), [1024])
        with patch.object(audit, "CHUNK", 8):
            with self.assertRaises(ValueError):
                audit.scan_stream(io.BytesIO(b"1234567ghp_" + b"a" * 36), [1024])

    def test_tar_members_and_unsafe_path(self):
        import io
        import tarfile
        import v42_cas_bootstrap_audit as audit

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "v41-upstream-inputs.tar.gz"
            for name, payload, accepted in (("data.txt", b"clean", True),
                                            ("../escape", b"clean", False),
                                            ("data.txt", b"github_pat_" + b"a" * 40, False)):
                with tarfile.open(path, "w:gz") as archive:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
                if accepted:
                    self.assertEqual(audit.scan_archive(path, [1024]), 1)
                else:
                    with self.assertRaises(ValueError):
                        audit.scan_archive(path, [1024])

    def test_provenance_requires_exact_inventory(self):
        import v42_cas_bootstrap_audit as audit

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provenance.tsv"
            header = "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"
            row = "example\tdata.txt\thttps://example.org/data\t" + "a" * 64 + "\t1\tdownloaded\n"
            with patch.object(audit, "EXPECTED_PROVENANCE", {"data.txt"}):
                path.write_text(header + row)
                self.assertEqual(audit.check_provenance(path), 1)
                for bad in (header, header + row + row,
                            header + row.replace("https://", "https://user:pass@"),
                            header + row.replace("/data", "/data?token=secret")):
                    path.write_text(bad)
                    with self.assertRaises(ValueError):
                        audit.check_provenance(path)


if __name__ == "__main__":
    unittest.main()
