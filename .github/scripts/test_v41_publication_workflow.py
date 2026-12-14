from fnmatch import fnmatchcase
import gzip
from hashlib import sha256
import json
import random
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


from bundle_v41_registry_inputs import BLOCK_MEMBERS, MEMBERS, create
from v41_release_manifest import CORE, MANIFEST, SNAPSHOT, make
from v41_publication_generation import valid_tag


SCRIPTS = Path(__file__).resolve().parent


class PublicationWorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "remote"
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        self.output = self.root / "output"
        self.github_env = self.root / "github-env"
        self.repo = "example/geoip"
        self.env = {
            **os.environ, "PWD": str(self.root), "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{self.remote.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": f"https://github.com/{self.repo}.git",
            "GITHUB_REPOSITORY": self.repo, "GITHUB_TOKEN": "test-only",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_OUTPUT": str(self.output),
            "GITHUB_ENV": str(self.github_env),
            "GITHUB_SHA": "a" * 40, "V41_CANDIDATE_ARTIFACT_ID": "55",
            "V42_PIPELINE_MODE": "legacy",
        }

    @staticmethod
    def git(*args, cwd):
        return subprocess.check_output(["git", *args], cwd=cwd, text=True, stderr=subprocess.PIPE).strip()

    def prepare_rule_set_assets(self):
        for name in CORE[2::2]:
            (self.candidate / name).write_text(name, encoding="ascii")
            (self.candidate / (name + ".sha256sum")).write_text("fixture", encoding="ascii")

    def setup_git(self):
        self.git("init", "--bare", str(self.remote), cwd=self.root)
        seed = self.root / "seed"
        seed.mkdir()
        self.git("init", cwd=seed)
        self.git("symbolic-ref", "HEAD", "refs/heads/release", cwd=seed)
        (seed / "old").write_text("old", encoding="utf-8")
        self.git("add", "old", cwd=seed)
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                 "commit", "-m", "seed", cwd=seed)
        self.git("push", str(self.remote), "release", cwd=seed)
        self.env["PREVIOUS_RELEASE_SHA"] = self.git("rev-parse", "release", cwd=seed)
        script = (SCRIPTS / "publish_v41_git_refs.sh").read_text()
        for name in re.findall(r'"\$([A-Z_0-9]+)"', script.partition("for file in")[2].partition("; do")[0]):
            filename = name.lower()
            self.env[name] = filename
            (self.candidate / filename).write_text(filename, encoding="utf-8")
        for name in ("PROVENANCE_FILE", "KY_STANDARD_V4_INPUT", "KY_STANDARD_V6_INPUT", "KY_SERVICES_INPUT", "HXEHEX_IP_INPUT", "ESCAPINGWORM_OPERATOR_INPUT"):
            self.env[name] = name.lower()
            (self.candidate / self.env[name]).write_text(name, encoding="utf-8")
        (self.candidate / "geoip_RU_company_asn_registry.sha256sum").write_text("test", encoding="utf-8")
        self.prepare_rule_set_assets()
        (self.candidate / self.env["RELEASE_MANIFEST"]).write_text(json.dumps({
            "source_commit": "a" * 40, "workflow_run": f"https://github.com/{self.repo}/actions/runs/123",
            "run_attempt": 1,
        }))

    def invoke(self, script, **env):
        return subprocess.run(["bash", str(SCRIPTS / script)], cwd=self.candidate,
                              env={**self.env, **env}, text=True, capture_output=True, check=False)

    def prepare_retained_archive(self):
        archive = gzip.compress(random.Random(42).randbytes(5_000_000), compresslevel=1, mtime=0)
        name = "as-ip-blocks.tar.gz"
        (self.candidate / name).write_bytes(archive)
        self.prepare_registry(provenance="geoip_RU_input_provenance.tsv", ipverse=archive)
        self.env["IPVERSE_BGP_ARCHIVE"] = name
        self.asset = self.root / "published-archive"
        self.registry_asset = self.root / "published-registry"
        self.env.update(PATH=f"{self.root}:{os.environ['PATH']}", TEST_ASSET=str(self.asset),
                        TEST_REGISTRY_ASSET=str(self.registry_asset),
                        TEST_UPSTREAM_ASSET=str(self.root / "published-upstream"),
                        TEST_PUBLIC=str(self.root / "public-snapshot"))
        curl = self.root / "curl"
        curl.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, shutil, subprocess, sys\n"
            "tag = os.environ['SNAPSHOT_TAG']\n"
            "base = f'https://github.com/example/geoip/releases/download/{tag}/'\n"
            "assert sys.argv[-1].startswith(base)\n"
            "name = sys.argv[-1][len(base):]\n"
            "key = {'as-ip-blocks.tar.gz':'TEST_ASSET','v41-registry-inputs.tar.gz':'TEST_REGISTRY_ASSET','v41-upstream-inputs.tar.gz':'TEST_UPSTREAM_ASSET'}.get(name)\n"
            "asset = pathlib.Path(os.environ[key]) if key else pathlib.Path(os.environ['TEST_PUBLIC']) / name\n"
            "if not asset.exists(): sys.exit(22)\n"
            "shutil.copyfile(asset, sys.argv[sys.argv.index('--output') + 1])\n"
            "if key == 'TEST_ASSET' and os.environ.get('COMPETING_SHA'):\n"
            "    subprocess.run(['git', '-C', os.environ['TEST_REMOTE'], 'update-ref', 'refs/heads/release',\n"
            "                    os.environ['COMPETING_SHA'], os.environ['PREVIOUS_RELEASE_SHA']], check=True)\n"
        )
        curl.chmod(0o700)
        return archive

    def prepare_registry(self, provenance, ipverse):
        bundle = "v41-registry-inputs.tar.gz"
        checksum = "geoip_RU_v41_registry_inputs.sha256sum"
        rows = ["SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS",
                f"ipverse\tas-ip-blocks.tar.gz\thttps://example.test/archive\t"
                f"{sha256(ipverse).hexdigest()}\t{len(ipverse)}\tdownloaded"]
        for member in MEMBERS:
            data = member.encode("ascii")
            (self.candidate / member).write_bytes(data)
            rows.append(f"registry\t{member}\thttps://example.test/registry\t"
                        f"{sha256(data).hexdigest()}\t{len(data)}\tdownloaded")
        catalog = json.loads((SCRIPTS.parent / "data/v41-upstream-sources.json").read_text())
        sources = tuple(sorted(name for group in catalog for name in group["files"])) + ("telegram-official-cidrs.txt",)
        for member in sources:
            data = member.encode("ascii")
            (self.candidate / member).write_bytes(data)
            rows.append(f"source\t{member}\thttps://example.test/source\t"
                        f"{sha256(data).hexdigest()}\t{len(data)}\tdownloaded")
        for member in BLOCK_MEMBERS:
            data = member.encode("ascii")
            (self.candidate / member).write_bytes(data)
            rows.append(f"block\t{member}\thttps://example.test/block\t"
                        f"{sha256(data).hexdigest()}\t{len(data)}\tdownloaded")
        path = self.candidate / provenance
        path.write_text("\n".join(rows) + "\n")
        result = create(path, self.candidate, self.candidate / bundle)
        (self.candidate / checksum).write_text(f"{result['bundle_sha256']}  {bundle}\n")
        self.env.update(INPUT_PROVENANCE=provenance, REGISTRY_INPUTS_ARCHIVE=bundle,
                        REGISTRY_INPUTS_SHA=checksum)
        upstream, upstream_sha = "v41-upstream-inputs.tar.gz", "geoip_RU_v41_upstream_inputs.sha256sum"
        result = create(path, self.candidate, self.candidate / upstream, members=sources)
        (self.candidate / upstream_sha).write_text(f"{result['bundle_sha256']}  {upstream}\n")
        self.env.update(UPSTREAM_INPUTS_ARCHIVE=upstream, UPSTREAM_INPUTS_SHA=upstream_sha)
        block, block_sha = "v41-block-inputs.tar.gz", "geoip_RU_v41_block_inputs.sha256sum"
        result = create(path, self.candidate, self.candidate / block, members=BLOCK_MEMBERS)
        (self.candidate / block_sha).write_text(f"{result['bundle_sha256']}  {block}\n")
        self.env.update(BLOCK_INPUTS_ARCHIVE=block, BLOCK_INPUTS_SHA=block_sha, RELEASE_MANIFEST=MANIFEST)
        # Preserve production asset names for the staged release and the fake public store.
        test_files = {
            "V41_OUTPUT_FILE":"geoip_RU.dat", "OUTPUT_SHA_FILE":"geoip_RU.dat.sha256sum",
            "V41_QUALITY_REPORT":"geoip_RU_quality_report.txt", "V41_MANIFEST":"geoip_RU_v41_manifest.json",
        }
        if provenance == "geoip_RU_input_provenance.tsv":
            self.env.update(test_files)
        for name in CORE[::2]:
            data = name.encode("ascii")
            (self.candidate / name).write_bytes(data)
            (self.candidate / (name + ".sha256sum")).write_text(f"{sha256(data).hexdigest()}  {name}\n")
        (self.candidate / "geoip_RU_quality_report.txt").write_text("report")
        (self.candidate / "geoip_RU_v41_manifest.json").write_text(json.dumps({
            "output_sha256": sha256((self.candidate / "geoip_RU.dat").read_bytes()).hexdigest(),
            "input_provenance_sha256": sha256(path.read_bytes()).hexdigest(),
        }))
        (self.candidate / "geoip_RU_input_provenance.tsv").write_bytes(path.read_bytes())
        self.refresh_manifest()

    def refresh_manifest(self):
        (self.candidate / MANIFEST).write_text(json.dumps(make(
            self.candidate, "a"*40, self.repo, "123", "1")))

    def provide_upstream_asset(self):
        (self.root / "published-upstream").write_bytes(
            (self.candidate / "v41-upstream-inputs.tar.gz").read_bytes())
        public = self.root / "public-snapshot"
        public.mkdir(exist_ok=True)
        for name in (*SNAPSHOT, MANIFEST):
            (public / name).write_bytes((self.candidate / name).read_bytes())

    def provide_registry_asset(self):
        self.provide_upstream_asset()
        self.registry_asset.write_bytes((self.candidate / self.env["REGISTRY_INPUTS_ARCHIVE"]).read_bytes())

    def stage(self, tag="v41.3"):
        self.output.unlink(missing_ok=True)
        self.github_env.unlink(missing_ok=True)
        result = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION=tag)
        self.assertEqual(result.returncode, 0, result.stderr)
        sha = self.git("rev-parse", f"refs/tags/{tag}", cwd=self.remote)
        self.assertEqual(self.output.read_text(), f"snapshot={tag}\nsnapshot_sha={sha}\n")
        self.assertIn(f"SNAPSHOT_SHA={sha}\n", self.github_env.read_text())
        self.env.update(SNAPSHOT_TAG=tag, SNAPSHOT_SHA=sha)
        return sha

    def test_tag_is_staged_without_moving_release_and_cannot_be_overwritten(self):
        self.setup_git()
        start = self.env["PREVIOUS_RELEASE_SHA"]
        target = self.stage()
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.assertEqual(self.git("rev-parse", "v41.3^", cwd=self.remote), start)
        self.assertEqual(self.git("show", "v41.3:v41_output_file", cwd=self.remote), "v41_output_file")
        self.assertEqual(self.git("show", "v41.3:geoip_RU_ipverse_snapshot_tag.txt",
                                  cwd=self.remote), "v41.3")
        self.assertEqual(self.stage(), target)
        self.assertEqual(self.git("rev-parse", "refs/heads/v41-publication-pending", cwd=self.remote), target)
        (self.candidate / "v41_output_file").write_text("other candidate", encoding="utf-8")
        duplicate = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.3")
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertIn("already exists", duplicate.stdout)
        stale = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.4", PREVIOUS_RELEASE_SHA=target)
        self.assertNotEqual(stale.returncode, 0)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.assertEqual(self.git("rev-parse", "v41.3", cwd=self.remote), target)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "v41.3")

    def test_existing_tag_rejects_changed_manifest_digest(self):
        self.setup_git()
        target = self.stage()
        manifest = self.candidate / self.env["RELEASE_MANIFEST"]
        manifest.write_text(manifest.read_text() + "\n")
        changed = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.3")
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("different artifact or manifest", changed.stdout)
        self.assertEqual(self.git("rev-parse", "refs/tags/v41.3", cwd=self.remote), target)
        self.assertEqual(self.git("rev-parse", "refs/heads/v41-publication-pending", cwd=self.remote), target)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), self.env["PREVIOUS_RELEASE_SHA"])

    def test_nonforce_atomic_tag_creation_rejects_racing_existing_tag(self):
        self.setup_git()
        seed = self.root / "seed"
        start = self.env["PREVIOUS_RELEASE_SHA"]
        (seed / "old").write_text("new", encoding="utf-8")
        self.git("add", "old", cwd=seed)
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                 "commit", "-m", "candidate", cwd=seed)
        target = self.git("rev-parse", "HEAD", cwd=seed)
        self.git("tag", "v41.3", start, cwd=seed)
        self.git("push", str(self.remote), "refs/tags/v41.3", cwd=seed)
        result = subprocess.run([
            "git", "push", "--atomic", "--force-with-lease=refs/heads/v41-publication-pending:",
            str(self.remote), f"{target}:refs/heads/v41-publication-pending", f"{target}:refs/tags/v41.3",
        ], cwd=seed, text=True, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git("rev-parse", "refs/tags/v41.3", cwd=self.remote), start)
        self.assertEqual(self.git("for-each-ref", "--format=%(refname)",
                                  "refs/heads/v41-publication-pending", cwd=self.remote), "")
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)

    def test_pending_rejects_foreign_artifact_and_reuses_original_attempt(self):
        self.setup_git()
        target = self.stage()
        wrong = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.3", V41_CANDIDATE_ARTIFACT_ID="56")
        self.assertNotEqual(wrong.returncode, 0)
        self.env["GITHUB_RUN_ATTEMPT"] = "2"
        self.assertEqual(self.stage(), target)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "v41.3")

    def test_v42_stages_without_retired_files_and_preflight_never_writes(self):
        self.setup_git()
        self.env["V42_PIPELINE_MODE"] = "v42"
        retired = ("PROVENANCE_FILE", "KY_STANDARD_V4_INPUT", "KY_STANDARD_V6_INPUT", "KY_SERVICES_INPUT", "HXEHEX_IP_INPUT", "ESCAPINGWORM_OPERATOR_INPUT")
        for name in retired:
            (self.candidate / self.env[name]).unlink()
        normalized = self.candidate / "normalized"
        normalized.mkdir()
        (normalized / "manifest.json").write_text("{}")
        start = self.env["PREVIOUS_RELEASE_SHA"]
        preflight = subprocess.run(["bash", str(SCRIPTS / "publish_v41_git_refs.sh"), "--check-only"],
                                   cwd=self.candidate, env=self.env, text=True, capture_output=True, check=False)
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "")
        target = self.stage()
        names = self.git("ls-tree", "-r", "--name-only", target, cwd=self.remote).splitlines()
        self.assertIn("normalized/manifest.json", names)
        for name in retired:
            self.assertNotIn(self.env[name], names)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        (normalized / "manifest.json").unlink()
        missing = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.4")
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "v41.3")
        invalid = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.4", V42_PIPELINE_MODE="typo")
        self.assertNotEqual(invalid.returncode, 0)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "v41.3")

    def test_scheduled_tag_and_invalid_manual_version(self):
        self.setup_git()
        invalid = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="latest-geoip-client-v41")
        self.assertNotEqual(invalid.returncode, 0)
        scheduled_manual = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="v41.3", GITHUB_EVENT_NAME="schedule")
        self.assertNotEqual(scheduled_manual.returncode, 0)
        auto = self.invoke("publish_v41_git_refs.sh", SNAPSHOT_VERSION="", GITHUB_EVENT_NAME="schedule")
        self.assertEqual(auto.returncode, 0, auto.stderr)
        target = self.git("rev-parse", "geoip-v41-snapshot-123.1", cwd=self.remote)
        self.assertEqual(self.output.read_text(), f"snapshot=geoip-v41-snapshot-123.1\nsnapshot_sha={target}\n")
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), self.env["PREVIOUS_RELEASE_SHA"])

    def test_release_does_not_advance_after_upload_failure_or_bad_readback(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        start = self.env["PREVIOUS_RELEASE_SHA"]
        target = self.stage()
        gh = self.root / "gh"
        gh.write_text("#!/bin/sh\nexit 1\n")
        gh.chmod(0o700)
        failed_upload = self.invoke("publish_v41_snapshot_release.sh")
        self.assertEqual(failed_upload.returncode, 1, failed_upload.stderr)
        missing = self.invoke("promote_v41_release.sh")
        self.assertEqual(missing.returncode, 22, missing.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.asset.write_bytes(archive[:-1] + bytes([archive[-1] ^ 1]))
        bad = self.invoke("promote_v41_release.sh")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("SHA-256 mismatch", bad.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.assertEqual(self.git("rev-parse", "v41.3", cwd=self.remote), target)

    def test_verified_asset_advances_only_to_the_staged_commit(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        start = self.env["PREVIOUS_RELEASE_SHA"]
        target = self.stage()
        gh = self.root / "gh"
        gh.write_text("""#!/usr/bin/env python3
import hashlib, json, os, pathlib, shutil, sys
args = sys.argv[1:]
state = pathlib.Path(os.environ["TEST_PUBLIC"]).parent / "snapshot-state"
public = pathlib.Path(os.environ["TEST_PUBLIC"])
tag = os.environ["SNAPSHOT_TAG"]
if args[0] == "release":
    with (state.parent / "snapshot-writes").open("a") as log:
        log.write(json.dumps(args) + "\\n")
def metadata():
    return {"id": 1, "tag_name": tag, "draft": state.read_text() == "draft", "prerelease": False}
def output(value):
    print(json.dumps(value))
if args[0] == "api":
    endpoint = args[1]
    if "/releases/tags/" in endpoint:
        if not state.exists() or state.read_text() == "draft":
            print("gh: Not Found (HTTP 404)", file=sys.stderr)
            sys.exit(1)
        output(metadata())
    elif "/releases?" in endpoint:
        output([metadata()] if state.exists() else [])
    elif "/releases/1/assets?" in endpoint:
        output([{"name": p.name, "size": p.stat().st_size, "state": "uploaded",
                 "digest": "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()} for p in public.iterdir()])
    else:
        sys.exit(1)
elif args[:2] == ["release", "create"]:
    assert {"--verify-tag", "--latest=false", "--draft"} <= set(args)
    assert not state.exists()
    public.mkdir(exist_ok=True)
    state.write_text("draft")
elif args[:2] == ["release", "upload"]:
    assert state.read_text() == "draft" and "--clobber" not in args
    for name in args[3:args.index("--repo")]:
        path = pathlib.Path(name)
        assert not (public / path.name).exists()
        shutil.copyfile(path, public / path.name)
        if path.name == "as-ip-blocks.tar.gz":
            shutil.copyfile(path, os.environ["TEST_ASSET"])
        elif path.name == "v41-registry-inputs.tar.gz":
            shutil.copyfile(path, os.environ["TEST_REGISTRY_ASSET"])
elif args[:2] == ["release", "edit"]:
    assert state.read_text() == "draft"
    state.write_text("published")
else:
    sys.exit(1)
""")
        gh.chmod(0o700)
        writes = self.root / "snapshot-writes"
        # Simulate a moved remote ref in the disposable local bare repository.
        self.git("update-ref", "refs/tags/v41.3", start, target, cwd=self.remote)
        wrong_tag = self.invoke("publish_v41_snapshot_release.sh")
        self.assertNotEqual(wrong_tag.returncode, 0)
        self.assertIn("snapshot tag differs", wrong_tag.stderr)
        self.assertFalse(writes.exists())
        self.git("update-ref", "refs/tags/v41.3", target, start, cwd=self.remote)
        upload = self.invoke("publish_v41_snapshot_release.sh")
        self.assertEqual(upload.returncode, 0, upload.stderr)
        self.assertEqual(self.asset.read_bytes(), archive)
        original_writes = writes.read_bytes()
        resumed_upload = self.invoke("publish_v41_snapshot_release.sh")
        self.assertEqual(resumed_upload.returncode, 0, resumed_upload.stderr)
        self.assertEqual(writes.read_bytes(), original_writes)
        published = self.root / "public-snapshot" / "geoip_RU.dat"
        original = published.read_bytes()
        published.unlink()
        incomplete = self.invoke("publish_v41_snapshot_release.sh")
        self.assertNotEqual(incomplete.returncode, 0)
        self.assertIn("published snapshot inventory differs", incomplete.stderr)
        self.assertFalse(published.exists())
        self.assertEqual(writes.read_bytes(), original_writes)
        published.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        corrupt = self.invoke("publish_v41_snapshot_release.sh")
        self.assertNotEqual(corrupt.returncode, 0)
        self.assertIn("asset digest mismatch", corrupt.stderr)
        self.assertEqual(writes.read_bytes(), original_writes)
        published.write_bytes(original)
        extra = published.parent / "unexpected.bin"
        extra.write_bytes(b"unexpected")
        unexpected = self.invoke("publish_v41_snapshot_release.sh")
        self.assertNotEqual(unexpected.returncode, 0)
        self.assertIn("unexpected existing snapshot asset", unexpected.stderr)
        self.assertEqual(writes.read_bytes(), original_writes)
        extra.unlink()
        # A partial draft of the same generation may be repaired, but only by
        # adding the missing asset and finalizing; existing assets stay intact.
        (self.root / "snapshot-state").write_text("draft")
        published.unlink()
        resumed_draft = self.invoke("publish_v41_snapshot_release.sh")
        self.assertEqual(resumed_draft.returncode, 0, resumed_draft.stderr)
        self.assertEqual(published.read_bytes(), original)
        resumed_commands = [json.loads(line) for line in writes.read_bytes()[len(original_writes):].splitlines()]
        self.assertEqual([cmd[:2] for cmd in resumed_commands], [["release", "upload"], ["release", "edit"]])
        self.assertEqual(resumed_commands[0][3], "geoip_RU.dat")
        self.provide_upstream_asset()
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        wrong = self.invoke("promote_v41_release.sh", SNAPSHOT_SHA=start)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        ok = self.invoke("promote_v41_release.sh")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)
        self.assertEqual(self.git("rev-parse", "release^", cwd=self.remote), start)
        resumed = self.invoke("promote_v41_release.sh")
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertEqual(self.stage(), target)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)

    def competing_commit(self):
        parent = self.env["PREVIOUS_RELEASE_SHA"]
        tree = self.git("rev-parse", f"{parent}^{{tree}}", cwd=self.remote)
        return self.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                        "commit-tree", tree, "-p", parent, "-m", "competing writer", cwd=self.remote)

    def test_stale_snapshot_cannot_replace_a_competing_release(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        self.stage()
        saved = dict(self.env)
        other = self.competing_commit()
        self.git("update-ref", "refs/heads/release", other, cwd=self.remote)
        self.asset.write_bytes(archive)
        self.provide_registry_asset()
        self.env = saved
        stale = self.invoke("promote_v41_release.sh")
        self.assertNotEqual(stale.returncode, 0)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), other)

    def test_branch_change_during_download_rejects_promotion(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        self.stage()
        saved = dict(self.env)
        other = self.competing_commit()
        self.env = saved
        self.asset.write_bytes(archive)
        self.provide_registry_asset()
        result = self.invoke("promote_v41_release.sh", TEST_REMOTE=str(self.remote), COMPETING_SHA=other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stale info", result.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), other)

    def test_registry_archive_must_be_public_and_match_the_tagged_checksum(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        start = self.env["PREVIOUS_RELEASE_SHA"]
        target = self.stage()
        self.asset.write_bytes(archive)
        missing = self.invoke("promote_v41_release.sh")
        self.assertEqual(missing.returncode, 22, missing.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.provide_registry_asset()
        raw = self.registry_asset.read_bytes()
        self.registry_asset.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        bad = self.invoke("promote_v41_release.sh")
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.provide_registry_asset()
        ok = self.invoke("promote_v41_release.sh")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)

    def test_missing_public_block_bundle_and_wrong_srs_do_not_advance_release(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        start = self.env["PREVIOUS_RELEASE_SHA"]
        target = self.stage()
        self.asset.write_bytes(archive)
        self.provide_registry_asset()
        public = self.root / "public-snapshot"
        (public / "v41-block-inputs.tar.gz").unlink()
        missing = self.invoke("promote_v41_release.sh")
        self.assertEqual(missing.returncode, 22, missing.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.provide_registry_asset()
        path = public / "geoip_RU.srs"
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        bad = self.invoke("promote_v41_release.sh")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("release asset mismatch: geoip_RU.srs", bad.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), start)
        self.provide_registry_asset()
        good = self.invoke("promote_v41_release.sh")
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)

    def test_changes_preserves_full_history_and_filters_diverged_pr(self):
        workflow = (SCRIPTS.parent / "workflows/geoip-v41.yml").read_text()
        job = workflow.split("\n  changes:\n", 1)[1].split("\n  build:\n", 1)[0]
        checkout, step = job.split("      - id: filter\n", 1)
        self.assertIn("if: github.event_name == 'pull_request'", checkout)
        self.assertIn("fetch-depth: 0", checkout)
        self.assertIn("filter: blob:none", checkout)
        step = step.split("\n      - name:", 1)[0]
        script = "\n".join(line[10:] for line in step.split("        run: |\n", 1)[1].splitlines())
        self.assertNotIn("--depth", script)
        self.assertIn("--filter=blob:none", script)
        self.assertIn("refs/remotes/origin/", script)

        def run_filter(event, base="main", cwd=self.candidate):
            self.output.unlink(missing_ok=True)
            body = script.replace("${{ github.event_name }}", event)
            subprocess.run(["bash", "-n"], input=body, text=True, check=True)
            return subprocess.run(["bash", "-c", body], cwd=cwd, text=True,
                                  env={**os.environ, "GITHUB_OUTPUT": str(self.output),
                                       "GITHUB_BASE_REF": base}, capture_output=True, check=False)

        for event in ("push", "schedule", "workflow_dispatch"):
            result = run_filter(event, cwd=self.root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.output.read_text(), "relevant=true\n")

        def git(*args):
            return self.git(*args, cwd=self.candidate)

        self.git("init", "--bare", str(self.remote), cwd=self.root)
        self.git("config", "uploadpack.allowFilter", "true", cwd=self.remote)
        git("init", "-b", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.test")
        git("commit", "--allow-empty", "-m", "common ancestor")
        git("checkout", "-b", "feature")
        (self.candidate / "notes.txt").write_text("irrelevant")
        git("add", "notes.txt")
        git("commit", "-m", "PR notes")
        for i in range(3):
            git("commit", "--allow-empty", "-m", f"PR commit {i}")
        git("checkout", "main")
        scripts = self.candidate / ".github/scripts"
        scripts.mkdir(parents=True)
        (scripts / "test_base_only.py").write_text("# base only")
        git("add", ".github")
        git("commit", "-m", "main advances")
        git("remote", "add", "origin", self.remote.as_uri())
        git("push", "origin", "main")
        git("checkout", "feature")
        result = run_filter("pull_request")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(), "relevant=false\n")
        scripts.mkdir(parents=True, exist_ok=True)
        (scripts / "test_pr.py").write_text("# relevant")
        git("add", ".github")
        git("commit", "-m", "PR relevant change")
        result = run_filter("pull_request")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(), "relevant=true\n")

        unrelated = git("commit-tree", "HEAD^{tree}", "-m", "unrelated root")
        git("push", "origin", f"{unrelated}:refs/heads/unrelated")
        result = run_filter("pull_request", base="unrelated")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No merge base", result.stdout)
        self.assertFalse(self.output.exists())

    def test_workflow_promotes_only_after_snapshot_upload_and_before_rolling_assets(self):
        workflow = (SCRIPTS.parent / "workflows" / "geoip-v41.yml").read_text()
        job = workflow.split("\n  publish:\n", 1)[1]
        steps = job.split("\n      - name: ")
        names = ("publish_v41_git_refs.sh", "publish_v41_snapshot_release.sh",
                 "promote_v41_release.sh", "tag_name: latest-geoip-client-v41")
        matches = [next(i for i, step in enumerate(steps) if name in step) for name in names]
        self.assertEqual(matches, sorted(set(matches)))
        for i in matches[:-1]:
            self.assertNotRegex(steps[i], r"(?m)^\s+(if|continue-on-error):")
        self.assertIn("if: steps.rolling_state.outputs.verified != 'true'", steps[matches[-1]])

    def test_publish_uses_explicit_aggregate_success_not_optional_pr_ancestors(self):
        workflow = (SCRIPTS.parent / "workflows" / "geoip-v41.yml").read_text()
        publish = workflow.split("\n  publish:\n", 1)[1].split("\n    steps:", 1)[0]
        self.assertIn("needs: [changes, build]", publish)
        self.assertIn("!cancelled() && needs.changes.result == 'success' && needs.build.result == 'success'", publish)
        self.assertIn("github.ref == 'refs/heads/main' && github.event_name != 'pull_request'", publish)
        build = workflow.split("\n  build:\n", 1)[1].split("\n  tests:", 1)[0]
        for gate in ("changes", "assemble", "candidate", "tests"):
            self.assertIn(f"require_success {gate}", build)
        self.assertIn('if [[ "$GITHUB_EVENT_NAME" == pull_request ]]; then', build)
        for gate in ("pr-baseline", "pr-evidence", "offline-replay"):
            self.assertIn(f"require_success {gate}", build)

    def test_rolling_write_probe_uses_inventory_not_public_redirect(self):
        workflow = (SCRIPTS.parent / "workflows/geoip-v41.yml").read_text()
        probe = workflow.split("      - name: Check whether rolling assets already match the generation", 1)[1]
        probe = probe.split("      - name: Publish GitHub Release", 1)[0]
        self.assertIn("verify-rolling-inventory", probe)
        self.assertNotIn("verify_v41_rolling_release.sh", probe)
        self.assertIn("refs/heads/release", probe)
        final = workflow.split("      - name: Verify public rolling files against the release commit", 1)[1]
        final = final.split("      - name: Purge jsDelivr compatibility URLs", 1)[0]
        self.assertIn("verify_v41_rolling_release.sh", final)
        self.assertIn('V41_VERIFY_ALL_ROLLING_ASSETS: "1"', final)

    def test_release_creation_requires_staged_sha_and_valid_assets(self):
        capture = self.root / "gh-log"
        gh = self.root / "gh"
        gh.write_text("#!/usr/bin/env python3\nimport json,os,sys\n"
                      "with open(os.environ['CAPTURE'], 'a') as log: log.write(json.dumps(sys.argv[1:])+'\\n')\n"
                      "if sys.argv[1] == 'api':\n"
                      "    if '/releases/tags/' in sys.argv[2]:\n"
                      "        print('gh: Not Found (HTTP 404)', file=sys.stderr); sys.exit(1)\n"
                      "    print('[]'); sys.exit(0)\n"
                      "sys.exit(1)\n", encoding="utf-8")
        gh.chmod(0o755)
        env = dict(SNAPSHOT_TAG="v41.3", SNAPSHOT_SHA="", CAPTURE=str(capture),
            PATH=f"{self.root}:{os.environ['PATH']}", V41_OUTPUT_FILE="geoip_RU.dat",
            OUTPUT_SHA_FILE="geoip_RU.dat.sha256sum", V41_MANIFEST="manifest.json",
            IPVERSE_BGP_ARCHIVE="as-ip-blocks.tar.gz", INPUT_PROVENANCE="inputs.tsv",
            V41_QUALITY_REPORT="quality.txt",
        )
        for field in ("V41_OUTPUT_FILE", "OUTPUT_SHA_FILE", "V41_MANIFEST", "IPVERSE_BGP_ARCHIVE"):
            (self.candidate / env[field]).write_text("asset", encoding="utf-8")
        archive_bytes = gzip.compress(random.Random(42).randbytes(5_000_000), compresslevel=1, mtime=0)
        (self.candidate / env["IPVERSE_BGP_ARCHIVE"]).write_bytes(archive_bytes)
        self.prepare_registry(env["INPUT_PROVENANCE"], archive_bytes)
        missing = self.invoke("publish_v41_snapshot_release.sh", **env)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("quality.txt", missing.stderr)
        self.assertFalse(capture.exists())
        (self.candidate / env["V41_QUALITY_REPORT"]).touch()
        empty = self.invoke("publish_v41_snapshot_release.sh", **env)
        self.assertNotEqual(empty.returncode, 0)
        self.assertFalse(capture.exists())
        (self.candidate / env["V41_QUALITY_REPORT"]).write_text("asset", encoding="utf-8")
        (self.candidate / env["IPVERSE_BGP_ARCHIVE"]).write_bytes(archive_bytes[:-1])
        mismatch = self.invoke("publish_v41_snapshot_release.sh", **env)
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertIn("size mismatch", mismatch.stderr)
        self.assertFalse(capture.exists())
        (self.candidate / env["IPVERSE_BGP_ARCHIVE"]).write_bytes(archive_bytes)
        self.refresh_manifest()
        result = self.invoke("publish_v41_snapshot_release.sh", **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing staged snapshot SHA", result.stderr)
        self.assertFalse(capture.exists())

    def test_snapshot_ruleset_namespace_and_nonforce_tag_push(self):
        doc = SCRIPTS.parents[1] / "docs/audit/2026-12-10/implementation/wave10a_immutable_snapshot_tags.md"
        spec = json.loads(doc.read_text().split("```json\n", 1)[1].split("```", 1)[0])
        self.assertEqual(spec["target"], "tag")
        self.assertEqual(spec["bypass_actors"], [])
        self.assertEqual({rule["type"] for rule in spec["rules"]}, {"update", "deletion"})
        condition = spec["conditions"]["ref_name"]
        def matches(ref):
            # Flat tag names: fnmatchcase agrees with GitHub FNM_PATHNAME here.
            return (ref.startswith("refs/tags/") and "/" not in ref[10:]
                    and any(fnmatchcase(ref, p) for p in condition["include"])
                    and not any(fnmatchcase(ref, p) for p in condition["exclude"]))
        for tag in ("v41.0", "v41.3", "v41.999999", "geoip-v41-snapshot-48360861968.1",
                    "geoip-v41-snapshot-1.1", "geoip-v41-snapshot-99999999999999999999.9999999999"):
            with self.subTest(tag=tag):
                self.assertTrue(valid_tag(tag))
                self.assertTrue(matches("refs/tags/" + tag))
        for tag in ("v41.00", "v41.1000000", "v41.-1", "geoip-v41-snapshot-0.1",
                    "geoip-v41-snapshot-1.0", "geoip-v41-snapshot-01.1"):
            self.assertFalse(valid_tag(tag))
            self.assertTrue(matches("refs/tags/" + tag))  # reserved namespace
        for ref in ("refs/tags/v41", "refs/tags/latest-geoip-client-v41", "refs/tags/v410.3",
                    "refs/heads/main", "refs/heads/release", "refs/heads/cdn",
                    "refs/heads/v41-publication-pending"):
            self.assertFalse(matches(ref), ref)
        script = (SCRIPTS / "publish_v41_git_refs.sh").read_text()
        self.assertNotIn('--force-with-lease="$tag_ref', script)
        self.assertNotIn("push --force ", script)
        self.assertIn('refspecs+=("$target:$tag_ref")', script)
        self.assertIn('leases=(--force-with-lease="$pending_ref:")', script)
        promote = (SCRIPTS / "promote_v41_release.sh").read_text()
        self.assertIn('--force-with-lease="refs/heads/release:$PREVIOUS_RELEASE_SHA"', promote)

    def test_rolling_readback_fails_for_stale_assets(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        target = self.stage()
        self.asset.write_bytes(archive)
        self.provide_registry_asset()
        ok = self.invoke("promote_v41_release.sh")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        published = self.root / "public-snapshot"
        raw = self.root / "public-raw"
        raw.mkdir()
        for n in (*CORE, MANIFEST):
            (raw / n).write_bytes((published / n).read_bytes())
        (self.root / "sleep").write_text("#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$TEST_SLEEPS\"\n")
        (self.root / "sleep").chmod(0o700)
        self.env["TEST_SLEEPS"] = str(self.root / "sleeps")
        self.env["TEST_READS"] = str(self.root / "reads")
        curl = self.root / "curl"
        curl.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, shutil, sys\n"
            "url = sys.argv[-1]\n"
            "raw = 'raw.githubusercontent.com' in url\n"
            "root = os.environ['TEST_RAW' if raw else 'TEST_PUBLIC']\n"
            "name = url.rsplit('/',1)[1]\n"
            "dest = pathlib.Path(sys.argv[sys.argv.index('--output')+1])\n"
            "if not raw:\n"
            "    with open(os.environ['TEST_READS'], 'a') as log: log.write(name + '\\n')\n"
            "    if name == 'geoip_RU_v41_release_manifest.json' and os.environ.get('TEST_LAG'):\n"
            "        count = pathlib.Path(os.environ['TEST_READS']).read_text().splitlines().count(name)\n"
            "        if count <= int(os.environ['TEST_LAG']):\n"
            "            dest.write_text('stale manifest'); sys.exit(0)\n"
            "shutil.copyfile(pathlib.Path(root) / name, dest)\n"
        )
        curl.chmod(0o700)
        ok = self.invoke("verify_v41_rolling_release.sh", TEST_RAW=str(raw))
        self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
        (self.root / "reads").unlink()
        delayed = self.invoke("verify_v41_rolling_release.sh", TEST_RAW=str(raw), TEST_LAG="4")
        self.assertEqual(delayed.returncode, 0, delayed.stderr + delayed.stdout)
        reads = (self.root / "reads").read_text().splitlines()
        self.assertEqual(reads[:5], [MANIFEST] * 5)
        self.assertEqual((self.root / "sleeps").read_text().splitlines(), ["5", "15", "30", "60"])
        (self.root / "reads").unlink()
        (self.root / "sleeps").unlink()
        stale = self.invoke("verify_v41_rolling_release.sh", TEST_RAW=str(raw), TEST_LAG="99")
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("partial publication", stale.stdout)
        self.assertEqual((self.root / "reads").read_text().splitlines(), [MANIFEST] * 7)
        self.assertEqual((self.root / "sleeps").read_text().splitlines(),
                         ["5", "15", "30", "60", "120", "120"])
        (published / "geoip_RU.dat").write_bytes(b"old")
        bad = self.invoke("verify_v41_rolling_release.sh", TEST_RAW=str(raw))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("partial publication", bad.stdout)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)


    def test_lost_ref_write_responses_and_completion_resume_same_generation(self):
        self.setup_git()
        archive = self.prepare_retained_archive()
        real_git = shutil.which("git")
        wrapper = self.root / "git"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import os, subprocess, sys\n"
            f"result = subprocess.run([{real_git!r}, *sys.argv[1:]])\n"
            "if result.returncode == 0 and 'push' in sys.argv and any(a.endswith(':' + os.environ.get('LOSS_REF', 'not-a-ref')) for a in sys.argv):\n"
            "    sys.exit(1)\n"
            "sys.exit(result.returncode)\n"
        )
        wrapper.chmod(0o700)
        self.env["LOSS_REF"] = "refs/heads/v41-publication-pending"
        target = self.stage()
        self.asset.write_bytes(archive)
        self.provide_registry_asset()
        self.env["LOSS_REF"] = "refs/heads/release"
        promoted = self.invoke("promote_v41_release.sh")
        self.assertEqual(promoted.returncode, 0, promoted.stderr)
        self.assertEqual(self.git("rev-parse", "release", cwd=self.remote), target)
        self.env.update(GITHUB_REF="refs/heads/main", LOSS_REF="refs/heads/cdn")
        cdn = self.invoke("publish_v41_cdn_branch.sh")
        self.assertEqual(cdn.returncode, 0, cdn.stderr)
        cdn_sha = self.git("rev-parse", "cdn", cwd=self.remote)
        retry = self.invoke("publish_v41_cdn_branch.sh")
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.git("rev-parse", "cdn", cwd=self.remote), cdn_sha)

        def complete(status):
            return subprocess.run(["bash", str(SCRIPTS / "publish_v41_git_refs.sh"), "--complete"],
                                  cwd=self.candidate, env={**self.env, "V41_CDN_STATUS": status,
                                  "LOSS_REF": "refs/heads/v41-publication-pending"}, capture_output=True, text=True, check=False)

        self.assertNotEqual(complete("public_unconfirmed").returncode, 0)
        self.assertEqual(self.git("rev-parse", "refs/heads/v41-publication-pending", cwd=self.remote), target)
        done = complete("verified")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(complete("verified").returncode, 0)
        self.assertEqual(self.git("tag", "--list", cwd=self.remote), "v41.3")
        self.assertEqual(self.git("for-each-ref", "--format=%(refname)", "refs/heads/v41-publication-pending", cwd=self.remote), "")


class OrderContract(unittest.TestCase):
    def test_t30_binding_before_finalization_and_staging(self):
        workflow = (SCRIPTS.parent / "workflows/geoip-v41.yml").read_text()
        candidate = workflow.split("  candidate:\n", 1)[1].split("  pr-baseline:\n", 1)[0]
        self.assertLess(candidate.index("--bind-health"), candidate.index("v41_release_manifest.py"))
        self.assertLess(candidate.index("--bind-health"), candidate.index("v41_corporate_review_report.py"))
        self.assertLess(candidate.index("v41_release_manifest.py"), candidate.index("Upload v41 validated build artifact"))
        staging = workflow.split("  publish-preflight:", 1)[1].split("  publish:", 1)[0]
        self.assertLess(staging.index("--check-health"), staging.index("--check-only"))
        self.assertNotIn("--report-only", (SCRIPTS / "verify_v41_publication_candidate.sh").read_text())


if __name__ == "__main__":
    unittest.main()
