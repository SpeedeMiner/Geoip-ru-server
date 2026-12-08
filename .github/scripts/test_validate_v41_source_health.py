from pathlib import Path
import json
from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest

import validate_v41_source_health as health


class SourceHealthTests(unittest.TestCase):
    def test_catalog_required_files_are_not_silently_omitted(self):
        path = Path(__file__).resolve().parent.parent / "data/v41-upstream-sources.json"
        catalog = json.loads(path.read_text(encoding="utf-8"))
        names = {name for group in catalog for name in group["files"]}
        diagnostic = {"hxehex-cidrwhitelist.txt", "hxehex-ipwhitelist.txt"}
        self.assertLessEqual(names - diagnostic, health.REQUIRED | health.ADVISORY)

    def write(self, path, *, omit=None, bad=None):
        rows = ["SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n"]
        for name in sorted(health.REQUIRED - ({omit} if omit else set())):
            rows.append(f"test\t{name}\thttps://example.test/x\t{'a' * 64}\t1000\t{'unavailable' if name == bad else 'downloaded'}\n")
        path.write_text("".join(rows), encoding="utf-8")

    def test_requires_each_source_and_downloaded_status(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inputs.tsv"
            self.write(path)
            baseline = health.read_provenance(path)
            self.assertEqual(len(baseline), len(health.REQUIRED))
            name = sorted(health.REQUIRED)[0]
            self.write(path, omit=name)
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_provenance(path)
            self.write(path, bad=name)
            with self.assertRaisesRegex(ValueError, "invalid or duplicate"):
                health.read_provenance(path)

    def test_rollback_after_pruned_v42_uses_only_pinned_retired_baselines(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inputs.tsv"
            manifest = Path(folder) / "manifest.json"
            self.write(path)
            retired = health.REQUIRED - health.required_sources("v42")
            all_rows = path.read_text().splitlines(keepends=True)
            rows = [row for row in all_rows if row.split("\t")[1] not in retired]

            def bind(values, contract="v42-normalized-v1"):
                path.write_text("".join(values))
                manifest.write_text(json.dumps({
                    "pipeline_contract": contract,
                    "input_provenance_sha256": sha256(path.read_bytes()).hexdigest(),
                }))

            bind(rows)
            previous = health.read_previous(path, health.REQUIRED, manifest)
            self.assertEqual(set(previous), health.REQUIRED)
            self.assertEqual(previous["hydra-geoip.dat"], 1000)
            self.assertEqual(previous["grimbird-geoip.dat"], 401688)
            candidate = dict(previous)
            candidate["grimbird-geoip.dat"] = 1
            with self.assertRaisesRegex(ValueError, "fell below 50%"):
                health.enforce(health.compare(previous, candidate))
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_provenance(path, health.REQUIRED)
            bind(rows + [row for row in all_rows if row.split("\t")[1] == "grimbird-geoip.dat"])
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind([row for row in rows if row.split("\t")[1] != "hydra-geoip.dat"])
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind(rows, "legacy")
            with self.assertRaisesRegex(ValueError, "missing required"):
                health.read_previous(path, health.REQUIRED, manifest)
            bind(rows)
            path.write_text(path.read_text() + "\\n")
            with self.assertRaisesRegex(ValueError, "does not match"):
                health.read_previous(path, health.REQUIRED, manifest)

    def test_below_half_is_flagged_without_confusing_exact_half(self):
        old = dict.fromkeys(health.REQUIRED, 1000)
        current = dict(old)
        names = sorted(health.REQUIRED)
        current[names[0]] = 499
        current[names[1]] = 500
        rows = {row["file"]: row for row in health.compare(old, current)}
        self.assertTrue(rows[names[0]]["needs_review"])
        self.assertFalse(rows[names[1]]["needs_review"])
        with self.assertRaisesRegex(ValueError, "fell below 50%"):
            health.enforce(list(rows.values()))
        health.enforce(list(rows.values()), report_only=True)

    def test_missing_and_shrunken_advisory_warn_but_never_block(self):
        from contextlib import redirect_stdout
        from io import StringIO
        old = dict.fromkeys(health.REQUIRED | health.ADVISORY, 1000)
        current = dict.fromkeys(health.REQUIRED, 1000)
        current["digne-geoip.dat"] = 499
        current["golukon-geoip.dat"] = 500
        rows = health.compare(old, current)
        output = StringIO()
        with redirect_stdout(output):
            health.enforce(rows)
        self.assertIn("digne-geoip.dat", output.getvalue())
        self.assertIn("kirill-geoip.dat", output.getvalue())
        self.assertNotIn("golukon-geoip.dat", output.getvalue())
        self.assertFalse(any(r["required"] and r["needs_review"] for r in rows))

    def test_v42_reports_only_active_advisory_sources(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from v42_sources import RETIRED

        old = dict.fromkeys(health.REQUIRED | health.ADVISORY, 1000)
        required = health.required_sources("v42")
        advisory = health.advisory_sources("v42")
        current = dict.fromkeys(required, 1000)
        rows = health.compare(old, current, required, advisory=advisory)
        self.assertEqual({r["file"] for r in rows}, required | (health.ADVISORY - RETIRED))
        self.assertFalse(any(r["file"] in RETIRED for r in rows))
        output = StringIO()
        with redirect_stdout(output):
            health.enforce(rows)
        for name in health.ADVISORY & RETIRED:
            self.assertNotIn(name, output.getvalue())

        name = sorted(required)[0]
        current[name] = 499
        with self.assertRaisesRegex(ValueError, "fell below 50%"):
            health.enforce(health.compare(old, current, required, advisory=advisory))

        self.assertEqual(health.advisory_sources("legacy"), health.ADVISORY)
        self.assertEqual(health.advisory_sources(None), health.ADVISORY)
