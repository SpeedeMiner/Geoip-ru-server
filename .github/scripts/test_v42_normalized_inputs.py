import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from v42_normalized_inputs import NormalizedInputs


class ContractTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        data = gzip.compress(b"10.0.0.0/8\n")
        stats = {"ipv4": {"cidrs": 1, "addresses": "16777216"},
                 "ipv6": {"cidrs": 0, "addresses": "0"}}
        rows = []
        for source, cat, name in [
            ("private", "PRIVATE", "private.cidr.gz"),
            ("test", "RU", "test/c-" + hashlib.sha256(b"RU").hexdigest() + ".cidr.gz"),
        ]:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            rows.append(dict(source_id=source, raw_category=cat, path=name,
                             normalized_sha256=hashlib.sha256(data).hexdigest(),
                             before=stats, after=stats))
        self.doc = dict(schema_version="v42-normalized-v1", sets=rows,
                        inputs=[dict(source_id="test", input_sha256="0" * 64,
                                     status="ok", skipped=0, invalid=0)])
        self.save()

    def save(self):
        (self.root / "manifest.json").write_text(json.dumps(self.doc))

    def test_valid(self):
        reader = NormalizedInputs(self.root)
        self.assertEqual(reader.private(), reader.load("test", "RU"))
        self.assertEqual(str(reader.private()[0]), "10.0.0.0/8")

    def test_corrupt(self):
        reader = NormalizedInputs(self.root)
        (self.root / "private.cidr.gz").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            reader.private()

    def test_schema(self):
        self.doc["schema_version"] = "unknown"
        self.save()
        with self.assertRaises(ValueError):
            NormalizedInputs(self.root)

    def test_path(self):
        self.doc["sets"][0]["path"] = "../private.cidr.gz"
        self.save()
        with self.assertRaises(ValueError):
            NormalizedInputs(self.root)
