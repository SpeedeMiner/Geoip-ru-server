import gzip
import ipaddress
from pathlib import Path
import tempfile
import unittest

from v41_riswhois import parse_dump, corporate_report, verify_bundle, URLS, digest
import json
import tarfile


class RISWhoisTest(unittest.TestCase):
    def test_threshold_and_moas(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.gz"
            with gzip.open(p, "wt") as stream:
                stream.write("% header\n13335\t1.1.1.0/24\t5\n1234\t1.1.1.0/24\t4\n1234\t0.0.0.0/0\t50\n")
            routes, counts = parse_dump(p, 4, minimum_rows=1)
            self.assertEqual(routes[ipaddress.ip_network("1.1.1.0/24")], {13335: 5, 1234: 4})
            self.assertEqual(counts["excluded"], 1)
            result = corporate_report([13335, 1234], {}, {4: routes})
            self.assertEqual(result["AS13335"]["families"]["ipv4"]["status"], "RIS_ONLY")
            self.assertEqual(result["AS1234"]["families"]["ipv4"]["status"], "LOW_VISIBILITY")
            self.assertEqual(result["AS1234"]["families"]["ipv6"]["status"], "UNKNOWN")

    def test_bundle_restore_and_missing_family(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "riswhoisdump.IPv4.gz"
            with gzip.open(raw, "wt") as stream:
                stream.write("13335\t1.1.1.0/24\t5\n")
            meta = {"schema": 1, "min_peers_seeing": 5, "sources": {
                "4": {"status": "available", "url": URLS[4], "sha256": digest(raw), "bytes": raw.stat().st_size},
                "6": {"status": "unknown", "url": URLS[6]}}}
            manifest = root / "riswhois-manifest.json"
            manifest.write_text(json.dumps(meta))
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for p in (raw, manifest):
                    tar.add(p, arcname=p.name)
            restored = root / "restored"
            self.assertEqual(verify_bundle(archive, restored), meta)
            self.assertEqual(digest(restored / raw.name), digest(raw))
            self.assertFalse((restored / "riswhoisdump.IPv6.gz").exists())
            raw.write_bytes(b"bad")
            with tarfile.open(archive, "w:gz") as tar:
                for p in (raw, manifest):
                    tar.add(p, arcname=p.name)
            with self.assertRaisesRegex(ValueError, "size mismatch|SHA-256 mismatch"):
                verify_bundle(archive)

    def test_mapped_and_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.gz"
            with gzip.open(p, "wt") as stream:
                stream.write("1234\t::ffff:0:0/96\t10\n1234\t2001:4860::/32\t6\n")
            rows, counts = parse_dump(p, 6, minimum_rows=1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(counts["excluded"], 1)
            p.write_bytes(b"not gzip")
            with self.assertRaises(OSError):
                parse_dump(p, 6, minimum_rows=1)

    def test_acquire_parallel_preserves_deterministic_order(self):
        import io
        import time
        from unittest.mock import patch

        from v41_riswhois import acquire

        def payload(text):
            buf = io.BytesIO()
            with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
                gz.write(text.encode("ascii"))
            return buf.getvalue()

        v4_bytes = payload("13335\t1.1.1.0/24\t5\n")
        v6_bytes = payload("13335\t2606:4700::/32\t6\n")

        class FakeResponse:
            def __init__(self, data, delay):
                self._buf = io.BytesIO(data)
                self._delay = delay
                self.headers = {"Last-Modified": "Mon, 01 Jan 2026 00:00:00 GMT"}

            def __enter__(self):
                if self._delay:
                    time.sleep(self._delay)
                return self

            def __exit__(self, *args):
                return False

            def read(self, n):
                return self._buf.read(n)

        def fake_urlopen(request, timeout=45):
            if request.full_url == URLS[4]:
                return FakeResponse(v4_bytes, 0.05)
            return FakeResponse(v6_bytes, 0.0)

        def fake_parse(path, family):
            return parse_dump(path, family, minimum_rows=1)

        with tempfile.TemporaryDirectory() as tmp, \
                patch("v41_riswhois.urlopen", side_effect=fake_urlopen), \
                patch("v41_riswhois.parse_dump", side_effect=fake_parse):
            routes, meta = acquire(Path(tmp))
        self.assertEqual(list(routes), [4, 6])
        self.assertEqual(list(meta), ["4", "6"])
        self.assertEqual(meta["4"]["status"], "available")
        self.assertEqual(meta["6"]["status"], "available")


if __name__ == "__main__":
    unittest.main()
