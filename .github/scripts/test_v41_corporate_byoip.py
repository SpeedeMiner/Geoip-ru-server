import tempfile
import unittest
from pathlib import Path
from v41_corporate_byoip import read_registry


class BYOIPTests(unittest.TestCase):
    def test_empty_evidence_registry_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'registry.tsv'
            p.write_text('prefix\tcompany\tevidence_url\tchecked_on\treview_after\n')
            self.assertEqual(read_registry(p), {})

    def test_validation_and_past_review(self):
        header = 'prefix\tcompany\tevidence_url\tchecked_on\treview_after\n'
        row = '1.1.1.0/24\tExample\thttps://example.com/evidence\t2020-01-01\t2021-01-01\n'
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'registry.tsv'
            p.write_text(header + row)
            self.assertEqual(len(read_registry(p)), 1)
            p.write_text(header + row + row)
            with self.assertRaises(ValueError): read_registry(p)
            p.write_text(header + row.replace('https://', 'http://'))
            with self.assertRaises(ValueError): read_registry(p)
            p.write_text(header + row.replace('1.1.1.0/24', '0.0.0.0/0'))
            with self.assertRaises(ValueError): read_registry(p)


if __name__ == '__main__':
    unittest.main()
