"""Offline regression for removal of the final static pin."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from v41_static_overrides import parse_overrides
from v42_maintenance_actions import _apply_tsv_actions, _verify_registry_invariants


class StaticOverrideMaintenanceTests(unittest.TestCase):
    def test_remove_last_pin_and_validate_result(self):
        header = "cidr\tasn\treason\tadded_date\treview_after\n"
        row = {"cidr": "192.0.2.0/24", "asn": "AS123", "reason": "fixture",
               "added_date": "2026-11-16", "review_after": "2027-01-01"}
        name = "v41-static-overrides.tsv"
        original = header + "\t".join(row.values()) + "\n"
        result = _apply_tsv_actions(name, original, [
            {"action_type": "REMOVE_STALE_RULE", "original_record": row},
        ])
        self.assertEqual(result, header)
        with TemporaryDirectory() as tmp:
            data = Path(tmp)
            kwargs = dict(data_dir=data, company_txt_path=data / "company.txt",
                          guard_path=data / "guard.tsv")
            _verify_registry_invariants(updated_contents={name: result}, **kwargs)
            self.assertEqual(parse_overrides(result.splitlines(keepends=True), name), {})
            with self.assertRaises(ValueError):
                _verify_registry_invariants(updated_contents={name: header + "broken\trow\n"}, **kwargs)
