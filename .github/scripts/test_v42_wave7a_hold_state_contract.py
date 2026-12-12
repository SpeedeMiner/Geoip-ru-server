"""Wave 7A offline failure clock regressions."""
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

import v42_review_schedule as schedule

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


class HoldFailureClockTests(unittest.TestCase):
    def test_first_failure_and_repeat_boundary(self):
        first = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=True)
        self.assertEqual(first["first_failed_at"], NOW.isoformat())
        self.assertEqual(first["hold_age_hours"], 0)
        self.assertEqual(first["hold_remaining_hours"], 48)
        previous = {**first, "checked_at": NOW.isoformat()}
        for seconds in (43200, 86400, 129600, 172799, 172800, 172801):
            for failed in (True, False):
                with self.subTest(seconds=seconds, failed=failed):
                    reference = NOW + timedelta(seconds=seconds)
                    # A wall-clock call would fail the test, regardless of the system date.
                    with patch.object(schedule, "datetime", wraps=datetime) as clock:
                        clock.now.side_effect = AssertionError("wall clock")
                        result = schedule.retention_failure_diagnostics(
                            previous, now=reference, confirmed_failure=failed)
                    self.assertEqual(result["first_failed_at"], NOW.isoformat())
                    self.assertEqual(result["hold_age_hours"], seconds / 3600)
                    self.assertEqual(result["hold_remaining_hours"], max(0, (172800 - seconds) / 3600))
                    self.assertEqual(result["hold_failure_state"],
                                     "FAILURE_WINDOW_OPEN" if seconds <= 172800 else "FAILURE_WINDOW_EXPIRED")

    def test_malformed_future_and_missing_anchor_do_not_restart(self):
        future = (NOW + timedelta(seconds=1)).isoformat()
        for raw, expected in ((None, "INVALID_HOLD_STATE"), ("bad", "INVALID_HOLD_STATE"),
                              ("2026-12-12T12:00:00", "INVALID_HOLD_STATE"),
                              (future, "CLOCK_SKEW_FUTURE_TIMESTAMP")):
            with self.subTest(raw=raw):
                result = schedule.retention_failure_diagnostics(
                    {"first_failed_at": raw, "checked_at": NOW.isoformat()},
                    now=NOW, confirmed_failure=True)
                self.assertEqual(result["first_failed_at"], raw)
                self.assertEqual(result["hold_failure_state"], expected)
                self.assertIsNone(result["hold_age_hours"])
        result = schedule.retention_failure_diagnostics(
            {"retention_state": "HOLD"}, now=NOW, confirmed_failure=True)
        self.assertEqual(result["hold_failure_state"], "INVALID_HOLD_STATE")
        self.assertIsNone(result["first_failed_at"])

    def test_no_failure_is_not_authorization_and_scope_is_independent(self):
        host = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=True)
        self.assertIn("first_failed_at", host)
        prefix = schedule.retention_failure_diagnostics({}, now=NOW, confirmed_failure=False)
        self.assertNotIn("first_failed_at", prefix)
        self.assertEqual(prefix["hold_failure_state"], "NO_FAILURE")
        self.assertFalse(schedule.retention_review_window(NOW.date(), now=NOW)["hold_authorized"])
        with self.assertRaises(ValueError):
            schedule.retention_failure_diagnostics({}, now=NOW.replace(tzinfo=None))


if __name__ == "__main__":
    unittest.main()
