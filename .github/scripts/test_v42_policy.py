import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_v42_policy as runner


class PipelineModeTests(unittest.TestCase):
    def test_mode(self):
        self.assertEqual(runner.pipeline_mode("v42"), "v42")
        self.assertEqual(runner.pipeline_mode("legacy"), "legacy")
        for value in ("", "V42", "typo"):
            with self.assertRaises(ValueError):
                runner.pipeline_mode(value)

    def test_single_pass_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.dat"
            with patch.dict(os.environ, {"OUTPUT_FILE": str(base)}, clear=True):
                with patch.object(runner, "run", return_value=0) as run:
                    self.assertEqual(runner.main(), 0)
                    self.assertTrue(run.call_args.kwargs["single_pass"])
                    self.assertFalse(base.exists())
            base.write_bytes(b"stale")
            with patch.dict(os.environ, {"OUTPUT_FILE": str(base)}, clear=True):
                with self.assertRaises(ValueError):
                    runner.main()

    def test_rollback_uses_legacy_overlay(self):
        with patch.dict(os.environ, {"V42_PIPELINE_MODE": "legacy"}, clear=True):
            with patch.object(runner.policy, "main", return_value=0) as old:
                with patch.object(runner, "run") as new:
                    self.assertEqual(runner.main(), 0)
                    old.assert_called_once_with(observe=None)
                    new.assert_not_called()

    def test_refuse_intermediate_dat(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.dat"
            def bad_run(*args, **kwargs):
                base.write_bytes(b"unexpected")
            with patch.dict(os.environ, {"OUTPUT_FILE": str(base)}, clear=True):
                with patch.object(runner, "run", side_effect=bad_run):
                    with self.assertRaises(ValueError):
                        runner.main()


if __name__ == "__main__":
    unittest.main()
