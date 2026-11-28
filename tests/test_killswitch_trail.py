"""Tests for src/killswitch.py and src/trail.py."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from killswitch import KillSwitch, KillSwitchTriggered  # noqa: E402
from trail import AuditTrail, verify_chain  # noqa: E402


class TestKillSwitch(unittest.TestCase):
    def test_trigger_then_check_raises(self):
        with tempfile.TemporaryDirectory() as d:
            ks = KillSwitch(d, "run1")
            self.assertFalse(ks.is_set())
            ks.trigger("test stop")
            self.assertTrue(ks.is_set())
            with self.assertRaises(KillSwitchTriggered):
                ks.check("scan")
            # Idempotent: triggering twice is fine.
            ks.trigger("again")
            self.assertTrue(ks.is_set())

    def test_trigger_from_another_process(self):
        with tempfile.TemporaryDirectory() as d:
            KillSwitch.trigger_for_run(d, "run2", "operator stop")
            ks = KillSwitch(d, "run2")
            self.assertTrue(ks.is_set())
            self.assertEqual(ks.reason(), "operator stop")
            with self.assertRaises(KillSwitchTriggered):
                ks.check("verify")

    def test_untriggered_check_passes(self):
        with tempfile.TemporaryDirectory() as d:
            ks = KillSwitch(d, "run3")
            ks.check("scan")  # must not raise


class TestAuditTrail(unittest.TestCase):
    def test_chain_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "run.jsonl")
            trail = AuditTrail(path, "r1")
            trail.record("scan", "stage_start", {"n": 1})
            trail.record("scan", "tool_call", {"tool": "finder.find"})
            trail.close("completed", {"submittable": 2})
            result = verify_chain(path)
            self.assertTrue(result["ok"])
            self.assertEqual(result["records"], 3)

    def test_tamper_detected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "run.jsonl")
            trail = AuditTrail(path, "r1")
            trail.record("scan", "stage_start", {"n": 1})
            trail.record("scan", "stage_end", {"n": 1})
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            rec = json.loads(lines[1])
            rec["detail"] = {"n": 999}
            lines[1] = json.dumps(rec)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            result = verify_chain(path)
            self.assertFalse(result["ok"])
            self.assertEqual(result["first_bad_seq"], 2)


if __name__ == "__main__":
    unittest.main()
