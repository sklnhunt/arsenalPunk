"""Capability registry and approval-flow tests."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import approvals, capabilities
from arsenal.engagement import Engagement


class _ApprovalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = mock.patch.dict(os.environ, {
            "ARSENAL_HOME": str(self.home),
            "ARSENAL_KEYS": str(self.home / "missing-keys.yaml"),
        })
        env.start()
        self.addCleanup(env.stop)

    def _eng(self):
        d = self.home / "lab"
        d.mkdir(exist_ok=True)
        (d / "scope.yaml").write_text(
            "domain: example.com\n"
            "in_scope:\n"
            "  domains: [example.com, '*.example.com']\n"
            "  cidrs: []\n"
            "rate_limit: 30\n")
        eng = Engagement("lab", profile="quick")
        self.addCleanup(eng.store.close)
        return eng


class TestCapabilityRegistry(unittest.TestCase):
    def test_pipeline_tools_and_offensive_capability_are_registered(self):
        caps = capabilities.registry()
        self.assertIn("shodan", caps)
        self.assertIn("nuclei", caps)
        self.assertFalse(caps["nuclei"].approval)
        self.assertEqual(caps["nuclei"].risk, "active")
        self.assertEqual(caps["shodan"].risk, "passive")
        self.assertEqual(caps["validate.sqli"].risk, "intrusive")
        self.assertTrue(caps["validate.sqli"].approval)
        self.assertTrue(capabilities.requires_approval("validate.sqli"))
        self.assertFalse(capabilities.requires_approval("nuclei"))


class TestApprovalFlow(_ApprovalTest):
    TARGET = "https://app.example.com/search?q=1"

    def _request(self, eng, **kw):
        return approvals.request(eng, "validate.sqli", self.TARGET,
                                 {"param": "q"}, **kw)

    def test_a_request_is_pending_and_does_not_run(self):
        eng = self._eng()
        row = self._request(eng)
        self.assertEqual(row["status"], "pending")
        self.assertIn("sqlmap", row["command"])
        self.assertIn(self.TARGET, row["command"])
        self.assertEqual(row["risk"], "intrusive")
        self.assertEqual(eng.store.approvals(), [row])

    def test_out_of_scope_or_incomplete_requests_are_refused(self):
        eng = self._eng()
        with self.assertRaises(ValueError):
            approvals.request(eng, "validate.sqli",
                              "https://outside.test/search?q=1", {"param": "q"})
        with self.assertRaises(ValueError):
            approvals.request(eng, "validate.sqli", self.TARGET, {})
        with self.assertRaises(ValueError):
            approvals.request(eng, "validate.sqli", self.TARGET, {"param": "x"})

    def test_approve_runs_once_and_writes_evidence(self):
        eng = self._eng()
        row = self._request(eng)
        calls = []

        def run(tool, template, subs, timeout=1800, capture=False):
            calls.append((tool, template, subs, capture))
            return {"rc": 0, "secs": 1.0, "cmd": "sqlmap ...",
                    "stdout": "sqlmap output", "stderr": "",
                    "stdout_tail": "sqlmap output", "stderr_tail": ""}

        eng.runner.run = run
        done = approvals.approve(eng, row["task_id"], "tester")
        self.assertEqual(done["status"], "done")
        self.assertEqual(len(calls), 1)
        tool, _, subs, capture = calls[0]
        self.assertEqual(tool, "validate.sqli")
        self.assertEqual(subs["param"], "q")
        self.assertTrue(capture)
        evidence = Path(done["evidence"])
        self.assertTrue((evidence / "command.txt").exists())
        self.assertEqual((evidence / "stdout.txt").read_text(), "sqlmap output")
        result = json.loads((evidence / "result.json").read_text())
        self.assertEqual(result["rc"], 0)
        task = [r for r in eng.store.task_rows() if r["task_id"] == row["task_id"]]
        self.assertEqual(task[0]["status"], "done")
        with self.assertRaises(ValueError):
            approvals.approve(eng, row["task_id"], "tester")

    def test_a_failed_run_is_recorded(self):
        eng = self._eng()
        row = self._request(eng)
        eng.runner.run = lambda *a, **k: {"rc": 1, "error": "timeout",
                                          "stdout": "", "stderr": "", "cmd": "x"}
        failed = approvals.approve(eng, row["task_id"], "tester")
        self.assertEqual(failed["status"], "failed")
        self.assertIn("timeout", failed["error"])

    def test_reject_and_scope_change_are_refused(self):
        eng = self._eng()
        row = self._request(eng)
        rejected = approvals.reject(eng, row["task_id"], "tester")
        self.assertEqual(rejected["status"], "rejected")
        with self.assertRaises(ValueError):
            approvals.approve(eng, row["task_id"], "tester")
        row2 = self._request(eng)
        eng.scope.in_domains = ["other.example.com"]
        with self.assertRaises(ValueError):
            approvals.approve(eng, row2["task_id"], "tester")
        self.assertEqual(eng.store.approval(row2["task_id"])["status"], "failed")


if __name__ == "__main__":
    unittest.main()
