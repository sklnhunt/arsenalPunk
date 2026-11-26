"""Scope guard tests — run: python3 tests/test_scope.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.scope import Scope


class TestDomainScope(unittest.TestCase):
    def setUp(self):
        self.s = Scope({"domain": "target.com"})

    def test_domain_and_wildcard(self):
        self.assertTrue(self.s.allows("target.com"))
        self.assertTrue(self.s.allows("app.target.com"))
        self.assertTrue(self.s.allows("http://target.com/login"))
        self.assertTrue(self.s.allows("target.com:8080"))
        self.assertFalse(self.s.allows("evil-target.com"))
        self.assertFalse(self.s.allows("target.com.evil.net"))

    def test_bare_ip_is_out_of_scope_by_default(self):
        # v1.2 fix: harvested IP-literal URLs must NOT pass scope
        self.assertFalse(self.s.allows("http://192.0.2.1/admin"))
        self.assertFalse(self.s.allows("192.0.2.1"))

    def test_registered_ip_passes(self):
        self.s.register_ip("192.0.2.1")
        self.assertTrue(self.s.allows("http://192.0.2.1/admin"))
        self.assertTrue(self.s.allows("192.0.2.1:8080"))
        self.assertFalse(self.s.allows("192.0.2.2"))

    def test_exclusions_win(self):
        s = Scope({"domain": "target.com",
                   "out_of_scope": {"domains": ["status.target.com"]}})
        self.assertTrue(s.allows("api.target.com"))
        self.assertFalse(s.allows("status.target.com"))


class TestCidrScope(unittest.TestCase):
    def test_cidr_membership(self):
        s = Scope({"domain": "target.com",
                   "in_scope": {"domains": ["target.com"], "cidrs": ["10.0.0.0/8"]}})
        self.assertTrue(s.allows("10.1.2.3"))
        self.assertFalse(s.allows("192.0.2.1"))

    def test_out_cidr_wins(self):
        s = Scope({"domain": "target.com",
                   "in_scope": {"domains": ["target.com"], "cidrs": ["10.0.0.0/8"]},
                   "out_of_scope": {"cidrs": ["10.66.0.0/16"]}})
        self.assertTrue(s.allows("10.2.3.4"))
        self.assertFalse(s.allows("10.66.1.1"))

    def test_filter_split(self):
        s = Scope({"domain": "target.com"})
        keep, drop = s.filter(["target.com", "evil.com", "a.target.com", "target.com"])
        self.assertEqual(keep, ["target.com", "a.target.com"])
        self.assertEqual(drop, ["evil.com"])


if __name__ == "__main__":
    unittest.main()
