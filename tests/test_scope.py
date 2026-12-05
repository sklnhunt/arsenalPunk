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


class TestAddressScope(unittest.TestCase):
    """An engagement can be scoped to an address (a lab app on 172.24.77.67:3000):
    it is the target itself, in scope from the start, with no names to enumerate."""

    def test_the_address_is_in_scope_from_the_start(self):
        s = Scope({"domain": "172.24.77.67"})
        self.assertTrue(s.allows("172.24.77.67"))
        self.assertTrue(s.allows("http://172.24.77.67:3000/#/login"))

    def test_it_is_not_a_name_to_enumerate(self):
        # `arsenal init` on a domain lists it bare and under the wildcard; older
        # engagements scoped to an address were written the same way
        s = Scope({"domain": "172.24.77.67",
                   "in_scope": {"domains": ["172.24.77.67", "*.172.24.77.67"]}})
        self.assertEqual(s.in_domains, [])
        self.assertTrue(s.allows("172.24.77.67"))

    def test_other_addresses_stay_out(self):
        s = Scope({"domain": "172.24.77.67"})
        self.assertFalse(s.allows("172.24.77.68"))
        self.assertFalse(s.allows("http://172.24.77.68/admin"))

    def test_ipv6_address(self):
        s = Scope({"domain": "::1"})
        self.assertTrue(s.allows("http://[::1]:3000/"))
        self.assertFalse(s.allows("::2"))

    def test_filter_keeps_the_target_urls(self):
        s = Scope({"domain": "172.24.77.67"})
        keep, drop = s.filter(["http://172.24.77.67:3000/api", "http://172.24.77.68/"])
        self.assertEqual(keep, ["http://172.24.77.67:3000/api"])
        self.assertEqual(drop, ["http://172.24.77.68/"])


if __name__ == "__main__":
    unittest.main()
