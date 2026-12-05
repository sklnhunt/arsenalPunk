"""Pipeline helper tests. Run: python3 tests/test_pipeline.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.pipeline import _subdomain_targets
from arsenal.scope import Scope


class _Store:
    def __init__(self, found):
        self._found = found
        self.added = []

    def values(self, kind):
        return list(self._found) if kind == "subdomain" else []

    def add(self, kind, value, tool, data=None):
        self.added.append((kind, value, tool))


def _eng(scope_cfg, found):
    return type("Eng", (), {"scope": Scope(scope_cfg), "store": _Store(found)})()


class TestSubdomainTargets(unittest.TestCase):
    """Regression: on the first real run the active stage enumerated only
    www.testasp.vulnweb.com (a stale name with no A record) and never the target."""

    def test_apex_is_always_enumerated(self):
        eng = _eng({"domain": "target.com"}, ["stale.target.com"])
        self.assertEqual(_subdomain_targets(eng), ["stale.target.com", "target.com"])
        self.assertEqual(eng.store.added, [("subdomain", "target.com", "scope")])

    def test_apex_when_nothing_was_found_passively(self):
        self.assertEqual(_subdomain_targets(_eng({"domain": "target.com"}, [])), ["target.com"])

    def test_apex_found_by_passive_sources_is_not_duplicated(self):
        self.assertEqual(_subdomain_targets(_eng({"domain": "target.com"}, ["target.com"])), ["target.com"])

    def test_every_root_in_scope_is_enumerated(self):
        eng = _eng({"in_scope": {"domains": ["a.com", "*.b.com"]}}, [])
        self.assertEqual(_subdomain_targets(eng), ["a.com", "b.com"])

    def test_an_explicitly_excluded_apex_stays_out(self):
        eng = _eng({"in_scope": {"domains": ["*.target.com"]},
                    "out_of_scope": {"domains": ["target.com"]}}, [])
        self.assertEqual(_subdomain_targets(eng), [])
        self.assertEqual(eng.store.added, [])


if __name__ == "__main__":
    unittest.main()
