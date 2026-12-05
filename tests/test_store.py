"""Store tests. Run: python3 tests/test_store.py"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.store import Store


class TestValues(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "assets.db")
        self.addCleanup(self.store.close)

    def test_values_of_one_kind(self):
        self.store.add("ip", "10.0.0.5", "naabu")
        self.store.add("ip", "10.0.0.9", "naabu")
        self.store.add("port", "10.0.0.5:3000", "naabu")
        self.assertEqual(self.store.values("ip"), ["10.0.0.5", "10.0.0.9"])

    def test_values_limited_to_one_tool(self):
        # an address the scope itself names is also reported later by naabu and dnsx;
        # "which addresses did the scope name" must still be answerable
        self.store.add("ip", "10.0.0.5", "scope")
        self.store.add("ip", "10.0.0.5", "naabu")
        self.store.add("ip", "10.0.0.9", "naabu")
        self.store.add("ip", "10.0.0.5", "dnsx")
        self.assertEqual(self.store.values("ip", tool="scope"), ["10.0.0.5"])
        self.assertEqual(self.store.values("ip", tool="naabu"), ["10.0.0.5", "10.0.0.9"])
        self.assertEqual(self.store.values("ip", tool="httpx"), [])


if __name__ == "__main__":
    unittest.main()
