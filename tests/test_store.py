"""Store tests. Run: python3 tests/test_store.py"""
import sys
import tempfile
import threading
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


class TestSharedByThreads(unittest.TestCase):
    def test_tools_finishing_at_the_same_time_can_all_add(self):
        # the passive stage runs its tools in threads and ingests from each of them
        with tempfile.TemporaryDirectory() as d:
            store = Store(Path(d) / "assets.db")

            def add_many(worker):
                for i in range(50):
                    store.add("subdomain", f"h{worker}-{i}.target.com", f"tool{worker}")
                    store.values("subdomain")
                    store.counts()

            threads = [threading.Thread(target=add_many, args=(w,)) for w in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(store.values("subdomain")), 200)
            self.assertEqual(store.counts(), {"subdomain": 200})
            self.assertEqual(len(store.rows("subdomain")), 200)
            store.close()


class TestRewrite(unittest.TestCase):
    """A classification that changed between versions: the row stays, under its new
    heading. Run: python3 tests/test_store.py"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "assets.db")
        self.addCleanup(self.store.close)

    def test_a_row_moves_with_its_provenance_and_the_day_it_was_first_seen(self):
        self.store.add("vuln", "A @ target.com", "nuclei", {"severity": "info"})
        before = self.store.rows("vuln")[0]["first_seen"]
        self.assertEqual(self.store.rewrite("vuln", "nuclei", lambda v, d: ("info", v)), 1)
        row, = self.store.rows("info")
        self.assertEqual((row["value"], row["tools"], row["data"], row["first_seen"]),
                         ("A @ target.com", ["nuclei"], {"severity": "info"}, before))
        self.assertEqual(self.store.values("vuln"), [])

    def test_onto_a_row_that_exists_it_leaves_only_its_provenance(self):
        self.store.add("info", "A @ http://target.com", "nuclei")
        self.store.add("vuln", "A @ target.com", "nuclei", {"severity": "info"})
        self.assertEqual(self.store.rewrite("vuln", "nuclei",
                                            lambda v, d: ("info", "A @ http://target.com")), 1)
        self.assertEqual(self.store.counts(), {"info": 1})
        self.assertEqual(self.store.rows("info")[0]["tools"], ["nuclei"])

    def test_a_dropped_row_takes_its_provenance_with_it(self):
        self.store.add("vuln", "A @ target.com", "nuclei", {})
        self.store.add("vuln", "B @ target.com", "dalfox", {})
        self.assertEqual(self.store.rewrite("vuln", "nuclei", lambda v, d: "drop"), 1)
        self.assertEqual(self.store.values("vuln"), ["B @ target.com"])
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) FROM provenance WHERE asset_id NOT IN (SELECT id FROM assets)").fetchone()[0], 0)

    def test_other_tools_rows_and_what_decide_leaves_alone_are_not_touched(self):
        seen = []
        self.store.add("vuln", "A @ target.com", "dalfox", {})
        self.store.add("vuln", "B @ target.com", "nuclei", {})
        self.assertEqual(self.store.rewrite(
            "vuln", "nuclei", lambda v, d: seen.append(v) or ("vuln", v)), 0)
        self.assertEqual(self.store.rewrite("vuln", "nuclei", lambda v, d: None), 0)
        self.assertEqual((seen, self.store.counts()), (["B @ target.com"], {"vuln": 2}))


if __name__ == "__main__":
    unittest.main()
