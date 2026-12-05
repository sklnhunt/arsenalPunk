"""Report tests. Run: python3 tests/test_report.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import report


class _Store:
    def __init__(self, urls=(), rows=(), meta=None):
        self._urls = list(urls)
        self._rows = list(rows)
        self._meta = meta or {}

    def values(self, kind):
        return list(self._urls) if kind == "url" else []

    def rows(self, kind):
        return [r for r in self._rows if r["kind"] == kind]

    def counts(self):
        return {"url": len(self._urls)}

    def get_meta(self, key):
        return self._meta.get(key)


def _eng(urls=(), rows=(), meta=None):
    return type("Eng", (), {"name": "t", "profile_name": "standard",
                            "store": _Store(urls, rows, meta)})()


class TestCandidatesInReport(unittest.TestCase):
    def test_header_states_the_profile_the_stages_ran_with(self):
        # real case: every stage ran with `quick`, but `arsenal report` on its own
        # defaults to standard and the header said "profile: standard"
        md = report.build_markdown(_eng(meta={"profile": "quick"}))
        self.assertIn("profile: quick", md)
        self.assertNotIn("profile: standard", md)

    def test_header_falls_back_when_nothing_ran_yet(self):
        self.assertIn("profile: standard", report.build_markdown(_eng()))

    def test_endpoints_are_listed_not_only_named(self):
        md = report.build_markdown(_eng(["http://target.com/showthread.asp?id=1",
                                         "http://target.com/Templatize.asp?item=html/about.html"]))
        self.assertIn("- `http://target.com/showthread.asp?id=1`", md)
        self.assertIn("- `http://target.com/Templatize.asp?item=html/about.html`", md)
        self.assertIn("### lfi: 1 pattern(s)", md)

    def test_long_lists_are_capped_and_point_to_the_file(self):
        # `zz` matches no hint bucket, so every URL is listed once, under params only
        md = report.build_markdown(_eng([f"http://target.com/p{i}?zz=1" for i in range(60)]))
        self.assertEqual(md.count("\n- `http://target.com/"), 40)
        self.assertIn("… 20 more in `candidates/params.txt`", md)

    def test_xss_findings_are_shown_as_a_table(self):
        rows = [{"kind": "xss", "value": "http://target.com/a?q=%3Csvg%20onload%3D1%3E", "tools": ["dalfox"],
                 "first_seen": 0, "data": {"severity": "high", "param": "q", "evidence": "DOM verification ok"}}]
        md = report.build_markdown(_eng(rows=rows))
        self.assertIn("## XSS findings (dalfox)", md)
        self.assertIn("| high | q | DOM verification ok | http://target.com/a?q=%3Csvg%20onload%3D1%3E |", md)

    def test_what_the_fuzzers_found_is_reported_even_when_no_hint_claims_it(self):
        # real case: on Juice Shop /ftp (an open directory listing) and /metrics were
        # in the store and in no candidate list, so the report never mentioned them
        rows = [{"kind": "url", "value": u, "tools": t, "first_seen": 0, "data": {"status": s}}
                for u, t, s in [("http://target.com/ftp", ["ffuf"], 200),
                                ("http://target.com/ftp/.env", ["ffuf"], 403),
                                ("http://target.com/search?q=1", ["ffuf"], 200),        # under params above
                                ("http://target.com/rest/admin", ["jsluice-strings"], None)]]  # no fuzzer
        md = report.build_markdown(_eng(["http://target.com/search?q=1"], rows=rows))
        self.assertIn("## Found by content discovery", md)
        self.assertIn("| `http://target.com/ftp` | 200 | ffuf |", md)
        self.assertIn("| `http://target.com/ftp/.env` | 403 | ffuf |", md)
        self.assertEqual(md.count("search?q=1` | 200"), 0)
        self.assertEqual(md.count("rest/admin"), 0)


if __name__ == "__main__":
    unittest.main()
