"""Integration tests: Excel tracker sync. Run: python3 tests/test_integrations.py"""
import http.server
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import integrations

try:
    from openpyxl import Workbook, load_workbook
    from openpyxl.worksheet.datavalidation import DataValidation
except ImportError:      # pragma: no cover
    Workbook = None


def _tracker(path: Path):
    """The layout of the real tracker (WebApp_Pentest_Tracker_2026.xlsx): a
    '01 Recon' sheet with 13 columns, ID in A, Status in H, Notes in K, a Status
    dropdown, and a Dashboard counting statuses by formula."""
    wb = Workbook()
    recon = wb.active
    recon.title = "01 Recon"
    recon.append(["ID", "Test Case", "How to Test", "Tools", "WSTG Ref", "OWASP / Other Ref",
                  "Applies To", "Status", "Severity", "Finding ID", "Notes / Evidence", "Tester",
                  "Date Tested"])
    recon.append(["REC-01", "Subdomain enumeration", "", "", "", "", "", "Not Started"])
    recon.append(["REC-02", "Port scan", "", "", "", "", "", "Not Started"])
    recon.append(["REC-03", "Already tested by hand", "", "", "", "", "", "Fail", "", "", "screenshots/ports.png"])
    recon.add_data_validation(DataValidation(type="list", formula1='"Not Started,In Progress,Pass,Fail,Blocked"',
                                             allow_blank=True, sqref="H2:H300"))
    dash = wb.create_sheet("Dashboard")
    dash["A1"], dash["H1"] = "Blocked", '=COUNTIF(\'01 Recon\'!H:H,"Blocked")'
    wb.save(path)


@unittest.skipUnless(Workbook, "openpyxl not installed")
class TestSyncTracker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.tracker = self.dir / "tracker.xlsx"
        _tracker(self.tracker)
        # what `arsenal sync` passes: the engagement's asset counts and its folder
        self.eng = type("Eng", (), {"dir": self.dir / "engagement"})()
        self.log = []

    def _sync(self):
        integrations.sync_tracker(self.eng, self.tracker, self.log.append)

    def _sheet(self, path="tracker.xlsx", sheet="01 Recon"):
        return load_workbook(self.dir / path)[sheet]

    def test_not_started_rows_become_in_progress_with_the_evidence_path(self):
        self._sync()
        ws = self._sheet()
        self.assertEqual([ws.cell(row=r, column=8).value for r in (2, 3, 4)],
                         ["In Progress", "In Progress", "Fail"])        # the tester's verdict stays
        self.assertEqual(ws.cell(row=2, column=11).value,
                         f"arsenal recon: {self.eng.dir}/recon (see recon_report.md)")
        self.assertEqual(ws.cell(row=4, column=11).value, "screenshots/ports.png")
        self.assertIn("updated 2 Recon rows", self.log[-1])

    def test_a_second_sync_changes_nothing_more(self):
        self._sync()
        self._sync()
        self.assertIn("updated 0 Recon rows", self.log[-1])

    def test_the_file_as_it_was_before_the_sync_is_kept(self):
        original = self.tracker.read_bytes()
        self._sync()
        backup = self.dir / "tracker.bak.xlsx"
        self.assertEqual(backup.read_bytes(), original)
        self.assertNotEqual(self.tracker.read_bytes(), original)
        self.assertIn("tracker.bak.xlsx", self.log[-1])

    def test_dropdowns_and_formulas_survive(self):
        self._sync()
        ws = self._sheet()
        self.assertEqual([str(dv.sqref) for dv in ws.data_validations.dataValidation], ["H2:H300"])
        self.assertEqual(self._sheet(sheet="Dashboard")["H1"].value,
                         '=COUNTIF(\'01 Recon\'!H:H,"Blocked")')

    def test_a_workbook_that_cannot_be_written_says_so(self):
        os.chmod(self.tracker, 0o444)
        self.addCleanup(os.chmod, self.tracker, 0o644)
        self._sync()
        self.assertTrue(any("could not write" in line and "open in Excel" in line for line in self.log),
                        self.log)
        self.assertFalse(any("updated" in line for line in self.log), self.log)

    def test_no_recon_sheet(self):
        wb = Workbook()
        wb.active.title = "Findings"
        wb.save(self.dir / "other.xlsx")
        integrations.sync_tracker(self.eng, self.dir / "other.xlsx", self.log.append)
        self.assertEqual(self.log, ["tracker: no Recon sheet found"])

    def test_missing_file(self):
        integrations.sync_tracker(self.eng, self.dir / "nope.xlsx", self.log.append)
        self.assertEqual(self.log, ["tracker: not found at " + str(self.dir / "nope.xlsx")])


class _RecordingProxy(http.server.BaseHTTPRequestHandler):
    """Answers the way a proxy does: records each request, answers 200 — 404 for a
    path holding 'gone', and 502 (its own failure: the host is unreachable) for 'down'."""
    seen = []

    def do_GET(self):
        type(self).seen.append((self.requestline, self.headers.get("User-Agent")))
        status = 502 if "down" in self.path else 404 if "gone" in self.path else 200
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class _Urls:
    def __init__(self, **kinds):
        self._kinds = kinds

    def values(self, kind):
        return list(self._kinds.get(kind, []))


class TestBurpFeed(unittest.TestCase):
    def setUp(self):
        _RecordingProxy.seen = []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingProxy)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.proxy = f"http://127.0.0.1:{srv.server_port}"
        self.log = []

    def _feed(self, proxy=None, **kinds):
        integrations.burp_feed(type("Eng", (), {"store": _Urls(**kinds)})(), self.log.append,
                               proxy=proxy or self.proxy)

    def test_every_url_once_in_proxy_form(self):
        self._feed(live=["http://target"], url=["http://target/a?x=1", "http://target/b", "http://target/b"])
        self.assertEqual(self.log, [f"burp: fed 3 urls through {self.proxy} (0 failed)"])
        # the absolute URL in the request line is what tells the proxy where to go
        self.assertEqual(sorted(r for r, _ in _RecordingProxy.seen), [
            "GET http://target HTTP/1.1", "GET http://target/a?x=1 HTTP/1.1", "GET http://target/b HTTP/1.1"])
        self.assertEqual({ua for _, ua in _RecordingProxy.seen}, {"arsenal-burp-feed"})

    def test_the_targets_404_is_fed_and_the_proxies_502_is_not(self):
        # the first version counted every non-2xx answer as a failure, though a 404
        # that came back through Burp is exactly a URL in its site map
        self._feed(url=["http://target/gone", "http://target/here", "http://target/down"])
        self.assertEqual(self.log, [f"burp: fed 2 urls through {self.proxy} (1 failed)"])

    def test_no_proxy_variable_makes_it_bypass_burp(self):
        with mock.patch.dict(os.environ, {"no_proxy": "target", "http_proxy": "http://127.0.0.1:9"}):
            self._feed(url=["http://target/a"])
        self.assertEqual(len(_RecordingProxy.seen), 1)
        self.assertIn("fed 1 urls", self.log[0])

    def test_a_proxy_that_is_not_there(self):
        self._feed(proxy="http://127.0.0.1:1", url=["http://target/a", "http://target/b"])
        self.assertEqual(self.log[0], "burp: fed 0 urls through http://127.0.0.1:1 (2 failed)")
        self.assertIn("reachable from WSL", self.log[1])

    def test_nothing_to_feed(self):
        self._feed()
        self.assertEqual(self.log, ["burp: no urls to feed (run recon first)"])


if __name__ == "__main__":
    unittest.main()
