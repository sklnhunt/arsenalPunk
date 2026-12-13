"""Integration tests: Excel tracker sync, the Burp feed. Run: python3 tests/test_integrations.py"""
import contextlib
import http.server
import io
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import integrations

# The feed checks the scope before it sends a URL (13 Dec); everything these tests
# store stands for an address in scope.
_EVERYTHING = type("Scope", (), {"allows": staticmethod(lambda value: True),
                                 "in_scope": staticmethod(lambda values: list(dict.fromkeys(values)))})()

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
    path holding 'gone', 502 (its own failure: the host is unreachable) for 'down',
    and closes the connection without a word for 'mumble'."""
    seen = []

    def do_GET(self):
        type(self).seen.append((self.requestline, self.headers.get("User-Agent")))
        if "mumble" in self.path:
            self.close_connection = True
            return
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

    def _feed(self, proxy=None, gateway="172.24.64.1", **kinds):
        """The routing table of the machine the tests run on is not what is under
        test: where the Windows host is, is given."""
        with mock.patch.object(integrations, "default_gateway", return_value=gateway):
            integrations.burp_feed(type("Eng", (), {"store": _Urls(**kinds), "scope": _EVERYTHING})(), self.log.append,
                                   proxy=proxy or self.proxy)

    @staticmethod
    def _closed_port() -> str:
        """A proxy address nothing listens on: refused at once."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        return f"http://127.0.0.1:{port}"

    def test_every_url_once_in_proxy_form(self):
        self._feed(live=["http://target"], url=["http://target/a?x=1", "http://target/b", "http://target/b"])
        self.assertEqual(self.log, [
            f"burp: 3 url(s) to feed through {self.proxy}", f"burp: fed 3 urls through {self.proxy} (0 failed)"])
        # the absolute URL in the request line is what tells the proxy where to go
        self.assertEqual(sorted(r for r, _ in _RecordingProxy.seen), [
            "GET http://target HTTP/1.1", "GET http://target/a?x=1 HTTP/1.1", "GET http://target/b HTTP/1.1"])
        self.assertEqual({ua for _, ua in _RecordingProxy.seen}, {"arsenal-burp-feed"})

    def test_it_says_how_many_and_how_fast(self):
        eng = type("Eng", (), {"store": _Urls(url=["http://target/a"]), "rate": 30, "scope": _EVERYTHING})()
        integrations.burp_feed(eng, self.log.append, proxy=self.proxy)
        self.assertEqual(self.log[0], f"burp: 1 url(s) to feed through {self.proxy}, no faster than 30 a second")

    def test_the_targets_404_is_fed_and_the_proxies_502_is_not(self):
        # the first version counted every non-2xx answer as a failure, though a 404
        # that came back through Burp is exactly a URL in its site map
        self._feed(url=["http://target/gone", "http://target/here", "http://target/down"])
        self.assertEqual(self.log[-1], f"burp: fed 2 urls through {self.proxy} (1 failed)")

    def test_no_proxy_variable_makes_it_bypass_burp(self):
        with mock.patch.dict(os.environ, {"no_proxy": "target", "http_proxy": "http://127.0.0.1:9"}):
            self._feed(url=["http://target/a"])
        self.assertEqual(len(_RecordingProxy.seen), 1)
        self.assertIn("fed 1 urls", self.log[-1])

    UNREACHABLE = ("burp: nothing went through: Burp's listener is not reachable at this address "
                   "(or its Intercept tab is holding the requests).")
    HINT = (" From here the Windows host is 172.24.64.1, not 127.0.0.1 (WSL's NAT mode): in Burp, Proxy > "
            "Options > Proxy listeners, bind the listener to that address instead of loopback and let it "
            "through the Windows firewall, then run this with --proxy http://172.24.64.1:{port}.")

    def test_the_windows_host_is_read_from_the_routing_table(self):
        # the lines of the machine this was written on, 11 Dec. The gateway is
        # little-endian hex; the second line is the subnet's own route, not a default.
        route = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                 "eth0\t00000000\t014018AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                 "eth0\t004018AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n")
        with mock.patch.object(integrations.Path, "read_text", return_value=route):
            self.assertEqual(integrations.default_gateway(), "172.24.64.1")
        with mock.patch.object(integrations.Path, "read_text", return_value="\n".join(route.splitlines()[:1])):
            self.assertIsNone(integrations.default_gateway())

    def test_no_answer_three_times_running_stops_the_feed(self):
        # 11 Dec: a listener the Windows firewall dropped cost 8 s per URL — 20
        # minutes for one engagement — before a word was said
        dead = self._closed_port()
        self._feed(proxy=dead, gateway=None, url=[f"http://target/{i}" for i in range(50)])
        self.assertEqual(self.log, [
            f"burp: 50 url(s) to feed through {dead}",
            "burp: stopped after 3 of 50: three in a row got no answer", self.UNREACHABLE])

    def test_a_few_requests_without_an_answer_do_not_stop_it(self):
        # two different ones: the feed sends every URL once
        self._feed(url=["http://target/a", "http://target/mumble/1", "http://target/b", "http://target/mumble/2",
                        "http://target/c", "http://target/d"])
        self.assertEqual(self.log[-1], f"burp: fed 4 urls through {self.proxy} (2 failed)")

    def test_nothing_getting_through_names_the_windows_host_and_the_port_to_use(self):
        # the port is the one this run was told, not one written into the message
        dead = self._closed_port()
        self._feed(proxy=dead, url=["http://target/a", "http://target/b"])
        self.assertEqual(self.log[1:], [f"burp: fed 0 urls through {dead} (2 failed)",
                                         self.UNREACHABLE + self.HINT.format(port=dead.rsplit(":", 1)[1])])

    def test_without_a_default_route_no_address_is_named(self):
        dead = self._closed_port()
        self._feed(proxy=dead, gateway=None, url=["http://target/a", "http://target/b"])
        self.assertEqual(self.log[1:], [f"burp: fed 0 urls through {dead} (2 failed)", self.UNREACHABLE])

    def test_list_prints_the_urls_and_sends_nothing(self):
        # to review them, or to replay them from where Burp's listener is reachable
        with contextlib.redirect_stdout(io.StringIO()) as out:
            integrations.burp_feed(
                type("Eng", (), {"store": _Urls(live=["http://target"], url=["http://target/a?x=1", "http://target/app.js"]),
                                 "scope": _EVERYTHING})(),
                self.log.append, proxy=self.proxy, list_only=True)
        self.assertEqual(out.getvalue().splitlines(), ["http://target", "http://target/a?x=1"])
        self.assertEqual((_RecordingProxy.seen, self.log), ([], []))

    def test_nothing_to_feed(self):
        self._feed()
        self.assertEqual(self.log, ["burp: no urls to feed (run recon first)"])

    def test_only_what_is_an_endpoint_of_the_application_is_fed(self):
        # real shapes from the archives: other people's scan payloads and leftovers,
        # a transport handshake, static files
        self._feed(live=["http://target"], url=[
            "http://target/a?x=1",
            "http://target/t/fit.txt?\x00.com/chart?cht=qr",       # a control character
            "http://target/search?q=<script>alert(1)</script>",    # a payload
            "http://target/socket.io/?EIO=4&transport=polling",    # a new URL per poll
            "http://target/app.js", "http://target/style.css",     # static files
            "http://target/Login.asp[/url]"])                      # a link someone else's tool mangled
        self.assertEqual(sorted(r for r, _ in _RecordingProxy.seen), [
            "GET http://target HTTP/1.1", "GET http://target/a?x=1 HTTP/1.1",
            # from the candidate lists: the pattern of the payload URL, rebuilt with empty values
            "GET http://target/search?q= HTTP/1.1"])
        self.assertEqual(self.log[0], "burp: leaving out 6 stored url(s) that are not endpoints of "
                                      "the application (archive junk, payloads, static files, transport handshakes)")
        self.assertIn("fed 3 urls", self.log[-1])

    def test_a_percent_encoded_path_is_an_endpoint(self):
        self._feed(url=["http://target/wiki/Foo%20Bar"])
        self.assertEqual([r for r, _ in _RecordingProxy.seen], ["GET http://target/wiki/Foo%20Bar HTTP/1.1"])

    def test_nothing_outside_the_scope_is_fed(self):
        # a host the store still holds from before the engagement was narrowed
        from arsenal.scope import Scope
        eng = type("Eng", (), {"store": _Urls(live=["http://target", "http://other.target"],
                                              url=["http://other.target/x?y=1"]),
                               "scope": Scope({"in_scope": {"domains": ["target"]}})})()
        self.assertEqual(integrations.burp_urls(eng), (["http://target"], 1))

    def test_no_faster_than_the_engagements_rate(self):
        started = time.monotonic()
        eng = type("Eng", (), {"store": _Urls(url=[f"http://target/{i}" for i in range(4)]), "rate": 200,
                               "scope": _EVERYTHING})()
        integrations.burp_feed(eng, self.log.append, proxy=self.proxy)
        elapsed = time.monotonic() - started
        self.assertEqual(len(_RecordingProxy.seen), 4)
        self.assertGreaterEqual(elapsed, 3 / 200 - 0.01)          # four requests, 5 ms apart at most


if __name__ == "__main__":
    unittest.main()
