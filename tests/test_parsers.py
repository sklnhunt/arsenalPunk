"""Parser tests against the JSON/XML shapes the installed tools actually write.
Each test names the tool version and where its sample shape came from: either the
tool's own source on this machine or real output from an arsenal run.
Run: python3 tests/test_parsers.py"""
import contextlib
import http.server
import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from arsenal import parsers
from arsenal.runner import Runner


def _parse(fn, text: str):
    """Write text to a temp file and run a parser over it."""
    with tempfile.NamedTemporaryFile("w", suffix=".out", delete=False, encoding="utf-8") as fh:
        fh.write(text)
        name = fh.name
    try:
        return list(fn(Path(name)))
    finally:
        Path(name).unlink()


class TestArjun(unittest.TestCase):
    """arjun 2.2.7, `arjun -oJ file`: {url: {headers, method, params}} (arjun/core/__main__.py)."""

    def test_params_come_from_the_inner_object(self):
        text = '{"http://target.com/search": {"headers": {"User-Agent": "x"}, "method": "GET", "params": ["q", "page"]}}'
        self.assertEqual([(k, v) for k, v, _ in _parse(parsers.arjun, text)], [
            ("param", "http://target.com/search?q"),
            ("param", "http://target.com/search?page"),
        ])
        self.assertEqual(_parse(parsers.arjun, text)[0][2]["method"], "GET")

    def test_no_findings(self):
        self.assertEqual(_parse(parsers.arjun, "{}"), [])


class TestTrufflehog(unittest.TestCase):
    """trufflehog 3.99.9 `--json` on a throwaway git repo holding a fake token."""
    TOKEN = "ghp_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8"
    # built with json.dumps so the sample cannot be silently malformed
    RESULT = json.dumps({
        "SourceMetadata": {"Data": {"Git": {
            "commit": "15cd1179", "file": "cfg.txt", "email": "t <t@example.com>",
            "repository": "https://github.com/acme/app", "line": 1}}},
        "DetectorType": 8, "DetectorName": "Github", "Verified": False,
        "Raw": TOKEN, "RawV2": "", "SecretParts": {"key": TOKEN},
    })

    def test_location_is_read_and_the_secret_is_not(self):
        rows = _parse(parsers.trufflehog, self.RESULT)
        self.assertEqual(len(rows), 1)
        kind, value, data = rows[0]
        self.assertEqual(kind, "secret")
        self.assertEqual(value, "Github in https://github.com/acme/app @ cfg.txt")
        self.assertEqual(data["source_type"], "Git")
        self.assertEqual(data["commit"], "15cd1179")
        self.assertNotIn("ghp_", value)                       # never in the store's value
        self.assertNotIn("ghp_", str(data))                   # never in its metadata

    def test_progress_lines_are_skipped(self):
        log = '{"level":"info-0","msg":"running source","source_type":"SOURCE_TYPE_GIT"}\n'
        self.assertEqual(_parse(parsers.trufflehog, log), [])


class TestProjectDiscovery(unittest.TestCase):
    """Shapes from real output of the vulnasp engagement run (tools.yaml commands)."""

    def test_dnsx(self):
        row = '{"host":"testasp.vulnweb.com","ttl":6996,"resolver":["1.0.0.1:53"],"a":["44.238.29.244"],"status_code":"NOERROR"}'
        self.assertEqual([(k, v) for k, v, _ in _parse(parsers.dnsx, row)], [
            ("resolved", "testasp.vulnweb.com"), ("ip", "44.238.29.244")])

    def test_naabu(self):
        row = '{"host":"testasp.vulnweb.com","ip":"44.238.29.244","port":80,"protocol":"tcp","tls":false}'
        self.assertEqual(_parse(parsers.naabu, row), [
            ("port", "testasp.vulnweb.com:80", {"ip": "44.238.29.244", "port": 80})])

    def test_asnmap(self):
        row = '{"timestamp":"x","input":"testasp.vulnweb.com","as_number":"AS16509","as_name":"amazon-02","as_country":"US","as_range":["44.224.0.0/11"]}'
        self.assertEqual(_parse(parsers.asnmap, row), [
            ("cidr", "44.224.0.0/11", {"asn": "AS16509", "org": "amazon-02"})])


class TestHttpx(unittest.TestCase):
    """httpx reports the bare host and host:80 as two URLs; they are one host."""

    def test_default_port_is_stripped(self):
        rows = 'http://target.com:80\nhttp://target.com\nhttps://target.com:443/x\nhttp://target.com:8080'
        urls = [v for k, v, _ in _parse(parsers.httpx, "\n".join(
            '{"url": "%s", "status_code": 200}' % u for u in rows.splitlines()))]
        self.assertEqual(urls, ["http://target.com", "http://target.com",
                                "https://target.com/x", "http://target.com:8080"])


class TestNmap(unittest.TestCase):
    XML = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="44.238.29.244" addrtype="ipv4"/>'
           '<hostnames><hostname name="testasp.vulnweb.com"/></hostnames><ports>'
           '<port protocol="tcp" portid="80"><state state="open"/>'
           '<service name="http" product="Microsoft IIS httpd" version="8.5"/></port>'
           '<port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>'
           '</ports></host></nmaprun>')

    def test_only_open_ports_with_service_details(self):
        rows = _parse(parsers.nmap, self.XML)
        self.assertEqual(len(rows), 1)
        kind, value, data = rows[0]
        self.assertEqual((kind, value), ("service", "44.238.29.244:80"))
        self.assertEqual(data["product"], "Microsoft IIS httpd")
        self.assertEqual(data["host"], "testasp.vulnweb.com")

    def test_partial_file(self):
        self.assertEqual(_parse(parsers.nmap, "<?xml version=\"1.0\"?><nmaprun><host"), [])


class TestContentDiscovery(unittest.TestCase):
    """ffuf `-of json` and feroxbuster `--json`. These two shapes come from the tools'
    documented output formats and had NOT yet been compared with a real run when the
    parsers were written (the discover stage had not run). Re-check them against
    recon/ffuf_*.json and feroxbuster_*.json from the first real discover run."""

    def test_ffuf(self):
        text = ('{"url": "http://target.com/FUZZ", "results": ['
                '{"input": {"FUZZ": "admin"}, "url": "http://target.com/admin", "status": 200, "length": 1234},'
                '{"input": {"FUZZ": "login"}, "url": "http://target.com/login", "status": 302, "length": 0}]}')
        self.assertEqual([(k, v) for k, v, _ in _parse(parsers.ffuf, text)], [
            ("url", "http://target.com/admin"), ("url", "http://target.com/login")])

    def test_ffuf_no_hits(self):
        self.assertEqual(_parse(parsers.ffuf, '{"url": "http://target.com/FUZZ", "results": []}'), [])

    def test_feroxbuster(self):
        text = ('{"type":"stat","requests":10,"expected":100}\n'
                '{"type":"result","url":"http://target.com/admin","path":"/admin","status":200,"size":1234}\n'
                '{"type":"log","message":"done"}\n')
        self.assertEqual([(k, v) for k, v, _ in _parse(parsers.feroxbuster, text)],
                         [("url", "http://target.com/admin")])


class TestDalfox(unittest.TestCase):
    """dalfox v3.3.0 `scan -f jsonl`. Shape from a real run against a reflective test page."""

    @staticmethod
    def _lines(findings=1):
        meta = {"meta": {"dalfox_version": "3.3.0", "failed_requests": 0, "findings_count": findings,
                         "incomplete": False, "scan_duration_ms": 1169,
                         "target_summary": [{"findings_count": findings, "method": "GET",
                                             "status": "findings" if findings else "clean",
                                             "target": "http://127.0.0.1:1/search?q=hello"}],
                         "targets": ["targets.txt"], "targets_deduplicated": 0, "total_requests": 33}}
        out = json.dumps(meta)
        if findings:
            finding = {"confidence": "high", "confidence_reason": "payload reached an executable position",
                       "cwe": "CWE-79",
                       "data": "http://127.0.0.1:1/search?q=%3Csvg%20onload%3Dalert%281%29%20class%3Ddlx9ee5a5d7%3E",
                       "detection_method": "reflection",
                       "evidence": "DOM verification successful for param q (DOM marker)",
                       "inject_type": "inHTML", "location": "Query", "message_id": 606, "method": "GET",
                       "param": "q", "payload": "<svg onload=alert(1) class=dlx9ee5a5d7>", "severity": "High",
                       "type": "V", "type_description": "Vulnerable - dalfox asserts this input is exploitable"}
            out += "\n" + json.dumps(finding)
        return out + "\n"

    def test_meta_line_is_not_a_finding(self):
        # the old parser stored the summary line itself as an "XSS" on every run
        self.assertEqual(len(_parse(parsers.dalfox, self._lines())), 1)

    def test_finding_fields(self):
        kind, value, data = _parse(parsers.dalfox, self._lines())[0]
        self.assertEqual(kind, "xss")
        self.assertTrue(value.startswith("http://127.0.0.1:1/search?q="))
        self.assertEqual((data["type"], data["severity"], data["param"], data["cwe"]),
                         ("V", "high", "q", "CWE-79"))

    def test_clean_scan(self):
        self.assertEqual(_parse(parsers.dalfox, self._lines(findings=0)), [])


@contextlib.contextmanager
def _local_server(handler):
    """A throwaway web server on 127.0.0.1 only, for running real tool commands."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    srv.request_queue_size = 128
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body: bytes, content_type: str):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _run_template(name: str, subs: dict, workdir: Path):
    """Run a tool's real command from tools.yaml through the arsenal Runner."""
    spec = yaml.safe_load((ROOT / "config" / "tools.yaml").read_text())[name]
    return spec, Runner(workdir).run(name, spec["commands"][0], subs)


class TestToolTemplates(unittest.TestCase):
    """The commands in tools.yaml, run for real through the arsenal Runner against
    throwaway local web servers. Both were wrong for the installed tool versions and
    reported success with zero results on every run."""

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_resolves_relative_paths_against_their_file(self):
        class Handler(_Quiet):
            def do_GET(self):
                self._send(b'fetch("/api/v2/items?limit=10"); var x = "https://cdn.other.com/app.min.js";',
                           "application/javascript")

        with _local_server(Handler) as base, tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "js.txt").write_text(f"{base}/app/a.js\n")
            spec, res = _run_template("jsluice", {"infile": str(d / "js.txt"), "outfile": str(d / "out.json")}, d)
            self.assertEqual(res["rc"], 0, res)
            rows = parsers.parse("jsluice", d / "out.json")
        # a bare "/api/v2/items" has no host: the scope guard would have dropped it
        self.assertEqual(sorted(v for _, v, _ in rows),
                         [f"{base}/api/v2/items?limit=10", "https://cdn.other.com/app.min.js"])

    @unittest.skipUnless(shutil.which("dalfox"), "dalfox not installed")
    def test_dalfox_reports_a_reflected_xss_and_its_exit_code_is_accepted(self):
        class Reflect(_Quiet):
            def do_GET(self):
                raw = self.path.split("q=", 1)[1].split("&", 1)[0] if "q=" in self.path else ""
                # a real application decodes its input; dalfox sends encoded payloads
                self._send(f"<html><body>results for: {unquote_plus(raw)}</body></html>".encode(), "text/html")

        with _local_server(Reflect) as base, tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "targets.txt").write_text(f"{base}/search?q=hello\n")
            spec, res = _run_template("dalfox", {"infile": str(d / "targets.txt"),
                                                 "outfile": str(d / "out.jsonl"), "rate": "100"}, d)
            self.assertIn(res["rc"], spec["ok_exit_codes"], res)      # 1 = found something
            rows = parsers.parse("dalfox", d / "out.jsonl")
        self.assertEqual([(x["type"], x["param"]) for _, _, x in rows][:1], [("V", "q")])


if __name__ == "__main__":
    unittest.main()
