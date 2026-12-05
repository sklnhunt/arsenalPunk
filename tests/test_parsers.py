"""Parser tests against the JSON/XML shapes the installed tools actually write.
Each test names the tool version and where its sample shape came from: either the
tool's own source on this machine or real output from an arsenal run.
Run: python3 tests/test_parsers.py"""
import contextlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import unquote_plus, urlparse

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
        (kind, value, data), = _parse(parsers.arjun, text)
        self.assertEqual((kind, value), ("param", "http://target.com/search?q=&page="))
        self.assertEqual((data["method"], data["params"]), ("GET", ["q", "page"]))

    def test_a_url_that_already_carries_parameters(self):
        # real case: arjun on http://…/rest/user/change-password?current= found "new".
        # Stored as url?param that read as current=new: a found name as an existing value
        text = ('{"http://target.com/change-password?current=": {"method": "GET", "params": ["new"]},'
                ' "http://target.com/Challenges/?key=x": {"method": "GET", "params": ["q", "key", "id"]}}')
        self.assertEqual([v for _, v, _ in _parse(parsers.arjun, text)], [
            "http://target.com/change-password?current=&new=",
            "http://target.com/Challenges/?key=&q=&id="])       # the original first, once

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


class TestNuclei(unittest.TestCase):
    """nuclei v3.11.1 `-j`. Fields from a real finding line (IIS short-name template)."""

    @staticmethod
    def _line(matched):
        return json.dumps({
            "template": "http/technologies/iis/iis-shortname-detect.yaml",
            "template-id": "iis-shortname-detect", "type": "http",
            "host": "testasp.vulnweb.com", "matched-at": matched, "ip": "44.238.29.244", "port": "80",
            "scheme": "http", "url": "http://testasp.vulnweb.com/*~1*/a.aspx", "matcher-status": True,
            "info": {"name": "IIS - Short Name Detect", "author": ["x"], "tags": ["iis", "shortname"],
                     "severity": "info", "description": "..."},
        })

    def test_real_finding_line(self):
        kind, value, data = _parse(parsers.nuclei, self._line("http://testasp.vulnweb.com/*~1*/a.aspx"))[0]
        self.assertEqual(kind, "vuln")
        self.assertEqual(value, "IIS - Short Name Detect @ testasp.vulnweb.com")
        self.assertEqual((data["severity"], data["template"]), ("info", "iis-shortname-detect"))
        self.assertEqual(data["matched"], "http://testasp.vulnweb.com/*~1*/a.aspx")

    def test_random_probe_paths_do_not_create_new_rows(self):
        # this template matches on /<random>*~1*/a.aspx: the same finding on every run
        text = "\n".join(self._line(f"http://testasp.vulnweb.com/{r}*~1*/a.aspx")
                         for r in ("qewxqvyj", "zz8x", "1ab"))
        self.assertEqual({v for _, v, _ in _parse(parsers.nuclei, text)},
                         {"IIS - Short Name Detect @ testasp.vulnweb.com"})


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

    def test_a_port_table_name_is_not_a_detection(self):
        # real case: nmap on Juice Shop's port 3000 matched no fingerprint and named
        # the service "ppp" — the registered name of port 3000, not a finding
        xml = self.XML.replace('<service name="http" product="Microsoft IIS httpd" version="8.5"/>',
                               '<service name="ppp" method="table" conf="3"/>')
        data = _parse(parsers.nmap, xml)[0][2]
        self.assertIsNone(data["service"])
        self.assertEqual(data["method"], "table")

    def test_a_fingerprinted_service_keeps_its_name(self):
        xml = self.XML.replace('<service name="http" product', '<service name="http" method="probed" conf="10" product')
        (kind, value, data), = _parse(parsers.nmap, xml)
        self.assertEqual((data["service"], data["method"], data["product"]),
                         ("http", "probed", "Microsoft IIS httpd"))

    def test_partial_file(self):
        self.assertEqual(_parse(parsers.nmap, "<?xml version=\"1.0\"?><nmaprun><host"), [])


class TestJsluiceStrings(unittest.TestCase):
    """jsluice query -f: the strings of a JS file, each with the file it came from.
    The values are as the tool prints them, taken from the Juice Shop bundles."""

    FILE = "http://172.24.77.67:3000/main.js"
    ORIGIN = "http://172.24.77.67:3000"

    def _rows(self, *values):
        text = "\n".join(json.dumps({"filename": self.FILE, "matches": v}) for v in values)
        return _parse(parsers.jsluice_strings, text)

    def test_api_paths_become_urls_of_their_file(self):
        rows = self._rows('"/api/Users"', "`/rest/admin`", "`/api/Users`",
                          "`/rest/image-captcha/`", "`/api/Challenges/?key=nftMintChallenge`")
        self.assertEqual([v for _, v, _ in rows], [
            self.ORIGIN + p for p in ("/api/Users", "/rest/admin", "/rest/image-captcha/",
                                      "/api/Challenges/?key=nftMintChallenge")])     # the repeat: one URL
        self.assertEqual((rows[0][0], rows[0][2]), ("url", {"from": "js", "file": self.FILE}))

    def test_expressions_in_a_template_string(self):
        for value, endpoint in [("`${this.hostServer}/rest/2fa/setup`", "/rest/2fa/setup"),
                                ("`${this.hostServer}/rest/products/search?q=${t}`",
                                 "/rest/products/search?q="),
                                # a gap where the id goes, and a generated file: neither is an endpoint
                                ("`${this.hostServer}/rest/basket/${t}/checkout`", None),
                                ("`${this.hostServer}/ftp/order_${t}.pdf`", None)]:
            self.assertEqual([v for _, v, _ in self._rows(value)],
                             [self.ORIGIN + endpoint] if endpoint else [], value)

    def test_front_end_routes_and_junk_are_not_endpoints(self):
        for value in ('"/login"', "`/about`", "`/profile`",                   # single-segment routes
                      '"/10"', '"/20 "', '"/."', '"/"', '"/>"', '"/(${x})"',  # junk from the same bundle
                      '"/api/../x"', '"//ipinfo.io"', '"/api Users"',        # dot segments / another host
                      '"api/Users"', '"/assets/public/favicon_js.ico"'):     # relative / a static file
            self.assertEqual(self._rows(value), [], value)

    def test_a_nested_front_end_route_is_kept(self):
        # "/address/edit/" has two segments like an API path: the rule cannot tell
        # them apart, and a real path of the app costs one request
        self.assertEqual([v for _, v, _ in self._rows("`/address/edit/`")], [self.ORIGIN + "/address/edit/"])

    def test_a_local_file_name_has_no_host_to_check(self):
        text = json.dumps({"filename": "main.js", "matches": '"/api/Users"'})
        self.assertEqual(_parse(parsers.jsluice_strings, text), [])


class TestContentDiscovery(unittest.TestCase):
    """ffuf `-of json` and feroxbuster `--json`. Shapes and noise samples taken from
    the real discover run on the vulnasp engagement (recon/ffuf_*.json,
    feroxbuster_*.json). The first feroxbuster parser expected type "result" and read
    none of the 3,295 lines the tool had written; the tool uses type "response"."""

    # (url, status): real hits first, then noise really seen on the test target
    HITS = [("http://target.com/Login.asp", 200), ("http://target.com/images", 301),
            ("http://target.com/trace.axd", 403), ("http://target.com/private", 401),
            ("http://target.com/RandomWord", 404),             # error page echoing the path
            ("http://target.com/hsqldb%0a", 400),              # malformed wordlist entry
            ("http://target.com/?q=node/add/", 500),           # query-string entry on a broken root
            ("http://target.com/trace.axd?id=1", 403),         # same path again, query dropped
            ("http://target.com/.%2e/.%2e/var/www/html/index.html", 403),   # traversal payload
            ("http://target.com/../../data/config/microsrv.cfg", 403)]
    EXPECTED = ["http://target.com/Login.asp", "http://target.com/images",
                "http://target.com/trace.axd", "http://target.com/private"]

    @staticmethod
    def _ffuf(*pairs):
        return json.dumps({"commandline": {}, "config": {}, "time": "x", "results": [
            {"input": {"FUZZ": "x"}, "url": u, "status": s, "length": 10, "words": 1, "lines": 1}
            for u, s in pairs]})

    @staticmethod
    def _ferox(*pairs):
        lines = [{"type": "configuration", "target_url": "http://target.com/"}]
        lines += [{"type": "response", "url": u, "original_url": u, "path": urlparse(u).path,
                   "wildcard": False, "status": s, "method": "GET", "content_length": 10,
                   "line_count": 1, "word_count": 1, "headers": {}} for u, s in pairs]
        return "\n".join(json.dumps(o) for o in lines) + "\n"

    def test_ffuf_real_shape(self):
        rows = _parse(parsers.ffuf, self._ffuf(*self.HITS))
        self.assertEqual([v for _, v, _ in rows], self.EXPECTED)
        self.assertEqual([d["status"] for _, _, d in rows], [200, 301, 403, 401])

    def test_feroxbuster_real_shape(self):
        rows = _parse(parsers.feroxbuster, self._ferox(*self.HITS))
        self.assertEqual([v for _, v, _ in rows], self.EXPECTED)

    def test_ffuf_no_hits(self):
        self.assertEqual(_parse(parsers.ffuf, '{"url": "http://target.com/FUZZ", "results": []}'), [])

    def test_a_success_with_no_body_is_not_an_endpoint(self):
        # real case: on Juice Shop ffuf reported 33 status-200 hits with no body, spread
        # over the run — answers cut off under load; every path answers like any other
        text = json.dumps({"results": [
            {"url": "http://target.com/exoops", "status": 200, "length": 0, "words": 1, "lines": 1},
            {"url": "http://target.com/ftp", "status": 200, "length": 11318, "words": 1579, "lines": 358},
            {"url": "http://target.com/ftp/.env", "status": 403, "length": 0, "words": 1, "lines": 1},
            {"url": "http://target.com/assets", "status": 301, "length": 0, "words": 1, "lines": 1}]})
        self.assertEqual([v for _, v, _ in _parse(parsers.ffuf, text)],
                         ["http://target.com/ftp", "http://target.com/ftp/.env", "http://target.com/assets"])
        # feroxbuster names the field content_length
        ferox = self._ferox(("http://target.com/exoops", 200)).replace('"content_length": 10', '"content_length": 0')
        self.assertEqual(_parse(parsers.feroxbuster, ferox), [])

    def test_feroxbuster_wildcard_lines_are_skipped(self):
        line = json.dumps({"type": "response", "url": "http://target.com/anything", "status": 200,
                           "wildcard": True, "content_length": 1, "word_count": 1, "line_count": 1})
        self.assertEqual(_parse(parsers.feroxbuster, line), [])

    def test_feroxbuster_partial_output_after_a_timeout(self):
        # a killed run leaves whole lines plus a broken one behind; the whole lines are read
        rows = _parse(parsers.feroxbuster, self._ferox(*self.HITS)[:-40])
        self.assertEqual(sorted({v for _, v, _ in rows}), sorted(self.EXPECTED))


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

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_strings_find_the_bare_api_paths(self):
        # neither of the first two is reported by `jsluice urls`: no host, no
        # extension, no parameter
        class Handler(_Quiet):
            def do_GET(self):
                self._send(b'host=this.hostServer+`/api/Users`; this.http.get("/rest/admin"); go("/login")',
                           "application/javascript")

        with _local_server(Handler) as base, tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "js.txt").write_text(f"{base}/app/main.js\n")
            spec, res = _run_template("jsluice-strings",
                                      {"infile": str(d / "js.txt"), "outfile": str(d / "out.json")}, d)
            self.assertEqual(res["rc"], 0, res)
            rows = parsers.parse("jsluice-strings", d / "out.json")
        self.assertEqual(sorted(v for _, v, _ in rows), [f"{base}/api/Users", f"{base}/rest/admin"])

    @unittest.skipUnless(shutil.which("xnLinkFinder"), "xnLinkFinder not installed")
    def test_xnlinkfinder_reads_its_list_without_a_terminal_and_names_both_outputs(self):
        # given `-i` and no terminal on stdin it read an empty stdin, wrote nothing
        # and exited 0; its parameters file defaulted to parameters.txt in the cwd
        class Handler(_Quiet):
            def do_GET(self):
                self._send(b'var a = "/api/v2/items?limit=10";', "application/javascript")

        with _local_server(Handler) as base, tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "js.txt").write_text(f"{base}/main.js\n")
            cwd = Path.cwd()
            os.chdir(d)
            try:
                subs = {"infile": str(d / "js.txt"), "outfile": str(d / "out.txt"),
                        "params": str(d / "params.txt"), "domain": "127.0.0.1"}
                spec, res = _run_template("xnLinkFinder", subs, d)
            finally:
                os.chdir(cwd)
            self.assertEqual(res["rc"], 0, res)
            self.assertEqual((d / "out.txt").read_text().split(), ["/api/v2/items?limit=10"])
            self.assertTrue((d / "params.txt").exists())
            self.assertFalse((d / "parameters.txt").exists())


if __name__ == "__main__":
    unittest.main()
