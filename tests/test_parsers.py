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
from arsenal.store import Store


def _parse(fn, text: str):
    """Write text to a temp file and run a parser over it."""
    with tempfile.NamedTemporaryFile("w", suffix=".out", delete=False, encoding="utf-8") as fh:
        fh.write(text)
        name = fh.name
    try:
        return list(fn(Path(name)))
    finally:
        Path(name).unlink()


def _front(tool, text: str):
    """The front page's status that a fuzzer's one-request run (tools.yaml:
    refusal_check) recorded in `text`."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        fh.write(text)
        name = fh.name
    try:
        return parsers.fuzzer_front_status(tool, Path(name))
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


def _nuclei_line(template, name, severity, tags, host, matched=None, matcher=None, **extra):
    """A nuclei v3.11.1 `-jsonl` line with the fields its findings carry."""
    line = {
        "template": template, "template-id": template.rsplit("/", 1)[-1][:-5], "type": "http",
        "host": host, "matched-at": matched or host, "ip": "44.238.29.244", "port": "80",
        "scheme": "http", "matcher-status": True,
        "info": {"name": name, "author": ["x"], "tags": tags, "severity": severity,
                 "description": "..."},
    }
    if matcher:
        line["matcher-name"] = matcher
    line.update(extra)
    return json.dumps(line)


class TestNuclei(unittest.TestCase):
    """nuclei v3.11.1 `-jsonl`. Lines from two real runs: the IIS short-name
    template on testasp.vulnweb.com, and the quick template set on Juice Shop
    (http://172.24.77.67:3000)."""

    JUICE = "http://172.24.77.67:3000"

    def test_an_info_finding_that_is_not_a_technology(self):
        kind, value, data = _parse(parsers.nuclei, _nuclei_line(
            "http/technologies/iis/iis-shortname-detect.yaml", "IIS - Short Name Detect", "info",
            ["iis", "shortname"], "testasp.vulnweb.com",
            "http://testasp.vulnweb.com/*~1*/a.aspx"))[0]
        self.assertEqual(kind, "info")
        self.assertEqual(value, "IIS - Short Name Detect @ http://testasp.vulnweb.com")
        self.assertEqual((data["severity"], data["template"]), ("info", "iis-shortname-detect"))
        self.assertEqual(data["matched"], "http://testasp.vulnweb.com/*~1*/a.aspx")

    def test_the_host_is_the_origin_of_the_url_that_matched(self):
        # real line of the run that read its targets from a file: nuclei names the
        # host without the port the application lives on
        _, value, _ = _parse(parsers.nuclei, _nuclei_line(
            "http/exposures/configs/prometheus-metrics.yaml", "Prometheus Metrics - Detect", "medium",
            ["exposure"], "172.24.77.67", self.JUICE + "/metrics", port="3000"))[0]
        self.assertEqual(value, "Prometheus Metrics - Detect @ " + self.JUICE)
        # no URL to match (a template that is not HTTP): the host as nuclei gives it
        (kind, value, _), = _parse(parsers.nuclei, _nuclei_line("network/a.yaml", "A", "low", [], "target.com"))
        self.assertEqual((kind, value), ("vuln", "A @ target.com"))

    def test_random_probe_paths_do_not_create_new_rows(self):
        # this template matches on /<random>*~1*/a.aspx: the same finding on every run
        text = "\n".join(_nuclei_line("http/technologies/iis/iis-shortname-detect.yaml",
                                      "IIS - Short Name Detect", "info", ["iis", "shortname"],
                                      "testasp.vulnweb.com", f"http://testasp.vulnweb.com/{r}*~1*/a.aspx")
                         for r in ("qewxqvyj", "zz8x", "1ab"))
        self.assertEqual({v for _, v, _ in _parse(parsers.nuclei, text)},
                         {"IIS - Short Name Detect @ http://testasp.vulnweb.com"})

    def test_a_vulnerability_keeps_its_severity(self):
        # real line: the one medium finding of the quick set on Juice Shop
        kind, value, data = _parse(parsers.nuclei, _nuclei_line(
            "http/exposures/configs/prometheus-metrics.yaml", "Prometheus Metrics - Detect", "medium",
            ["exposure", "prometheus", "hackerone", "config", "vuln"], self.JUICE,
            self.JUICE + "/metrics"))[0]
        self.assertEqual((kind, value, data["severity"]),
                         ("vuln", "Prometheus Metrics - Detect @ " + self.JUICE, "medium"))
        self.assertEqual((data["class"], data["matched"]), ("exposures", self.JUICE + "/metrics"))

    def test_each_missing_header_is_its_own_row(self):
        # real lines: eight of them with the same finding name, one per header
        headers = ["content-security-policy", "cross-origin-embedder-policy",
                   "cross-origin-opener-policy", "cross-origin-resource-policy",
                   "permissions-policy", "referrer-policy", "x-frame-options", "x-content-type-options"]
        text = "\n".join(_nuclei_line(
            "http/misconfiguration/http-missing-security-headers.yaml", "HTTP Missing Security Headers",
            "info", ["misconfig", "headers", "generic", "vuln"], self.JUICE, self.JUICE + "/", matcher=h)
            for h in headers)
        rows = _parse(parsers.nuclei, text)
        self.assertEqual(len(rows), 8)
        self.assertEqual({k for k, _, _ in rows}, {"info"})
        self.assertEqual(sorted(m for _, _, d in rows for m in d["matcher"]), sorted(headers))
        self.assertIn("HTTP Missing Security Headers (content-security-policy) @ " + self.JUICE,
                      {v for _, v, _ in rows})

    def test_a_technology_is_recon_and_names_the_product(self):
        # real lines: the templates are generic, the product is in the matcher name
        rows = _parse(parsers.nuclei, "\n".join([
            _nuclei_line("http/technologies/tech-detect.yaml", "Wappalyzer Technology Detection", "info",
                         ["tech", "discovery"], self.JUICE, self.JUICE + "/", matcher="google-font-api"),
            _nuclei_line("http/technologies/owasp-juice-shop-detect.yaml", "OWASP Juice Shop", "info",
                         ["tech", "owasp", "discovery"], self.JUICE, self.JUICE + "/")]))
        self.assertEqual([(k, v) for k, v, _ in rows], [
            ("tech", "google-font-api @ " + self.JUICE), ("tech", "OWASP Juice Shop @ " + self.JUICE)])

    def test_the_same_finding_matched_again_keeps_every_detail(self):
        template = "http/vulnerabilities/generic/x.yaml"
        text = "\n".join(_nuclei_line(template, "X", "low", ["x"], "target.com", "http://target.com/a",
                                      **{"extracted-results": ["one" if i == 0 else "two"]})
                         for i in range(2))
        (kind, value, data), = _parse(parsers.nuclei, text)
        self.assertEqual((kind, value, data["extracted"]), ("vuln", "X @ http://target.com", ["one", "two"]))

    def test_a_broken_line_is_skipped(self):
        text = _nuclei_line("http/exposures/a.yaml", "A", "info", ["exposure"], "target.com") + "\n{broken"
        self.assertEqual(len(_parse(parsers.nuclei, text)), 1)


class TestNucleiExtracted(unittest.TestCase):
    """What a finding extracts never enters the store as it is. On 13 Dec a credential
    disclosure on a production host extracted `API_key="<a key>"`, and the key stood
    in the store and in the report. The line below is that one, with a made-up key
    of the same shape."""

    HOST = "https://motocompacto.honda.com"
    KEY = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"

    def _extracted(self, *values):
        line = _nuclei_line("http/exposures/credentials-disclosure", "Credentials Disclosure Check", "unknown",
                            ["exposure", "config", "file", "credential"], self.HOST, self.HOST + "/",
                            **{"extracted-results": list(values)})
        (kind, _, data), = _parse(parsers.nuclei, line)
        return kind, data

    def test_a_key_with_its_name_keeps_the_name_and_not_the_key(self):
        kind, data = self._extracted(f'API_key="{self.KEY}"')
        self.assertEqual((kind, data["extracted"]), ("info", ["API_key=<value not stored>"]))
        self.assertNotIn(self.KEY, str(data))

    def test_a_bare_key_a_jwt_and_a_digest_are_not_stored(self):
        for bare in (self.KEY, "ghp_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", "AKIAIOSFODNN7EXAMPLE",
                     "sk_live_4eC39HqLyjWDarjtT1zdp7dc", "11111111-2222-3333-4444-555555555555",
                     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"):
            self.assertEqual(parsers._redacted(bare), "<value not stored>", bare)

    def test_a_fact_keeps_its_value(self):
        # a cookie name, a bucket, a service, a version: what the exposures and
        # technology templates extract from a page
        for fact in ("ak_bmsc", "_abck", "JSESSIONID", "my-bucket", "Amazon S3", "nginx", "1.21.6"):
            self.assertEqual(parsers._redacted(fact), fact)
        for name, value in (("server", "nginx"), ("version", "1.21.6"), ("bucket", "assets")):
            self.assertEqual(parsers._redacted(f"{name}={value}"), f"{name}={value}")

    def test_a_value_is_not_stored_when_its_name_says_credential(self):
        # whatever the value looks like
        for item in ("password=hunter2", "api_key=short", "token=abc", "client_secret=x", "session=1"):
            self.assertEqual(parsers._redacted(item), item.split("=", 1)[0] + "=<value not stored>", item)

    def test_what_an_earlier_version_stored_is_taken_out_of_the_store(self):
        with tempfile.TemporaryDirectory() as d:
            eng = type("Eng", (), {"store": Store(Path(d) / "a.db")})()
            for kind, value, data in [
                ("info", "Credentials Disclosure Check @ " + self.HOST,
                 {"severity": "unknown", "template": "credentials-disclosure", "matched": self.HOST + "/",
                  "extracted": ['API_key="' + self.KEY + '"']}),
                ("info", "Microsoft Entra ID Tenant ID - Detect @ https://login.microsoftonline.com:443",
                 {"severity": "info", "template": "azure-domain-tenant", "extracted": ["11111111-2222-3333-4444-555555555555"]}),
                ("tech", "akamai @ " + self.HOST, {"severity": "info", "template": "waf-detect", "extracted": []}),
                ("info", "kept @ " + self.HOST, {"severity": "info", "template": "x", "extracted": ["a-bucket"]}),
            ]:
                eng.store.add(kind, value, "nuclei", data)
            # a row of another tool with the same key is not touched
            eng.store.add("info", "other @ " + self.HOST, "other", {"extracted": ["raw=value-of-20-characters"]})
            self.assertEqual(parsers.redact_extracted(eng), 2)
            rows = {r["value"]: r for r in eng.store.rows("info") + eng.store.rows("tech")}
            self.assertEqual(rows["Credentials Disclosure Check @ " + self.HOST]["data"]["extracted"],
                             ["API_key=<value not stored>"])
            self.assertEqual(rows["Credentials Disclosure Check @ " + self.HOST]["tools"], ["nuclei"])
            self.assertEqual(rows["Credentials Disclosure Check @ " + self.HOST]["data"]["template"],
                             "credentials-disclosure")                       # the rest of the row stays
            self.assertEqual(rows["kept @ " + self.HOST]["data"]["extracted"], ["a-bucket"])
            self.assertEqual(rows["other @ " + self.HOST]["data"]["extracted"], ["raw=value-of-20-characters"])
            self.assertNotIn(self.KEY, str(rows))
            self.assertEqual(parsers.redact_extracted(eng), 0)                  # nothing left to do


class TestHttpx(unittest.TestCase):
    """httpx reports the bare host and host:80 as two URLs; they are one host."""

    def test_default_port_is_stripped(self):
        rows = 'http://target.com:80\nhttp://target.com\nhttps://target.com:443/x\nhttp://target.com:8080'
        parsed = _parse(parsers.httpx, "\n".join(
            '{"url": "%s", "status_code": 200}' % u for u in rows.splitlines()))
        self.assertEqual([(k, v) for k, v, _ in parsed], [
            ("live", "http://target.com"), ("live", "http://target.com"),
            ("live", "https://target.com"),                      # a live host is an origin
            ("live", "http://target.com:8080")])
        self.assertEqual([d.get("at") for _, _, d in parsed],
                         [None, None, "https://target.com/x", None])


class TestHttpxRedirects(unittest.TestCase):
    """httpx v1.13.0 without `-fr`, on a local server that redirects to itself and to
    a second one (13 Dec): `location` is what it answered with, relative or absolute.
    A redirect is reported as one, not as a live host."""

    SAME = '{"input": "http://127.0.0.1:43353/s", "url": "http://127.0.0.1:43353/s", "location": "/final", ' \
           '"status_code": 301, "scheme": "http", "port": "43353", "host": "127.0.0.1", "failed": false}'
    OTHER = ('{"input": "http://127.0.0.1:43353", "url": "http://127.0.0.1:43353", '
             '"location": "http://127.0.0.1:46675/api/root", "status_code": 302, "scheme": "http", '
             '"port": "43353", "host": "127.0.0.1", "failed": false}')
    PAGE = ('{"input": "http://127.0.0.1:46675/api/root", "url": "http://127.0.0.1:46675/api/root", '
            '"status_code": 200, "title": "page /api/root", "webserver": "nginx", "failed": false}')

    def test_a_redirect_is_reported_with_the_address_it_points_at(self):
        self.assertEqual(_parse(parsers.httpx, self.SAME + "\n" + self.OTHER), [
            ("redirect", "http://127.0.0.1:43353/s",
             {"status": 301, "location": "http://127.0.0.1:43353/final"}),
            ("redirect", "http://127.0.0.1:43353",
             {"status": 302, "location": "http://127.0.0.1:46675/api/root"})])

    def test_the_page_at_the_end_of_a_redirect_makes_its_origin_live(self):
        (kind, value, data), = _parse(parsers.httpx, self.PAGE)
        self.assertEqual(kind, "live")
        self.assertEqual(value, "http://127.0.0.1:46675")        # not …/api/root: a host, not a page
        self.assertEqual((data["at"], data["title"], data["webserver"]),
                         ("http://127.0.0.1:46675/api/root", "page /api/root", "nginx"))

    def test_no_location_no_redirect(self):
        line = '{"url": "http://target.com", "status_code": 301}'
        self.assertEqual([k for k, _, _ in _parse(parsers.httpx, line)], ["live"])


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


def _js_output(url, *lines):
    """A jsluice pass's output file as the command in tools.yaml writes it: a line
    `@@ <url>` naming the script, then that script's lines."""
    return f"@@ {url}\n" + "\n".join(lines) + "\n"


def _as_printed(value: str) -> str:
    """A string literal the way jsluice prints one on a local file: JSON, with `&`
    escaped as its Go JSON encoder writes it."""
    return json.dumps(value).replace("&", "\\u0026")


class TestJsluiceStrings(unittest.TestCase):
    """jsluice query for string and template literals, on a local file: one
    JSON-encoded value per line under the `@@ <url>` line. The values are as the
    tool prints them, taken from the Juice Shop bundles."""

    FILE = "http://172.24.77.67:3000/main.js"
    ORIGIN = "http://172.24.77.67:3000"

    def _rows(self, *values):
        return _parse(parsers.jsluice_strings, _js_output(self.FILE, *map(_as_printed, values)))

    def test_api_paths_become_urls_of_their_file(self):
        rows = self._rows("/api/Users", "`/rest/admin`", "`/api/Users`",
                          "`/rest/image-captcha/`", "`/api/Challenges/?key=nftMintChallenge`")
        self.assertEqual([v for _, v, _ in rows], [
            self.ORIGIN + p for p in ("/api/Users", "/rest/admin", "/rest/image-captcha/",
                                      "/api/Challenges/?key=nftMintChallenge")])     # the repeat: one URL
        self.assertEqual((rows[0][0], rows[0][2]), ("url", {"from": "js", "file": self.FILE}))

    def test_an_escaped_ampersand_is_decoded(self):
        # real line: "/api/Users?x=1\u0026y=2"
        self.assertEqual([v for _, v, _ in self._rows("/api/Users?x=1&y=2")],
                         [self.ORIGIN + "/api/Users?x=1&y=2"])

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
        for value in ("/login", "`/about`", "`/profile`",                 # single-segment routes
                      "/10", "/20 ", "/.", "/", "/>", "/(${x})",          # junk from the same bundle
                      "/api/../x", "//ipinfo.io", "/api Users",           # dot segments / another host
                      "api/Users", "/assets/public/favicon_js.ico"):      # relative / a static file
            self.assertEqual(self._rows(value), [], value)

    def test_a_nested_front_end_route_is_kept(self):
        # "/address/edit/" has two segments like an API path: the rule cannot tell
        # them apart, and a real path of the app costs one request
        self.assertEqual([v for _, v, _ in self._rows("`/address/edit/`")], [self.ORIGIN + "/address/edit/"])

    def test_the_lines_of_a_script_with_no_web_origin_are_skipped(self):
        self.assertEqual(_parse(parsers.jsluice_strings, _js_output("main.js", '"/api/Users"')), [])

    def test_a_line_cut_short_by_a_multiline_literal_is_skipped(self):
        text = _js_output(self.FILE, '"/api/Users"', '"`/api/', '  /multi/line`"')
        self.assertEqual([v for _, v, _ in _parse(parsers.jsluice_strings, text)],
                         [self.ORIGIN + "/api/Users"])


class TestJsluiceMethods(unittest.TestCase):
    """jsluice query for the call that carries a path, on a local file: one JSON
    object per call with the callee (`fn`) and its whole first argument (`arg`),
    under the `@@ <url>` line. The first group is written the way the Juice Shop
    bundle calls its API; the rest are real lines from a file written to show
    every call shape."""

    FILE = "http://172.24.77.67:3000/main.js"
    BASE = "http://172.24.77.67:3000"

    def _rows(self, *calls):
        return _parse(parsers.jsluice_methods, _js_output(self.FILE, *map(json.dumps, calls)))

    def test_a_path_built_by_concatenation_gets_the_verb_of_its_call(self):
        rows = self._rows({"arg": "this.hostServer + `/rest/user/login`", "fn": "this.http.post"},
                          {"arg": "this.hostServer + `/rest/user/reset-password`", "fn": "this.http.post"},
                          {"arg": "this.hostServer + `/api/Challenges/?key=nftMintChallenge`",
                           "fn": "this.http.get"},
                          {"arg": "this.hostServer + `/rest/continue-code/apply/`+e", "fn": "this.http.put"})
        self.assertEqual([(d["methods"], v) for _, v, d in rows], [
            (["POST"], self.BASE + "/rest/user/login"),
            (["POST"], self.BASE + "/rest/user/reset-password"),
            (["GET"], self.BASE + "/api/Challenges/?key=nftMintChallenge"),
            (["PUT"], self.BASE + "/rest/continue-code/apply/")])
        self.assertEqual(rows[0][0], "endpoint")
        self.assertEqual(rows[0][2]["file"], self.FILE)

    def test_one_row_per_url_with_every_method_it_is_called_with(self):
        rows = self._rows({"arg": "this.hostServer+`/rest/deluxe-membership`", "fn": "this.http.get"},
                          {"arg": "this.hostServer+`/rest/deluxe-membership`", "fn": "this.http.post"})
        self.assertEqual([(d["methods"], v) for _, v, d in rows],
                         [(["GET", "POST"], self.BASE + "/rest/deluxe-membership")])

    def test_a_template_string_and_a_plain_string_as_the_argument(self):
        rows = self._rows({"arg": "`${this.hostServer}/rest/products/search?q=${t}`", "fn": "this.http.get"},
                          {"arg": "this.hostServer + \"/api/Users/\" + id", "fn": "this.http.get"},
                          {"arg": "/api/v2/x", "fn": "$.get"})
        self.assertEqual([(d["methods"], v) for _, v, d in rows], [
            (["GET"], self.BASE + "/rest/products/search?q="),
            (["GET"], self.BASE + "/api/Users/"),
            (["GET"], self.BASE + "/api/v2/x")])

    def test_fetch_takes_its_method_from_its_options(self):
        rows = self._rows({"arg": "/api/v2/items?limit=10", "fn": "fetch"},
                          {"arg": "/api/v2/items/1", "fn": "fetch", "key": "method", "verb": "DELETE"},
                          {"arg": "/api/v2/things", "fn": "window.fetch", "key": "method", "verb": "PUT"})
        self.assertEqual([(d["methods"], v) for _, v, d in rows], [
            (["GET"], self.BASE + "/api/v2/items?limit=10"),
            (["DELETE"], self.BASE + "/api/v2/items/1"),
            (["PUT"], self.BASE + "/api/v2/things")])

    def test_only_http_verbs_count(self):
        # real lines: Angular's generic request() takes the verb as its first
        # argument, and .get is also a store
        self.assertEqual(self._rows({"arg": "PUT", "fn": "this.http.request"},
                                    {"arg": "TOKEN", "fn": "store.get"}), [])

    def test_another_host_or_a_single_segment_is_not_an_endpoint_of_this_script(self):
        self.assertEqual(self._rows(
            {"arg": "`https://www.googleapis.com/oauth2/v1/userinfo?alt=json&access_token=`+e",
             "fn": "this.http.get"},
            {"arg": "this.host+`/`", "fn": "this.http.get"},
            {"arg": "`${this.hostServer}/rest/basket/${t}/checkout`", "fn": "this.http.post"}), [])

    def test_the_lines_of_a_script_with_no_web_origin_are_skipped(self):
        self.assertEqual(_parse(parsers.jsluice_methods,
                                _js_output("main.js", json.dumps({"fn": "this.http.get", "arg": "/api/Users"}))), [])


class TestJsluiceSecrets(unittest.TestCase):
    """jsluice secrets on a local file: one JSON object per secret — kind, data
    (the secret itself), filename, severity, context — under the `@@ <url>` line.
    The line is the tool's own output on a file holding a fake AWS access key."""

    LINE = {"kind": "AWSAccessKey", "data": {"key": "AKIAIOSFODNN7EXAMPLE"},
            "filename": "/tmp/jsexp/secrets.js", "severity": "low", "context": None}

    def test_the_kind_and_the_script_are_kept_and_the_secret_is_not(self):
        (kind, value, data), = _parse(parsers.jsluice_secrets,
                                      _js_output("http://target.com/app/main.js", json.dumps(self.LINE)))
        self.assertEqual(kind, "secret")
        self.assertEqual(value, "AWSAccessKey in http://target.com/app/main.js")
        self.assertEqual((data["detector"], data["file"], data["severity"]),
                         ("AWSAccessKey", "http://target.com/app/main.js", "low"))
        self.assertNotIn("AKIA", value + str(data))

    def test_one_row_per_kind_per_script(self):
        github = dict(self.LINE, kind="githubKey", data={"key": "ghp_x"})
        rows = _parse(parsers.jsluice_secrets, _js_output(
            "http://target.com/a.js", json.dumps(self.LINE), json.dumps(github), json.dumps(self.LINE)))
        self.assertEqual(sorted(v for _, v, _ in rows),
                         ["AWSAccessKey in http://target.com/a.js", "githubKey in http://target.com/a.js"])

    def test_nothing_found(self):
        self.assertEqual(_parse(parsers.jsluice_secrets, _js_output("http://target.com/main.js")), [])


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

    def test_the_front_pages_status_from_each_fuzzers_one_request(self):
        # the refusal check before the real run (tools.yaml: refusal_check). Shapes from
        # real output of ffuf 2.1.0-dev and feroxbuster 2.14.0 on a throwaway server
        # that answered 403 to each
        ffuf = json.dumps({"command": "FFUF -u http://127.0.0.1:18101/FUZZ", "results": [
            {"input": {"FUZZ": ""}, "url": "http://127.0.0.1:18101/", "status": 403, "length": 7,
             "words": 1, "lines": 1}]})
        self.assertEqual(_front("ffuf", ffuf), 403)
        self.assertEqual(_front("ffuf", ffuf.replace('"status": 403', '"status": 200')), 200)
        self.assertIsNone(_front("ffuf", '{"results": []}'))                  # nothing answered: nothing claimed
        ferox = ('{"type":"configuration","url":"http://127.0.0.1:18103"}\n'
                 '{"type":"response","url":"http://127.0.0.1:18103/","path":"/","status":403,'
                 '"content_length":27,"word_count":1,"line_count":1,"wildcard":false}\n'
                 '{"type":"response","url":"http://127.0.0.1:18103/robots.txt","path":"/robots.txt",'
                 '"status":403,"content_length":27,"wildcard":false}\n'
                 '{"type":"statistics","requests":5,"expected_404":[]}\n')
        self.assertEqual(_front("feroxbuster", ferox), 403)
        self.assertEqual(_front("feroxbuster", ferox.replace('18103/","path":"/","status":403',
                                                             '18103/","path":"/","status":200')), 200)
        # filtered by feroxbuster itself, there is nothing to read: and nothing is claimed
        self.assertIsNone(_front("feroxbuster", '{"type":"configuration"}\n{"type":"statistics"}\n'))
        self.assertIsNone(parsers.fuzzer_front_status("feroxbuster", Path("/nonexistent/front.json")))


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


class TestDnsreaper(unittest.TestCase):
    """dnsReaper 2.0.3 `--out-format json`: the real finding for an address under
    github.io that was never claimed (a few record values shortened)."""

    FINDING = {
        "domain": "arsenal-v15-nonexistent-9517.github.io", "signature": "github_pages",
        "info": " The defined domain has CNAME or A/AAAA records configured for Github Pages but a web "
                "request shows the domain is unclaimed. An attacker can register this domain on Github "
                "Pages and serve their own web content.",
        "confidence": "CONFIRMED", "a_records": ["185.199.108.153", "185.199.109.153"],
        "aaaa_records": ["2606:50c0:8001::153"], "cname_records": [], "ns_records": [],
        "more_info_url": ""}

    def test_a_takeover(self):
        (kind, value, data), = _parse(parsers.dnsreaper, "[\n" + json.dumps(self.FINDING) + "\n]")
        self.assertEqual((kind, value), ("takeover", "arsenal-v15-nonexistent-9517.github.io"))
        self.assertEqual((data["service"], data["confidence"]), ("github_pages", "confirmed"))
        self.assertEqual(data["a"], ["185.199.108.153", "185.199.109.153"])

    def test_nothing_found_leaves_an_empty_file(self):
        # real case: both names of testasp.vulnweb.com, a 0-byte file
        self.assertEqual(_parse(parsers.dnsreaper, ""), [])

    def test_a_run_killed_midway_keeps_what_was_written(self):
        # the tool's own layout: "[", a finding per line, and a line holding only
        # "," before each further finding; this run died in the second one
        text = "[\n" + json.dumps(self.FINDING) + "\n,\n{\"domain\": \"half.wri"
        (kind, value, data), = _parse(parsers.dnsreaper, text)
        self.assertEqual(value, "arsenal-v15-nonexistent-9517.github.io")


class TestTheHarvester(unittest.TestCase):
    """theHarvester 4.11.1 `-f <prefix>`: <prefix>.json."""

    def test_a_run_that_found_one_address(self):
        # the whole file from a real run on testasp.vulnweb.com (ujson escapes "/")
        text = (r'{"cmd":"-d testasp.vulnweb.com -b all -f \/tmp\/hv\/out",'
                r'"hosts":[],"ips":["44.238.29.244"],"shodan":[]}')
        self.assertEqual(_parse(parsers.theharvester, text), [("ip", "44.238.29.244", {})])

    def test_every_list_the_report_can_hold(self):
        # the keys are the ones its __main__.py writes, each a list of strings; this
        # run had something in all of them
        text = json.dumps({
            "cmd": "-d target.com -b all -f /tmp/out", "emails": ["Someone@target.com"],
            "ips": ["44.238.29.244"],
            "hosts": ["target.com", "www.target.com:44.238.29.244"], "vhosts": ["mail.target.com:44.238.29.244"],
            "interesting_urls": ["https://target.com/admin"], "trello_urls": ["https://target.com/b"],
            "asns": ["AS16509"], "people": ["A Person"], "linkedin_people": ["A Person"],
            "shodan": []})
        self.assertEqual(_parse(parsers.theharvester, text), [
            ("subdomain", "target.com", {}), ("subdomain", "www.target.com", {}),
            ("subdomain", "mail.target.com", {}),
            ("ip", "44.238.29.244", {}),
            ("url", "https://target.com/admin", {}), ("url", "https://target.com/b", {}),
            ("email", "someone@target.com", {})])

    def test_no_file_or_a_broken_one(self):
        self.assertEqual(_parse(parsers.theharvester, ""), [])
        self.assertEqual(_parse(parsers.theharvester, '{"cmd": '), [])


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


# one script with a call in each shape the JavaScript passes look for
SCRIPT = (b'fetch("/api/v2/items?limit=10");\n'
          b'this.http.post(this.hostServer + "/api/v2/orders", {a: 1});\n'
          b'const apiKey = "AKIAIOSFODNN7EXAMPLE"; var x = "https://cdn.other.com/app.min.js";\n')


class TestToolTemplates(unittest.TestCase):
    """The commands in tools.yaml, run for real through the arsenal Runner against
    throwaway local web servers. Both were once wrong for the installed tool
    versions and reported success with zero results on every run."""

    @staticmethod
    def _js_pass(tool: str, origin: str, d: Path):
        """Run one of the jsluice commands the way the crawl stage does: over a
        local copy of the script, with the manifest _fetch_scripts writes."""
        (d / "main.js").write_bytes(SCRIPT)
        (d / "manifest.tsv").write_text(f"{origin}/app/main.js\t{d / 'main.js'}\n")
        spec, res = _run_template(tool, {"infile": str(d / "manifest.tsv"),
                                         "outfile": str(d / "out.txt")}, d)
        return res, parsers.parse(tool, d / "out.txt")

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_resolves_relative_paths_against_their_file(self):
        with tempfile.TemporaryDirectory() as d:
            res, rows = self._js_pass("jsluice", "http://target.com", Path(d))
        self.assertEqual(res["rc"], 0, res)
        # "/api/v2/orders" is a root-relative path passed as a plain string: a URL to
        # jsluice. A bare "/api/v2/items" has no host: without -R the scope guard
        # would drop it.
        self.assertEqual(sorted(v for _, v, _ in rows), [
            "http://target.com/api/v2/items?limit=10", "http://target.com/api/v2/orders",
            "https://cdn.other.com/app.min.js"])

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_strings_find_the_bare_api_paths(self):
        # neither of these is reported by `jsluice urls` beyond the fetch: no host,
        # no extension, no parameter
        with tempfile.TemporaryDirectory() as d:
            res, rows = self._js_pass("jsluice-strings", "http://target.com", Path(d))
        self.assertEqual(res["rc"], 0, res)
        self.assertEqual(sorted(v for _, v, _ in rows),
                         ["http://target.com/api/v2/items?limit=10", "http://target.com/api/v2/orders"])

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_methods_pair_a_path_with_its_verb(self):
        with tempfile.TemporaryDirectory() as d:
            res, rows = self._js_pass("jsluice-methods", "http://target.com", Path(d))
        self.assertEqual(res["rc"], 0, res)
        self.assertEqual([(d["methods"], v) for _, v, d in rows], [
            (["GET"], "http://target.com/api/v2/items?limit=10"),
            (["POST"], "http://target.com/api/v2/orders")])

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_jsluice_secrets_name_the_kind_and_the_script_not_the_value(self):
        with tempfile.TemporaryDirectory() as d:
            res, rows = self._js_pass("jsluice-secrets", "http://target.com", Path(d))
        self.assertEqual(res["rc"], 0, res)
        self.assertEqual([(k, v) for k, v, _ in rows],
                         [("secret", "AWSAccessKey in http://target.com/app/main.js")])
        self.assertNotIn("AKIA", str(rows))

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
