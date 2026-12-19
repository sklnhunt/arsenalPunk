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


def _eng(urls=(), rows=(), meta=None, scope=None):
    # by default everything these tests store stands for an address in scope: the
    # lists and the report check
    return type("Eng", (), {"name": "t", "profile_name": "standard",
                            "store": _Store(urls, rows, meta),
                            "scope": scope or type("Scope", (), {
                                "allows": staticmethod(lambda value: True),
                                "in_scope": staticmethod(lambda values: list(dict.fromkeys(values)))})()})()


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


def _row(kind, value, **data):
    return {"kind": kind, "value": value, "tools": ["x"], "first_seen": 0, "data": data}


class TestV15Sections(unittest.TestCase):
    """What v1.5 started to keep, and so to report: directory listings,
    informational findings, technologies, endpoints with their methods, takeovers."""

    def test_directory_listings_with_what_they_show(self):
        md = report.build_markdown(_eng(rows=[_row(
            "listing", "http://target.com/ftp", status=200, title="listing directory /ftp",
            entries=["quarantine/", "package.json.bak", "acquisitions.md"])]))
        self.assertIn("## Directory listings", md)
        self.assertIn("| `http://target.com/ftp` | listing directory /ftp | "
                      "quarantine/, package.json.bak, acquisitions.md |", md)
        self.assertIn("Nothing here was downloaded", md)

    def test_informational_findings_sorted_by_class(self):
        def info(label, cls, matched, **data):
            # `class` cannot be a keyword argument
            row = _row("info", f"{label} @ http://target.com", severity="info",
                       matched=matched, matcher=[], extracted=[], cve=[])
            row["data"].update({"class": cls, **data})
            return row
        rows = [info("robots.txt - Detect", "vulnerabilities", "http://target.com/robots.txt",
                     extracted=["/ftp"]),
                info("HTTP Missing Security Headers (content-security-policy)", "misconfiguration",
                     "http://target.com/")]
        md = report.build_markdown(_eng(rows=rows))
        self.assertIn("## Informational findings (nuclei)", md)
        self.assertIn("| misconfiguration | HTTP Missing Security Headers (content-security-policy) "
                      "| http://target.com | `/` |  |", md)
        self.assertIn("| vulnerabilities | robots.txt - Detect | http://target.com | `/robots.txt` | /ftp |", md)
        self.assertLess(md.index("| misconfiguration"), md.index("| vulnerabilities"))

    def test_technologies_by_host(self):
        md = report.build_markdown(_eng(rows=[
            _row("tech", "google-font-api @ http://target.com"),
            _row("tech", "OWASP Juice Shop @ http://target.com")]))
        self.assertIn("## Technologies (nuclei)", md)
        self.assertIn("- http://target.com: OWASP Juice Shop, google-font-api", md)

    def test_endpoints_and_their_methods(self):
        md = report.build_markdown(_eng(rows=[
            _row("endpoint", "http://target.com/api/Users", methods=["GET"], file="http://target.com/main.js"),
            _row("endpoint", "http://target.com/rest/user/login", methods=["POST", "PUT"],
                 file="http://target.com/main.js")]))
        self.assertIn("## API endpoints and their methods (from JavaScript)", md)
        self.assertIn("| GET | `http://target.com/api/Users` | main.js |", md)
        self.assertIn("| POST, PUT | `http://target.com/rest/user/login` | main.js |", md)

    def test_subdomain_takeovers(self):
        md = report.build_markdown(_eng(rows=[_row(
            "takeover", "lab.example.com", service="github_pages", confidence="confirmed",
            info="The defined domain has CNAME records configured for Github Pages")]))
        self.assertIn("## Subdomain takeovers (dnsReaper)", md)
        self.assertIn("| lab.example.com | github_pages | confirmed | "
                      "The defined domain has CNAME records configured for Github Pages |", md)

    def test_a_pipe_in_a_finding_cannot_break_the_table(self):
        md = report.build_markdown(_eng(rows=[
            _row("info", "a|b @ http://target.com", **{"class": "x", "matched": "http://target.com/p|q"})]))
        self.assertIn("| x | a/b | http://target.com | `/p/q` |", md)

    def test_external_intelligence_is_kept_as_leads(self):
        rows = [
            {"kind": "subdomain", "value": "app.example.com", "tools": ["shodan"],
             "first_seen": 0, "data": {}},
            {"kind": "service", "value": "203.0.113.10:443", "tools": ["shodan"],
             "first_seen": 0, "data": {"product": "nginx", "version": "1.2.3"}},
            {"kind": "dork", "value": "site:example.com filetype:pdf", "tools": ["dorks"],
             "first_seen": 0, "data": {}},
            {"kind": "url", "value": "https://app.example.com/doc.pdf", "tools": ["dorks"],
             "first_seen": 0, "data": {}},
            {"kind": "code", "value": "acme/x:app/config.py", "tools": ["github-code"],
             "first_seen": 0, "data": {"url": "https://github.com/acme/x"}},
        ]
        md = report.build_markdown(_eng(rows=rows))
        self.assertIn("## External intelligence (Shodan, Censys, dorks, GitHub code)", md)
        self.assertIn("app.example.com", md)
        self.assertIn("| `203.0.113.10:443` | shodan | nginx | 1.2.3 |", md)
        self.assertIn("site:example.com filetype:pdf", md)
        self.assertIn("https://app.example.com/doc.pdf", md)
        self.assertIn("acme/x:app/config.py", md)


def _info(label, cls, tags=None, **data):
    # a real informational row as the parser stores it since 13 Dec
    row = _row("info", f"{label} @ https://target.com", severity="unknown",
               matched="https://target.com/", matcher=[], extracted=[], cve=[])
    row["data"].update({"class": cls, "tags": tags or [], **data})
    return row


class TestLookFirst(unittest.TestCase):
    """The section "Look at these first". Until 13 Dec a credential disclosure on a
    production host was one informational row of 72, between missing headers, and
    the only way to notice it was to read the table."""

    ROWS = [
        _info("HTTP Missing Security Headers (x-frame-options)", "misconfiguration"),
        _info("Detect Amazon-S3 Bucket", "exposures"),
        _info("Credentials Disclosure Check", "exposures", ["exposure", "credential"],
              extracted=["API_key=<value not stored>"]),
        _row("listing", "http://target.com/ftp", entries=[]),
        _row("url", "http://target.com/.git/config", status=200),
        _row("url", "http://target.com/ftp/.env", status=403),
        _row("url", "http://target.com/console", status=200),          # a front-end route, not a signal
        _row("url", "http://target.com/actuator", status=200),         # at the root, and seen to answer
        _row("url", "http://target.com/metrics", status=None),         # only archived: not known to exist
        _row("url", "http://target.com/webruntime/log/metrics", status=200),   # a word in an ordinary path
        _row("secret", "AWS Access Key in http://target.com/app.js"),
        _row("vuln", "Prometheus Metrics - Detect @ http://target.com", severity="medium"),
        _row("xss", "http://target.com/a?q=%3Csvg%20onload%3D1%3E", severity="high"),
        _row("takeover", "lab.target.com", service="github_pages"),
    ]

    def test_what_is_worth_a_persons_attention_by_class_and_first_in_the_report(self):
        md = report.build_markdown(_eng(rows=self.ROWS))
        first = md[:md.index("## Asset counts")]
        self.assertEqual(md.index("## Look at these first") < md.index("## Asset counts"), True)
        self.assertEqual([l for l in first.splitlines() if l.startswith("- **")], [
            "- **Vulnerabilities (nuclei)** (1): `medium: Prometheus Metrics - Detect @ http://target.com`",
            # a credential before a bucket, whatever the table's order
            "- **Exposed credentials and files (nuclei)** (2): `Credentials Disclosure Check @ https://target.com`, "
            "`Detect Amazon-S3 Bucket @ https://target.com`",
            "- **Directory listings** (1): `http://target.com/ftp`",
            "- **Secrets in code** (1): `AWS Access Key in http://target.com/app.js`",
            "- **XSS (dalfox)** (1): `http://target.com/a?q=%3Csvg%20onload%3D1%3E`",
            "- **Subdomain takeovers (dnsReaper)** (1): `lab.target.com`",
            "- **Sensitive paths** (3): `http://target.com/.git/config (200)`, "
            "`http://target.com/ftp/.env (403)`, `http://target.com/actuator (200)`",
        ])
        # a missing header is a row of the table below, not something to look at first
        self.assertNotIn("x-frame-options", first)
        self.assertIn("| misconfiguration | HTTP Missing Security Headers (x-frame-options)", md)

    def test_when_there_is_nothing_it_says_so(self):
        md = report.build_markdown(_eng(rows=[_info("HTTP Missing Security Headers (x-frame-options)",
                                                    "misconfiguration")]))
        self.assertIn("Nothing of the kind was found: no vulnerability, no exposure, no directory "
                      "listing, no secret, and no sensitive path among the addresses known.", md)
        section = md[md.index("## Look at these first"):md.index("## Asset counts")]
        self.assertEqual([l for l in section.splitlines() if l.startswith("- ")], [])

    def test_ten_are_named_and_the_rest_counted(self):
        md = report.build_markdown(_eng(rows=[_row("url", f"http://target.com/backup{i}.sql", status=200)
                                              for i in range(12)]))
        self.assertIn("- **Sensitive paths** (12): ", md)
        self.assertIn("`http://target.com/backup9.sql (200)` … 2 more", md)
        self.assertNotIn("backup10", md)

    def test_a_finding_from_outside_the_scope_is_not_reported(self):
        # 13 Dec: a template asked Microsoft about the domain, and the finding was
        # stored under login.microsoftonline.com
        from arsenal.scope import Scope
        elsewhere = _row("info", "Microsoft Entra ID Tenant ID - Detect @ https://login.microsoftonline.com:443",
                         severity="info", matched="https://login.microsoftonline.com:443/target.com/v2.0/",
                         matcher=[], extracted=[], cve=[], **{"class": "exposures"})
        eng = _eng(rows=[_info("HTTP Missing Security Headers (x-frame-options)", "misconfiguration"), elsewhere],
                   scope=Scope({"in_scope": {"domains": ["target.com"]}}))
        md = report.build_markdown(eng)
        self.assertNotIn("login.microsoftonline.com", md)
        self.assertIn("HTTP Missing Security Headers (x-frame-options)", md)


class TestRedirects(unittest.TestCase):
    def test_each_redirect_its_target_and_whether_it_was_followed(self):
        from arsenal.scope import Scope
        md = report.build_markdown(_eng(rows=[
            _row("redirect", "http://target.com", status=301, location="https://target.com/"),
            _row("redirect", "http://old.target.com", status=302, location="https://vendor.example.com/login")],
            scope=Scope({"in_scope": {"domains": ["target.com"]}})))
        self.assertIn("## Redirects", md)
        self.assertIn("| `http://target.com` | 301 | `https://target.com/` | yes |", md)
        self.assertIn("| `http://old.target.com` | 302 | `https://vendor.example.com/login` | "
                      "no: outside the scope |", md)


if __name__ == "__main__":
    unittest.main()
