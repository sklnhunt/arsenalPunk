"""Candidate-list tests. The junk samples are archive entries really harvested from
testasp.vulnweb.com (control characters, which the terminal swallowed, are explicit).
Run: python3 tests/test_candidates.py"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.candidates import candidates, crawl_seeds, write_candidates

# The lists are checked against the scope before anything is sent with them (13 Dec).
# These tests are about junk, so everything they store stands for in-scope addresses.
_EVERYTHING = type("Scope", (), {"allows": staticmethod(lambda value: True)})()


class _Store:
    def __init__(self, urls):
        self._urls = urls

    def values(self, kind):
        return list(self._urls) if kind == "url" else []


def _c(urls):
    return candidates(type("Eng", (), {"store": _Store(urls), "scope": _EVERYTHING})())


class TestArchiveJunk(unittest.TestCase):
    JUNK = [
        "http://target.com/t/fit.txt?.com/search?hl=en&q=testing",
        "http://target.com/t/fit.txt%3F.com/search?hl=en&q=testing",
        "http://target.com/t/xss.html? .com/news/section?cf=all&hl=en&ict=clu_bl&ned=us&pz=1&q=Police",
        "http://target.com/t/fit.txt?.com/?ref=tn_tnmn",
        "http://target.com/t/fit.txt\x00.com/chart?cht=qr&chs=exe&chl=WIFI",
        "http://target.com/t/fit.txt?.gif",
        "http://target.com/t/fit.txt?.html?",
        "http://testasp.vulnweb.com/t/fit.txt%3f%2500.jpg/news/story/0ap2000000266574",
        # traversal spellings a fuzzer's wordlist puts in the path (all seen on the target)
        "http://target.com/.%2e/.%2e/var/www/html/index.html",
        "http://target.com/..%2fdata/config/microsrv.cfg",
        "http://target.com/%2e./%2e./etc/passwd",
    ]

    def test_junk_never_reaches_a_candidate_list(self):
        for u in self.JUNK:
            self.assertNotIn(u, sum(_c([u]).values(), []), f"junk URL offered as a candidate: {u!r}")
            self.assertEqual(_c([u]), {}, f"junk URL created a bucket: {u!r}")

    def test_junk_does_not_hide_the_real_endpoint_beside_it(self):
        real = "http://target.com/showthread.asp?id=12"
        got = _c(self.JUNK + [real])
        self.assertIn(real, got["sqli"])
        self.assertIn(real, got["params"])


class TestRealEndpoints(unittest.TestCase):
    def test_hint_buckets(self):
        got = _c(["http://target.com/showforum.asp?id=3"])
        self.assertEqual(set(got), {"idor", "sqli", "ssti", "params"})

    def test_one_pattern_per_endpoint_and_parameter_set(self):
        urls = [f"http://target.com/showthread.asp?id={n}" for n in range(50)]
        self.assertEqual(_c(urls)["sqli"], ["http://target.com/showthread.asp?id=0"])

    def test_dotted_parameter_names_are_kept(self):
        self.assertIn("http://target.com/a?user.name=x", _c(["http://target.com/a?user.name=x"])["params"])

    def test_static_files_are_skipped(self):
        # a query string on a static file is never processed server-side
        self.assertEqual(_c(["http://target.com/app.js?q=1", "http://target.com/logo.png",
                             "http://target.com/t/fit.txt?ref=tn_tnmn",
                             "http://target.com/t/xss.html?q=Police&hl=en"]), {})

    def test_query_on_a_static_file_hides_nothing_real(self):
        real = "http://target.com/Search.asp?Q=Police"
        self.assertEqual(_c(["http://target.com/t/xss.html?q=Police&hl=en", real])["xss"], [real])

    def test_encoded_nul_in_a_parameter_name(self):
        self.assertEqual(_c(["http://target.com/t/fit.txt?%00.jpg,1,1003,0,active",
                             "http://target.com/a.asp?%00x=1"]), {})

    def test_default_port_does_not_split_the_pattern(self):
        urls = ["http://target.com:80/Register.asp?RetURL=/Login.asp", "http://target.com/Register.asp?RetURL=/x"]
        self.assertEqual(_c(urls)["params"], ["http://target.com/Register.asp?RetURL=/x"])
        self.assertEqual(len(_c(["https://target.com:443/a?id=1", "https://target.com/a?id=2"])["idor"]), 1)
        self.assertEqual(len(_c(["http://target.com:8080/a?id=1", "http://target.com/a?id=2"])["idor"]), 2)

    def test_default_port_is_not_shown_in_a_sample(self):
        # real case: the only archived spelling of this endpoint carried :80
        self.assertEqual(_c(["http://testasp.vulnweb.com:80/admin"])["admin"],
                         ["http://testasp.vulnweb.com/admin"])
        self.assertEqual(_c(["https://Target.com:443/Admin?x=1"])["params"], ["https://Target.com/Admin?x=1"])
        self.assertEqual(_c(["http://target.com:8080/Admin?x=1"])["params"], ["http://target.com:8080/Admin?x=1"])

    def test_path_shaped_value_is_an_inclusion_lead_whatever_the_parameter_is_called(self):
        # real case: the strongest lead on testasp.vulnweb.com, whose parameter is `item`
        self.assertIn("http://target.com/Templatize.asp?item=html/about.html",
                      _c(["http://target.com/Templatize.asp?item=html/about.html"])["lfi"])
        # "../" is itself a payload sign, so this pattern's sample is rebuilt with an empty value
        self.assertIn("http://target.com/a?tpl=", _c(["http://target.com/a?tpl=../../etc/passwd"])["lfi"])

    def test_urls_same_site_paths_and_payloads_are_not_inclusion_leads(self):
        for u in ("http://target.com/Login.asp?RetURL=/showforum.asp",
                  "http://target.com/a?url=http://other.com/x.html",
                  "http://target.com/a?next=/account/settings",
                  # real case: an old SQLi payload on testasp.vulnweb.com with "../" inside it
                  "http://target.com/Login.asp?XNYy=3116%20UNION%20ALL%20SELECT%201%20EXEC%20xp_cmdshell('cat%20../../../etc/passwd')"):
            self.assertNotIn("lfi", _c([u]), u)

    def test_a_url_is_listed_once_per_bucket(self):
        # `file` is a name hint for lfi and the value is path-shaped: still one entry
        self.assertEqual(_c(["http://target.com/a?file=docs/readme.txt"])["lfi"],
                         ["http://target.com/a?file=docs/readme.txt"])
        # and the sample is the shortest clean URL of the pattern, listed once
        self.assertEqual(_c(["http://target.com/a?file=docs/readme.txt", "http://target.com/a?file=docs/x.txt"])["lfi"],
                         ["http://target.com/a?file=docs/x.txt"])


class TestSamples(unittest.TestCase):
    def test_clean_url_is_preferred_over_payload_variants(self):
        urls = ["http://target.com/a.asp?id=1'", "http://target.com/a.asp?id=7'--", "http://target.com/a.asp?id=7"]
        self.assertEqual(_c(urls)["sqli"], ["http://target.com/a.asp?id=7"])

    def test_payload_only_pattern_is_rebuilt_not_handed_over(self):
        # a real case: the only archived variants of this endpoint carry someone's SQLi payload
        urls = ["http://target.com/Login.asp?RetURL=/x&XNYy=3116%20AND%201=1%20UNION%20ALL%20SELECT%201",
                "http://target.com/Login.asp?RetURL=/y&XNYy=2'"]
        self.assertEqual(_c(urls)["params"], ["http://target.com/Login.asp?RetURL=&XNYy="])

    def test_rebuilt_sample_keeps_original_case(self):
        urls = ["http://target.com/Search.asp?Q=a'"]
        self.assertEqual(_c(urls)["xss"], ["http://target.com/Search.asp?Q="])


class TestWrittenFiles(unittest.TestCase):
    def test_pattern_files_use_the_same_sample_rule_as_candidates(self):
        # regression: the files were still written with a payload URL as the sample
        with tempfile.TemporaryDirectory() as d:
            eng = type("Eng", (), {"store": _Store(["http://target.com/Login.asp?RetURL=/x&XNYy=2'"]),
                                   "dir": Path(d), "scope": _EVERYTHING})()
            write_candidates(eng)
            line = (Path(d) / "candidates" / "params.txt").read_text().splitlines()[0]
            self.assertTrue(line.startswith("http://target.com/Login.asp?RetURL=&XNYy=\t"), line)


class TestCrawlSeeds(unittest.TestCase):
    """Regression: the first real crawl started at the front page only. That page
    answered 500, so katana returned one URL while seven endpoints were already known."""

    def _seeds(self, urls, live=("http://target.com",)):
        eng = type("Eng", (), {"store": _Store(urls)})()
        return crawl_seeds(eng, list(live))

    def test_clean_parameterless_endpoints_of_live_hosts_are_seeds(self):
        urls = ["http://target.com/showforum.asp?id=1", "http://target.com/showforum.asp",
                "http://target.com/Login.asp", "http://other.com/x", "http://target.com:8080/Port8080"]
        self.assertEqual(self._seeds(urls), ["http://target.com/Login.asp", "http://target.com/showforum.asp"])

    def test_junk_static_and_parameterised_urls_are_not_seeds(self):
        urls = ["http://target.com/a.asp?id=1", "http://target.com/app.js", "http://target.com/t/fit.txt",
                "http://target.com/t/fit.txt\x00.com/x", "http://target.com/x<script>.asp"]
        self.assertEqual(self._seeds(urls), [])

    def test_archive_junk_is_not_a_seed(self):
        # all of these were really fed to katana as seeds on testasp.vulnweb.com
        urls = ["http://target.com/t/fit.txt5-Excellent5-Excellent", "http://target.com/Login.asp[/url]",
                "http://target.com/Login.asp%5B/url", "http://target.com/%E2%80%93",
                "http://target.com/Images/logo.gif%E2%80%99", "http://target.com/styles.css%E2%80%99",
                "http://target.com/t/fit.txt,http://other.com/t/fit.txt,x"]
        self.assertEqual(self._seeds(urls), [])
        # while real endpoints with the same shapes survive
        self.assertEqual(self._seeds(urls + ["http://target.com/Default.asp", "http://target.com/Templates/Login.asp"]),
                         ["http://target.com/Default.asp", "http://target.com/Templates/Login.asp"])

    def test_capped(self):
        self.assertEqual(len(self._seeds([f"http://target.com/p{i}" for i in range(1000)])), 300)

    def test_product_images_are_not_seeds(self):
        # .avif was missing from the static list, so 15 product images found on
        # Juice Shop were each about to be handed to the headless crawler
        self.assertEqual(self._seeds(["http://target.com/assets/public/images/products/apple_juice-1x.avif"]), [])


class TestTransportHandshakes(unittest.TestCase):
    """Real-time transport polling (socket.io and its likes): every poll of one
    endpoint is a new URL. A headless crawl of Juice Shop produced 14 of them, and
    two of them took places in params.txt."""

    URLS = ["http://target.com/socket.io/?EIO=4&transport=polling&t=djqe4pvp",
            "http://target.com/socket.io/?EIO=4&transport=polling&t=djqm3pim&sid=shbkPI-_hS37BbOkAAAC",
            "http://target.com/SignalR/negotiate",
            "http://target.com/rest/products/search?q="]

    def test_they_reach_no_candidate_list(self):
        cands = _c(self.URLS)
        self.assertEqual(sorted(cands), ["params", "sqli", "xss"])
        self.assertTrue(all(v == [self.URLS[-1]] for v in cands.values()), cands)

    def test_they_are_not_crawl_seeds(self):
        eng = type("Eng", (), {"store": _Store(self.URLS)})()
        self.assertEqual(crawl_seeds(eng, ["http://target.com"]), [])


class TestScopeOfTheLists(unittest.TestCase):
    """The candidate lists are what dalfox and arjun are given, and the Burp feed.
    They are checked against the scope when they are built, not only when each
    address entered the store: on 13 Dec an engagement narrowed to one host held
    1,078 of another host's addresses in its lists, from before the scope changed."""

    def test_only_what_the_scope_allows_is_a_candidate(self):
        from arsenal.candidates import clean_urls
        from arsenal.scope import Scope
        eng = type("Eng", (), {
            "store": _Store(["http://one.honda.test/search?q=1", "http://four.honda.test/login?user=",
                             "http://four.honda.test/admin", "http://four.honda.com/x?y=1"]),
            "scope": Scope({"domain": "honda.test", "in_scope": {"domains": ["one.honda.test"]}})})()
        cands = candidates(eng)
        self.assertEqual(sorted(cands), ["params", "sqli", "xss"])
        # a clean URL is its own sample: the value stays in it
        self.assertTrue(all(u == ["http://one.honda.test/search?q=1"] for u in cands.values()), cands)
        self.assertEqual(clean_urls(eng), {"http://one.honda.test/search?q=1"})


if __name__ == "__main__":
    unittest.main()
