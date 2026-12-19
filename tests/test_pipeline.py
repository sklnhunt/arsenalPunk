"""Pipeline helper tests. Run: python3 tests/test_pipeline.py"""
import collections
import contextlib
import http.server
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import config, pipeline
from arsenal.engagement import Engagement
from arsenal.pipeline import (_cdn_fronted, _each_port, _in_cdn, _ports_spec, _private_address,
                             _subdomain_targets)
from arsenal.scope import Scope


class _Store:
    def __init__(self, found):
        self._found = found
        self.added = []

    def values(self, kind):
        return list(self._found) if kind == "subdomain" else []

    def add(self, kind, value, tool, data=None):
        self.added.append((kind, value, tool))


def _eng(scope_cfg, found):
    return type("Eng", (), {"scope": Scope(scope_cfg), "scope_cfg": scope_cfg,
                            "store": _Store(found)})()


class TestSubdomainTargets(unittest.TestCase):
    """Regression: on the first real run the active stage enumerated only
    www.testasp.vulnweb.com (a stale name with no A record) and never the target."""

    def test_apex_is_always_enumerated(self):
        eng = _eng({"domain": "target.com"}, ["stale.target.com"])
        self.assertEqual(_subdomain_targets(eng), ["stale.target.com", "target.com"])
        self.assertEqual(eng.store.added, [("subdomain", "target.com", "scope")])

    def test_apex_when_nothing_was_found_passively(self):
        self.assertEqual(_subdomain_targets(_eng({"domain": "target.com"}, [])), ["target.com"])

    def test_apex_found_by_passive_sources_is_not_duplicated(self):
        self.assertEqual(_subdomain_targets(_eng({"domain": "target.com"}, ["target.com"])), ["target.com"])

    def test_every_root_in_scope_is_enumerated(self):
        eng = _eng({"in_scope": {"domains": ["a.com", "*.b.com"]}}, [])
        self.assertEqual(_subdomain_targets(eng), ["a.com", "b.com"])

    def test_an_explicitly_excluded_apex_stays_out(self):
        eng = _eng({"in_scope": {"domains": ["*.target.com"]},
                    "out_of_scope": {"domains": ["target.com"]}}, [])
        self.assertEqual(_subdomain_targets(eng), [])
        self.assertEqual(eng.store.added, [])

    def test_an_address_scope_has_no_names_to_enumerate(self):
        self.assertEqual(_subdomain_targets(_eng({"domain": "172.24.77.67"}, [])), [])


class TestPortList(unittest.TestCase):
    """scope.yaml `ports` becomes part of a command line, so it is validated."""

    def test_lists_and_ranges_become_naabus_argument(self):
        for ports, spec in ([[80, 443, "3000-3010"], "80,443,3000-3010"],
                            [[3000], "3000"], [[3000, 3000], "3000"],
                            [[3000, "3000"], "3000"], [3000, "3000"],
                            [["1,2,3"], "1,2,3"]):
            self.assertEqual(_ports_spec(_eng({"ports": ports}, [])), spec, ports)

    def test_no_list_leaves_naabu_alone(self):
        for scope in ({"domain": "target.com"}, {"domain": "target.com", "ports": []}):
            self.assertIsNone(_ports_spec(_eng(scope, [])))

    def test_anything_else_is_refused(self):
        for ports in ([3000, "80; id"], [70000], [0], "3000 $(id)", "../etc", [""]):
            with self.assertRaises(ValueError, msg=ports):
                _ports_spec(_eng({"ports": ports}, []))

    def test_ranges_are_expanded_for_httpx(self):
        self.assertEqual(_each_port("3000-3002,80"), ["3000", "3001", "3002", "80"])
        self.assertEqual(_each_port("3000"), ["3000"])


class TestPrivateAddress(unittest.TestCase):
    def test_private_and_loopback_addresses(self):
        for value in ("172.24.77.67", "10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "fe80::1"):
            self.assertTrue(_private_address(value), value)

    def test_public_addresses_and_names(self):
        for value in ("8.8.8.8", "target.com", ""):
            self.assertFalse(_private_address(value), value)


# ---- a throwaway web server, and an engagement it is in scope of ----------------
@contextlib.contextmanager
def _server(handler):
    """A web server on 127.0.0.1 only. Yields (its base URL, the list of requests
    it answered as (when, path))."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    srv.hits = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}", srv.hits
    finally:
        srv.shutdown()
        srv.server_close()


class _Handler(http.server.BaseHTTPRequestHandler):
    """Answers from a routing table {path: (status, content type, body)}."""
    routes: dict = {}

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        self.server.hits.append((time.monotonic(), path))
        hit = self.routes.get(path)
        if hit is None:
            self.send_error(404)
            return
        status, ctype, body = hit
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Engagement(unittest.TestCase):
    """An engagement folder in a temporary ARSENAL_HOME. Its scope is 127.0.0.1,
    so the throwaway servers of a test are in scope; the alive check does not wait."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        quiet = mock.patch.object(pipeline, "_LOG", lambda msg: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        fast = mock.patch.multiple(pipeline, _ALIVE_TRIES=2, _ALIVE_WAIT=0)
        fast.start()
        self.addCleanup(fast.stop)
        env = mock.patch.dict(os.environ, {"ARSENAL_HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)

    def _eng(self, scope_yaml="domain: 127.0.0.1\n", name="lab", profile="quick", dry=False):
        d = self.home / name
        d.mkdir(exist_ok=True)
        (d / "scope.yaml").write_text(scope_yaml)
        eng = Engagement(name, profile=profile, dry_run=dry)
        # render every command, also on a machine where the tool is not installed
        eng.runner.have = staticmethod(lambda bin_: True)
        self.addCleanup(eng.store.close)
        return eng

    @staticmethod
    def _runs(eng):
        """[(tool, command)] the stage rendered, in order."""
        path = eng.dir / "activity.log"
        return [(r["tool"], r["cmd"]) for r in map(json.loads, path.read_text().splitlines())] \
            if path.exists() else []

    @staticmethod
    def _dead_url():
        """A URL on a port nothing listens on."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return f"http://127.0.0.1:{s.getsockname()[1]}"

    @staticmethod
    def _render_only(eng):
        """A runner that only renders commands, on an engagement that is *not* a dry
        run: the stage writes to the store as it would for real — marks itself,
        files what its tools wrote — and no tool is started. Since 13 Dec a dry run
        writes nothing, so it can no longer stand in for this."""
        def run(tool, template, subs, timeout=1800):
            return {"tool": tool, "cmd": template.format(**subs), "rc": 0, "secs": 0}
        eng.runner.run = run
        return eng


class TestAddressScopeStages(_Engagement):
    """An engagement scoped to an address (a lab app on 172.24.77.67:3000), run
    through a real engagement whose runner only renders commands."""

    def _eng(self, scope_yaml, name="lab", profile="quick"):
        return super()._eng(scope_yaml, name, profile, dry=True)

    def test_the_address_is_scanned_on_the_named_ports_only(self):
        eng = self._eng("domain: 172.24.77.67\nports: [3000]\n")
        self.assertEqual(eng.store.values("ip", tool="scope"), ["172.24.77.67"])
        log = []
        pipeline.active(eng, log.append)
        runs = self._runs(eng)
        # an address has no names: nothing to permute or resolve
        self.assertEqual([t for t, _ in runs], ["naabu", "httpx"])
        self.assertTrue(any("no names in scope" in line for line in log))
        # 3000 is not among naabu's top 1000: without the list the app is never found
        self.assertIn("-p 3000", dict(runs)["naabu"])
        self.assertNotIn("-top-ports", dict(runs)["naabu"])
        self.assertEqual((eng.dir / "recon/_hosts.txt").read_text(), "172.24.77.67")

    def test_only_the_open_port_is_probed(self):
        # what the stage sees once naabu has reported (also what a resumed stage sees)
        eng = self._eng("domain: 172.24.77.67\nports: [3000]\n")
        eng.store.add("port", "172.24.77.67:3000", "naabu", {"ip": "172.24.77.67", "port": 3000})
        pipeline.active(eng, [].append)
        runs = dict(self._runs(eng))
        self.assertEqual((eng.dir / "recon/_httpx_in.txt").read_text(), "172.24.77.67:3000")
        self.assertIn("-p 3000 172.24.77.67", runs["nmap"])

    def test_without_a_port_list_the_address_is_handled_like_any_host(self):
        eng = self._eng("domain: 172.24.77.67\n")
        pipeline.active(eng, [].append)
        self.assertIn("-top-ports 1000", dict(self._runs(eng))["naabu"])
        self.assertEqual((eng.dir / "recon/_httpx_in.txt").read_text(), "172.24.77.67")   # its 80/443

    def test_a_port_list_on_a_domain_scope(self):
        eng = self._eng("domain: target.com\nports: [80, 443, 3000-3001]\n")
        # ingest() registers the address naabu resolved the name to, which is what
        # lets nmap (in-scope hosts only) scan it afterwards
        eng.store.add("port", "target.com:3000", "naabu", {"ip": "203.0.113.7", "port": 3000})
        eng.scope.register_ip("203.0.113.7")
        pipeline.active(eng, [].append)
        runs = self._runs(eng)
        self.assertEqual([t for t, _ in runs], ["alterx", "puredns", "dnsx", "naabu", "nmap", "httpx"])
        self.assertIn("-p 80,443,3000-3001", dict(runs)["naabu"])
        self.assertEqual((eng.dir / "recon/_hosts.txt").read_text(), "target.com")
        self.assertEqual((eng.dir / "recon/_httpx_in.txt").read_text(), "target.com:3000")  # not 80/443

    def test_stealth_probes_the_named_ports_it_never_scanned(self):
        eng = self._eng("domain: 172.24.77.67\nports: [3000, '3001-3002']\n", profile="stealth")
        pipeline.active(eng, [].append)
        self.assertEqual([t for t, _ in self._runs(eng)], ["httpx"])
        self.assertEqual((eng.dir / "recon/_httpx_in.txt").read_text(),
                         "172.24.77.67:3000\n172.24.77.67:3001\n172.24.77.67:3002")

    def test_an_invalid_port_list_fails_the_stage_before_anything_runs(self):
        eng = self._eng("domain: 172.24.77.67\nports: [3000, '80; id']\n")
        reason = pipeline.active(eng, [].append)
        self.assertIn("must look like", reason)
        self.assertEqual(self._runs(eng), [])

    def test_crawl_reads_js_with_every_jsluice_pass(self):
        # jsluice urls alone returned 4 chunk imports from a bundle holding 42 API paths
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        eng.store.add("url", "http://target.com/main.js", "katana")
        log = []
        pipeline.crawl(eng, log.append)
        runs = dict(self._runs(eng))
        self.assertEqual([t for t, _ in self._runs(eng)],
                         ["katana", "jsluice", "jsluice-strings", "jsluice-methods", "jsluice-secrets"])
        self.assertIn("jsluice query", runs["jsluice-strings"])
        self.assertIn("jsluice secrets", runs["jsluice-secrets"])
        # every pass reads the local copies, and says which script each came from
        for tool in ("jsluice", "jsluice-strings", "jsluice-methods", "jsluice-secrets"):
            self.assertIn(str(eng.dir / "recon/js/_manifest.tsv"), runs[tool], tool)
        # disabled in tools.yaml with the reason, which the run shows
        self.assertTrue(any(line.startswith("xnLinkFinder: skipped (") for line in log), log)

    def test_the_crawler_is_kept_to_the_hosts_it_is_given(self):
        # katana's own scope is the root domain of each seed, and it navigates to what
        # it finds there. 13 Dec: an engagement narrowed to five hosts of a domain, and
        # its crawl reported 2,170 addresses — 505 on the five, 1,538 on 26 other hosts
        # of the domain. So it is told to stay on each seed's own name, and to follow
        # no redirect (which holds in plain mode; the headless browser follows one
        # whatever the option says).
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        pipeline.crawl(eng, [].append)
        cmd = dict(self._runs(eng))["katana"]
        self.assertRegex(cmd, r"\s-fs fqdn\s")
        self.assertRegex(cmd, r"\s-dr\s")

    def test_crawl_says_so_when_there_are_no_scripts(self):
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        log = []
        pipeline.crawl(eng, log.append)
        self.assertEqual([t for t, _ in self._runs(eng)], ["katana"])
        self.assertIn("js analysis: no .js urls found yet", log)

    def test_arjun_runs_on_the_known_parameterised_endpoints_not_only_the_front_page(self):
        # on both real targets the front page gave nothing; a single-page app's index
        # takes no parameters by construction
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        eng.store.add("url", "http://target.com/search?q=hello", "katana")
        eng.store.add("url", "http://other.com/search?q=hello", "gau")
        log = []
        pipeline.discover(eng, log.append)
        arjun = [c.split(" -oJ ")[0].rsplit(" ", 1)[-1] for t, c in self._runs(eng) if t == "arjun"]
        self.assertEqual(arjun, ["http://target.com", "http://target.com/search?q=hello"])
        self.assertIn("--rate-limit", dict(self._runs(eng))["arjun"])
        self.assertIn("arjun: 0 parameter(s) on 2 URL(s)", log)

    def test_passive_is_skipped_for_a_private_address(self):
        eng = self._eng("domain: 172.24.77.67\n")
        log = []
        self.assertIsNone(pipeline.passive(eng, log.append))      # skipped, not failed
        self.assertEqual(self._runs(eng), [])
        self.assertTrue(any("passive: skipped" in line for line in log))


class TestCdnFronted(_Engagement):
    """A name whose CNAME chain ends in a CDN's domain resolves to the CDN's address, not
    the target's. naabu's -exclude-cdn goes by address ranges and did not know an Akamai
    edge, and nmap then ran -sV -sC on it: on 13 Dec, on three of the five names an
    engagement was scoped to. The name is still asked for web pages — it is in scope."""

    AKAMAI = ["www-example-com.v.example.net", "www.example.com.edgekey.net", "e6858.dsce9.akamaiedge.net"]
    RECORDS = [{"host": "www.example.com", "a": ["203.0.113.7"], "cname": AKAMAI},
               {"host": "api.example.com", "a": ["198.51.100.5", "203.0.113.7"]},    # no CNAME; the edge's address
               {"host": "origin.example.com", "a": ["192.0.2.9"], "cname": ["origin.example.net"]}]
    SAID = ("naabu: 2 name(s) served through a CDN — their address is the CDN's, not the target's — "
            "are not port-scanned, and nmap is not run on them: api.example.com (the same address as "
            "one of them), www.example.com (akamaiedge.net). httpx still asks them for web pages ({})")

    def _stage(self, records=None, scope_yaml="domain: example.com\n", earlier=None, **kw):
        """The active stage on an engagement whose resolvers answer with `records` (dnsx's
        JSON objects) and whose naabu finds 443 open on origin.example.com. `earlier`
        gets the engagement before the stage, to store what a real run left. The runner
        only renders, so httpx is answered nothing and the stage ends with that; what
        was rendered is kept as [(tool, command)]."""
        eng = self._eng(scope_yaml, **kw)
        records = self.RECORDS if records is None else records
        if earlier:
            earlier(eng)
        eng.asked = []

        def run(tool, template, subs, timeout=1800):
            cmd = template.format(**subs)
            eng.asked.append((tool, cmd))
            text = {"puredns": "".join(o["host"] + "\n" for o in records),
                    "dnsx": "".join(json.dumps(o) + "\n" for o in records),
                    "naabu": json.dumps({"host": "origin.example.com", "ip": "192.0.2.9", "port": 443}) + "\n",
                    }.get(tool)
            if text is not None:
                Path(subs["outfile"]).write_text(text)
            return {"tool": tool, "cmd": cmd, "rc": 0, "secs": 0}
        eng.runner.run = run
        log = []
        reason = pipeline.active(eng, log.append)
        self.assertTrue(reason and reason.startswith("no live web hosts"), (reason, log))   # it ran to its end
        return eng, log

    def _file(self, eng, name):
        return (eng.dir / "recon" / name).read_text()

    @staticmethod
    def _commands(eng, tool):
        return [c for t, c in eng.asked if t == tool]

    def test_the_suffix_is_matched_by_whole_label(self):
        for name, cdn in (("e6858.dsce9.akamaiedge.net", "akamaiedge.net"),
                          ("www.apple.com.edgekey.net", "edgekey.net"),
                          ("a123.g.akamai.net", "akamai.net"),
                          ("d111111abcdef8.cloudfront.net", "cloudfront.net"),
                          ("example.com.cdn.cloudflare.net.", "cdn.cloudflare.net")):
            self.assertEqual(_in_cdn(name), cdn, name)
        for name in ("example.com", "notedgekey.net", "edgekey.net.example.com", "akamaiedge.net.evil.com", ""):
            self.assertIsNone(_in_cdn(name), name)

    def test_what_dnsx_stored_decides(self):
        eng = self._eng()
        for o in self.RECORDS:
            eng.store.add("resolved", o["host"], "puredns")
            eng.store.add("resolved", o["host"], "dnsx", {"a": o["a"], "cname": o.get("cname")})
        fronted, behind, edge = _cdn_fronted(eng)
        self.assertEqual(fronted, {"www.example.com": "akamaiedge.net"})
        self.assertEqual(behind, {"www.example.com", "api.example.com"})      # api shares the edge's address
        self.assertEqual(edge, {"203.0.113.7"})
        # nothing stored by dnsx — a dry run, or an engagement that never got this far
        self.assertEqual(_cdn_fronted(self._eng(name="fresh")), ({}, set(), set()))

    def test_it_is_not_port_scanned_and_still_asked_for_its_web_port(self):
        eng, log = self._stage(scope_yaml="domain: example.com\nports: [443]\n")
        self.assertEqual(self._file(eng, "_hosts.txt"), "origin.example.com")
        self.assertEqual(len(self._commands(eng, "naabu")), 1)
        self.assertEqual(len(self._commands(eng, "nmap")), 1)
        self.assertIn("-p 443 192.0.2.9", self._commands(eng, "nmap")[0])         # the origin's address only
        self.assertEqual(self._file(eng, "_httpx_in.txt"),
                         "api.example.com:443\norigin.example.com:443\nwww.example.com:443")
        self.assertIn(self.SAID.format("ports 443"), log)

    def test_without_a_port_list_their_80_and_443_are_asked(self):
        eng, log = self._stage()
        self.assertEqual(self._file(eng, "_hosts.txt"), "origin.example.com")
        self.assertEqual(self._file(eng, "_httpx_in.txt").split(),
                         ["api.example.com", "origin.example.com", "origin.example.com:443", "www.example.com"])
        self.assertIn(self.SAID.format("their 80 and 443"), log)

    def test_a_port_an_earlier_run_found_on_the_edge_is_not_looked_at_again(self):
        # The engagement was scanned before this rule: what naabu found on the edge's
        # address is in the store, and nmap reads the store, on any run.
        def earlier(eng):
            eng.store.add("port", "203.0.113.7:443", "naabu", {"ip": "203.0.113.7", "port": 443})
        eng, log = self._stage(earlier=earlier)
        self.assertNotIn("203.0.113.7", " ".join(self._commands(eng, "nmap")))
        self.assertNotIn("203.0.113.7", self._file(eng, "_httpx_in.txt"))
        self.assertEqual(len(self._commands(eng, "nmap")), 1)                     # the origin's, as before
        self.assertIn("nmap: 1 port(s) left out: they are open on a CDN's address", log)

    def test_when_every_name_is_behind_a_cdn_nothing_is_port_scanned(self):
        eng, log = self._stage([self.RECORDS[0]], scope_yaml="domain: example.com\nports: [443]\n")
        self.assertEqual((self._file(eng, "_hosts.txt"), self._commands(eng, "naabu"), self._commands(eng, "nmap")),
                         ("", [], []))
        self.assertEqual(self._file(eng, "_httpx_in.txt"), "www.example.com:443")
        self.assertIn("naabu: nothing to port-scan: every host in scope is served through a CDN", log)

    def test_a_dry_run_leaves_out_what_an_earlier_real_run_stored(self):
        def earlier(eng):
            for o in self.RECORDS:
                eng.store.add("resolved", o["host"], "dnsx", {"a": o["a"], "cname": o.get("cname")})
        eng, log = self._stage([], dry=True, earlier=earlier)
        self.assertEqual(self._file(eng, "_hosts.txt"), "origin.example.com")
        self.assertEqual(len(self._commands(eng, "naabu")), 1)                    # rendered, as a dry run does
        self.assertIn(self.SAID.format("their 80 and 443"), log)


class TestAliveCheck(_Engagement):
    """Before a tool sends traffic, the target is asked whether it is still there.
    On 5 Dec a lab application restarted during content discovery, and the next
    fuzzer fired at the closed port until somebody looked."""

    def setUp(self):
        super().setUp()
        self.eng = self._eng()

    def test_a_host_that_answers_is_left_alone(self):
        with _server(_Handler) as (base, _):
            self.assertIsNone(pipeline._target_down(self.eng, base))

    def test_a_closed_port_is_reported_with_its_address(self):
        dead = self._dead_url()
        self.assertEqual(pipeline._target_down(self.eng, dead), dead.split("//", 1)[1])

    def test_one_live_host_is_enough_when_the_tool_names_no_target(self):
        dead = self._dead_url()
        self.eng.store.add("live", dead, "httpx")
        self.assertEqual(pipeline._target_down(self.eng), dead.split("//", 1)[1])
        with _server(_Handler) as (base, _):
            self.eng.store.add("live", base, "httpx")
            self.assertIsNone(pipeline._target_down(self.eng))

    def test_a_tool_is_checked_against_its_own_target_only(self):
        dead = self._dead_url()
        with _server(_Handler) as (base, _):
            self.eng.store.add("live", base, "httpx")
            # the tool names a dead host: that it is dead matters, not that another is up
            self.assertEqual(pipeline._target_down(self.eng, dead), dead.split("//", 1)[1])

    def test_nothing_to_ask_is_no_wait(self):
        started = time.monotonic()
        self.assertIsNone(pipeline._target_down(self.eng))
        self.assertLess(time.monotonic() - started, 0.5)

    def test_a_target_out_of_scope_is_never_asked(self):
        # 192.0.2.1 (TEST-NET-1) drops packets: one attempt would take seconds
        self.eng.store.add("live", "http://192.0.2.1:9", "httpx")      # not in scope: ignored
        started = time.monotonic()
        self.assertIsNone(pipeline._target_down(self.eng, "http://192.0.2.1:9"))
        self.assertIsNone(pipeline._target_down(self.eng))
        self.assertLess(time.monotonic() - started, 1.0)

    def test_a_tool_that_sends_traffic_is_not_started_on_a_dead_target(self):
        dead = self._dead_url()
        with self.assertRaises(pipeline.TargetDown) as caught:
            pipeline._run_tool(self.eng, "wafw00f", "wafw00f {target}",
                               {"target": dead, "outfile": str(self.eng.out("waf.json"))})
        self.assertEqual(caught.exception.args[0], dead.split("//", 1)[1])
        self.assertFalse((self.eng.dir / "activity.log").exists())      # nothing reached the runner

    def test_a_dry_run_never_asks(self):
        dry = self._eng(dry=True)
        res, msg = pipeline._run_tool(dry, "wafw00f", "wafw00f {target}",
                                      {"target": self._dead_url(), "outfile": "waf.json"})
        self.assertIsNone(msg)
        self.assertTrue(res["dry_run"])

    def test_a_tool_that_sends_nothing_to_the_target_runs_regardless(self):
        self.eng.store.add("live", self._dead_url(), "httpx")
        res, msg = pipeline._run_tool(self.eng, "alterx", "true", {})
        self.assertIsNone(msg)
        self.assertEqual(res["rc"], 0)

    def test_the_stage_stops_and_is_marked_failed(self):
        def boom(eng, log):
            raise pipeline.TargetDown("127.0.0.1:3000")

        log = []
        with mock.patch.dict(pipeline.RUNNERS, {"discover": boom}):
            self.assertFalse(pipeline.run_stage(self.eng, "discover", log.append, force=True))
        self.assertEqual(self.eng.store.stage_status("discover"), "failed")
        self.assertEqual(log[-1], "[red]\\[discover] STOPPED:[/red] 127.0.0.1:3000 no longer accepts "
                                  "connections. Nothing more was sent to it. Look at the target before "
                                  "re-running this stage with --force.")

    def test_brackets_in_what_an_error_or_a_tool_said_survive_the_log(self):
        # the lines carry Rich's colour tags, and a bracket in the text itself is
        # taken for one: until v1.5 the stage name vanished from every FAILED line,
        # and so did the list in "ports must look like [80, 443]"
        log = []
        reason = "scope.yaml `ports` must look like [80, 443, 3000-3010]; got ['80; id']"
        with mock.patch.dict(pipeline.RUNNERS, {"active": lambda eng, log: reason}):
            self.assertFalse(pipeline.run_stage(self.eng, "active", log.append, force=True))
        console = Console(file=io.StringIO(), width=200)
        console.print(log[-1])
        self.assertIn(f"[active] FAILED: {reason}", console.file.getvalue())
        self.assertEqual(pipeline._plain("[::1]:3000"), "\\[::1]:3000")

    def test_a_stage_that_stops_is_run_again_next_time(self):
        # `failed`, not `done`: the next full run does not skip it
        self.eng.store.mark_stage("discover", "done")
        with mock.patch.dict(pipeline.RUNNERS, {"discover": lambda eng, log: None}):
            self.assertTrue(pipeline.run_stage(self.eng, "discover", lambda msg: None))   # skipped: done
            self.assertTrue(pipeline.run_stage(self.eng, "discover", lambda msg: None, force=True))
        self.assertEqual(self.eng.store.stage_status("discover"), "done")


class TestScripts(_Engagement):
    """The crawl stage downloads every script once, at the profile's rate, and the
    jsluice passes read the local copies (recon/js/)."""

    class Handler(_Handler):
        routes = {"/main.js": (200, "application/javascript", b"var a = 1;"),
                  "/app/x.js": (200, "application/javascript", b"var b = 2;"),
                  "/gone.js": (404, "text/plain", b"")}

    def setUp(self):
        super().setUp()
        self.eng = self._eng()

    def test_file_names_come_from_the_url(self):
        self.assertEqual(pipeline._script_name("http://host:3000/main.js"), "host_3000_main.js")
        self.assertEqual(pipeline._script_name("http://host/a/b/app.js"), "host_a__b__app.js")
        # a hashed bundle name stays a file name of a sane length, and two of them differ
        one = pipeline._script_name("http://host/" + "a" * 200 + ".js")
        two = pipeline._script_name("http://host/" + "b" * 200 + ".js")
        self.assertLessEqual(len(one), 120)
        self.assertTrue(one.endswith(".js"))
        self.assertNotEqual(one, two)

    def test_each_script_is_fetched_once_and_kept(self):
        with _server(self.Handler) as (base, hits):
            urls = [f"{base}/main.js", f"{base}/app/x.js", f"{base}/gone.js"]
            log = []
            files = pipeline._fetch_scripts(self.eng, log.append, urls)
            self.assertEqual(sorted(files), [f"{base}/app/x.js", f"{base}/main.js"])    # the 404 is not
            self.assertEqual(files[f"{base}/main.js"].read_bytes(), b"var a = 1;")
            self.assertTrue(files[f"{base}/main.js"].is_relative_to(self.eng.dir / "recon/js"))
            self.assertEqual(sorted(p for _, p in hits), ["/app/x.js", "/gone.js", "/main.js"])
            self.assertEqual(log[-1], "scripts: 2 on disk, 1 not fetched")
            self.assertTrue(any("answers 404" in line for line in log), log)
            # a second call fetches nothing that is on disk; the one that answered 404
            # is asked again — it may exist by then
            pipeline._fetch_scripts(self.eng, log.append, urls)
        self.assertEqual(sorted(p for _, p in hits), ["/app/x.js", "/gone.js", "/gone.js", "/main.js"])
        self.assertEqual(log[-1], "scripts: 2 on disk, 1 not fetched")

    def test_requests_are_spaced_by_the_engagements_rate(self):
        eng = self._eng("domain: 127.0.0.1\nrate_limit: 30\n", "paced")
        self.assertEqual(eng.rate, 30)                              # the profile's 150, capped
        with _server(self.Handler) as (base, hits):
            started = time.monotonic()
            pipeline._fetch_scripts(eng, [].append, [f"{base}/main.js", f"{base}/app/x.js"])
            elapsed = time.monotonic() - started
            self.assertEqual(len(hits), 2)
        self.assertGreaterEqual(elapsed, 2 / 30 - 0.01)              # two requests, a 30th of a second apart

    def test_a_redirect_out_of_scope_is_not_followed(self):
        class Elsewhere(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.server.hits.append((time.monotonic(), self.path))
                if self.path == "/r.js":
                    self.send_response(302)                            # to the same server, by a name
                    self.send_header("Location",                       # that is not in scope
                                     f"http://localhost:{self.server.server_port}/other.js")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"x")

        with _server(Elsewhere) as (base, hits):
            log = []
            files = pipeline._fetch_scripts(self.eng, log.append, [f"{base}/r.js"])
        self.assertEqual(files, {})
        self.assertEqual([p for _, p in hits], ["/r.js"])             # /other.js was never asked for
        self.assertTrue(any("answers 302" in line for line in log), log)

    def test_when_nothing_answers_the_stage_is_told_to_stop(self):
        dead = self._dead_url()
        with self.assertRaises(pipeline.TargetDown):
            pipeline._fetch_scripts(self.eng, [].append, [f"{dead}/a.js", f"{dead}/b.js", f"{dead}/c.js"])

    def test_an_address_whose_port_does_not_match_its_scheme_is_not_asked_for(self):
        # 13 Dec: `https://host:80/…`, from an archive. Nothing answers it as written,
        # and three of them in a row were taken for a target that had stopped answering
        host = "127.0.0.1"
        with _server(self.Handler) as (base, hits):
            log = []
            files = pipeline._fetch_scripts(self.eng, log.append,
                                            [f"https://{host}:80/a.js", f"http://{host}:443/b.js",
                                             f"{base}/main.js"])
        self.assertEqual(sorted(files), [f"{base}/main.js"])
        self.assertEqual([p for _, p in hits], ["/main.js"])            # neither wrong address was asked for
        self.assertIn("scripts: 2 address(es) whose port does not match their scheme "
                      "(https://…:80, http://…:443) are not asked for", log)

    def test_the_crawl_leaves_them_out_of_its_script_list_too(self):
        eng = self._eng(dry=True, name="dry")
        eng.store.add("live", "http://127.0.0.1", "httpx")
        eng.store.add("url", "https://127.0.0.1:80/app.js", "waymore")
        log = []
        self.assertIsNone(pipeline.crawl(eng, log.append))
        self.assertIn("js analysis: 1 address(es) whose port does not match their scheme are left out", log)
        self.assertIn("js analysis: no .js urls found yet", log)

    def test_addresses_that_cannot_be_fetched_do_not_stop_the_stage_while_the_host_answers(self):
        class Closing(http.server.BaseHTTPRequestHandler):
            """Closes the connection on three paths: nothing answers them, and the host is up."""

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.server.hits.append((time.monotonic(), self.path))
                if self.path.endswith("ok.js"):
                    body = b"var ok = 1;"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.close_connection = True
                    self.connection.close()

        with _server(Closing) as (base, hits):
            log = []
            files = pipeline._fetch_scripts(self.eng, log.append,
                                            [f"{base}/a.js", f"{base}/b.js", f"{base}/c.js", f"{base}/ok.js"])
        self.assertEqual(sorted(files), [f"{base}/ok.js"])
        self.assertEqual(files[f"{base}/ok.js"].read_bytes(), b"var ok = 1;")
        self.assertTrue(any("3 address(es) in a row could not be fetched, but 127.0.0.1:" in line
                            and "still accepts connections: going on" in line for line in log), log)
        self.assertEqual(log[-1], "scripts: 1 on disk, 3 not fetched")

    def test_a_dry_run_fetches_nothing(self):
        dry = self._eng(dry=True)
        log = []
        files = pipeline._fetch_scripts(dry, log.append, [f"{self._dead_url()}/main.js"])
        self.assertEqual(len(files), 1)                               # where it would be put
        self.assertFalse(next(iter(files.values())).exists())
        self.assertIn("would fetch 1 script file(s)", log[0])


_INDEX = b"<html><body><title>home</title></body></html>"


class _App(_Handler):
    """A single-page app: every route spelled as a path answers its index page."""
    HELP = b"<html><body><title>Help</title></body></html>"
    routes = {"/": (200, "text/html", _INDEX),
              "/address/edit": (200, "text/html", _INDEX),
              "/2fa/enter": (200, "text/html", _INDEX),
              "/track-result/new": (200, "text/html", _INDEX),
              "/faq": (200, "text/html", HELP),
              "/help": (200, "text/html", HELP),                            # the same page twice
              "/about": (200, "text/html", b"<html><body><title>About</title></body></html>"),
              "/api/Quantitys/": (200, "application/json", b'[{"id": 1}]'),
              "/api/Products/1": (200, "application/json", b'[{"id": 2}]'),
              "/api/Products/2": (200, "application/json", b'[{"id": 2}]'),
              "/ftp/": (200, "text/html", b"<title>Listing directory /ftp</title>"),
              "/gone": (404, "text/html", b"not found")}
    PATHS = ["/address/edit", "/2fa/enter", "/track-result/new", "/faq", "/help", "/about",
             "/api/Quantitys/", "/api/Products/1", "/api/Products/2", "/ftp/", "/gone"]


class _AppBroken(_App):
    """testasp.vulnweb.com: the front page answers 500, and its endpoints are pages."""
    routes = {**_App.routes,
              "/": (500, "text/html", b"error"),
              "/address/edit": (200, "text/html", b"<title>edit</title>"),
              "/2fa/enter": (200, "text/html", b"<title>2fa</title>"),
              "/track-result/new": (200, "text/html", b"<title>track</title>")}


class TestCrawlPages(_Engagement):
    """What the crawler is started from, and how. On 16 Dec, on Juice Shop, 90 known
    endpoints were given to the headless crawler as they stood — the app's routes spelled
    as paths, which it answers with its index page; its API; files off a listing — in one
    run: to its 1,800 s ceiling. Beyond what the front page alone gives in 5 s they led to
    152 polling addresses, the same eight script files per page, and two names off a
    listing. And with a second page the click phases of the two ran on for minutes, on
    their own too: 186 s for one listing."""

    def _crawl(self, handler=None, runner=None, said=None, profile=None, **kw):
        """The crawl stage, with only the crawler selected, on an engagement whose store
        holds the server's paths as addresses. Returns what the stage said, and what the
        crawler was started from, as [(page, seconds it was given)], in order. `runner`
        replaces the one that only renders; `said` collects what the tool runner prints."""
        eng = self._eng(**kw)
        pipeline.only_tools(eng, ["katana"])
        eng.profile = {**eng.profile, **(profile or {})}
        started_from = []
        render = runner or (lambda tool, template, subs, timeout=1800: {"tool": tool, "rc": 0, "secs": 0})

        def run(tool, template, subs, timeout=1800):
            started_from.append((Path(subs["infile"]).read_text().strip(), timeout))
            return {**render(tool, template, subs, timeout), "tool": tool, "cmd": template.format(**subs)}
        if not kw.get("dry"):
            eng.runner.run = run
        handler = handler or _App
        log, started = [], time.monotonic()
        with _server(handler) as (base, hits):
            eng.store.add("live", base, "httpx", {"status": 200})
            for path in handler.PATHS:
                eng.store.add("url", base + path, "waymore")
            with mock.patch.object(pipeline, "_LOG", (said if said is not None else []).append):
                pipeline.crawl(eng, log.append)
            took = time.monotonic() - started
            asked = sorted(p for _, p in hits)
        return eng, base, started_from, log, asked, took

    def test_the_front_page_in_disguise_is_not_given_to_the_crawler(self):
        eng, base, started_from, log, asked, _ = self._crawl()
        pages = [page for page, _ in started_from]
        self.assertEqual(pages, [base, f"{base}/about", f"{base}/faq"])
        for not_a_page in ("/address/edit", "/help", "/api/Quantitys/", "/ftp/", "/gone"):
            self.assertNotIn(f"{base}{not_a_page}", pages, not_a_page)
        # the index page under another name, a page another of them answers, JSON, a
        # listing (the discover stage reads it without clicking its files), and gone
        self.assertEqual(asked, sorted(["/"] + _App.PATHS))       # each once, the front page once
        self.assertTrue(any(line.startswith("crawl: 11 known endpoint(s) asked for once (") and
                            "3 answer what the front page answers and are not pages of their own, "
                            "1 answer what another of them answers, 1 not served any more, "
                            "3 answer something that is not a page (JSON, text, a file), "
                            "1 is a directory listing, which the discover stage reads without clicking "
                            "their files, 2 page(s) of their own → 2 given to the crawler as starting pages"
                            in line for line in log), log)

    def test_nothing_is_told_apart_on_a_host_whose_front_page_is_not_served(self):
        eng, base, started_from, log, asked, _ = self._crawl(_AppBroken)
        pages = sorted(f"{base}{p}" for p in _AppBroken.PATHS
                       if not p.startswith("/api/") and p not in ("/gone", "/ftp/"))
        self.assertEqual([page for page, _ in started_from], [base] + pages)
        self.assertTrue(any("127.0.0.1:" in line and "'s front page answers 500, so its 6 are given untold apart"
                            in line for line in log), log)

    def test_a_dry_run_asks_nothing(self):
        eng, base, started_from, log, asked, _ = self._crawl(dry=True)
        self.assertEqual(asked, [])
        self.assertEqual([t for t, _ in self._runs(eng)], ["katana"])        # one command, rendered
        self.assertEqual((eng.dir / "recon/_crawl_001.txt").read_text(), base + "\n")
        self.assertIn("crawl: (dry-run) the crawler is started once per page: 12 page(s), 60 s each", log)

    def test_at_most_a_cap_per_host_is_given(self):
        class Many(_App):
            routes = {"/": (200, "text/html", _INDEX),
                      **{f"/page/{i}": (200, "text/html", f"<title>page {i}</title>".encode())
                         for i in range(pipeline._CRAWL_SEEDS_MAX + 20)}}
            PATHS = [f"/page/{i}" for i in range(pipeline._CRAWL_SEEDS_MAX + 20)]

        eng, base, started_from, log, asked, _ = self._crawl(Many)
        self.assertEqual(len(started_from), 1 + pipeline._CRAWL_SEEDS_MAX)
        self.assertEqual(len(asked), 1 + pipeline._CRAWL_SEEDS_MAX + 20)     # each was still asked once
        self.assertTrue(any(line.startswith("crawl: 60 known endpoint(s) asked for once (") and
                            f"60 page(s) of their own → {pipeline._CRAWL_SEEDS_MAX} given to the crawler as "
                            f"starting pages, 20 more than {pipeline._CRAWL_SEEDS_MAX} per host are not" in line
                            for line in log), log)

    def test_requests_are_spaced_by_the_engagements_rate(self):
        eng, base, started_from, log, asked, took = self._crawl(scope_yaml="domain: 127.0.0.1\nrate_limit: 30\n",
                                                                name="paced")
        self.assertEqual(len(asked), 12)                              # the front page and eleven endpoints
        self.assertGreaterEqual(took, 11 / 30 - 0.01)

    def test_nothing_is_asked_when_the_crawler_does_not_run(self):
        # the JavaScript passes alone; a profile that sends no traffic; switched off in
        # tools.yaml; not installed
        eng = self._eng()
        pipeline.only_tools(eng, ["jsluice-strings"])
        eng.runner.run = lambda tool, template, subs, timeout=1800: \
            {"tool": tool, "cmd": template.format(**subs), "rc": 0, "secs": 0}
        with _server(_App) as (base, hits):
            eng.store.add("live", base, "httpx", {"status": 200})
            for path in _App.PATHS:
                eng.store.add("url", base + path, "waymore")
            pipeline.crawl(eng, [].append)
            self.assertEqual(hits, [])
        for profile, setup, line in (("stealth", None, "katana: skipped (stealth profile)"),
                                     ("quick", "disabled", "katana: skipped (a reason in tools.yaml)"),
                                     ("quick", "missing", "skip katana: katana not found")):
            eng = self._eng(profile=profile)
            pipeline.only_tools(eng, ["katana"])
            if setup == "disabled":
                eng.tools["katana"]["disabled"] = "a reason in tools.yaml"
            if setup == "missing":
                eng.runner.have = staticmethod(lambda bin_: False)
            log = []
            with _server(_App) as (base, hits):
                eng.store.add("live", base, "httpx", {"status": 200})
                for path in _App.PATHS:
                    eng.store.add("url", base + path, "waymore")
                pipeline.crawl(eng, log.append)
                self.assertEqual(hits, [], (profile, setup))
            self.assertIn(line, log)

    def test_when_the_host_has_stopped_answering_the_stage_is_told_to_stop(self):
        dead = self._dead_url()
        eng = self._eng()
        pipeline.only_tools(eng, ["katana"])
        eng.store.add("live", dead, "httpx", {"status": 200})
        eng.store.add("url", f"{dead}/address/edit", "waymore")
        with self.assertRaises(pipeline.TargetDown):
            pipeline.crawl(eng, [].append)

    def test_the_crawler_is_started_once_per_page_the_front_pages_first(self):
        eng, base, started_from, log, asked, _ = self._crawl()
        self.assertEqual(started_from, [(base, 60), (f"{base}/about", 60), (f"{base}/faq", 60)])
        self.assertEqual(log[-1], "katana: +0 urls from 3 page(s) (0 dropped)")
        # each run has a list of its own, with that one page
        self.assertEqual(sorted(p.name for p in (eng.dir / "recon").glob("_crawl_*.txt")),
                         ["_crawl_001.txt", "_crawl_002.txt", "_crawl_003.txt"])
        self.assertEqual((eng.dir / "recon/_crawl_002.txt").read_text(), f"{base}/about\n")

    def test_a_page_that_uses_its_time_keeps_what_it_found_and_it_is_no_tool_problem(self):
        # Juice Shop, 16 Dec: a page the click phase runs on for minutes. It is given a
        # time; what it found by then is kept, and that is the design, not a failure.
        def runner(tool, template, subs, timeout=1800):
            page = Path(subs["infile"]).read_text().strip()
            if page.endswith("/about"):
                Path(subs["outfile"]).write_text(page + "/from-the-click-phase\n")
                return {"rc": -1, "error": "timeout", "secs": timeout}
            return {"rc": 0, "secs": 6}

        pipeline.reset_warnings()
        said = []
        eng, base, started_from, log, asked, _ = self._crawl(runner=runner, said=said)
        self.assertIn(f"  [yellow]katana {base}/about: used its 60s; what it found by then is kept[/yellow]", said)
        self.assertIn(f"  [green]✓[/green] katana [{base}] (6s)", said)
        self.assertEqual(pipeline.WARNINGS, [])
        self.assertEqual([page for page, _ in started_from], [base, f"{base}/about", f"{base}/faq"])
        self.assertEqual(log[-1], "katana: +1 urls from 3 page(s) (0 dropped); "
                                  "1 used the time it was given and kept what was found by then")

    def test_pages_that_do_not_fit_under_the_ceiling_are_named(self):
        def runner(tool, template, subs, timeout=1800):
            return {"rc": -1, "error": "timeout", "secs": timeout}

        eng, base, started_from, log, asked, _ = self._crawl(runner=runner, profile={"caps": {"katana": 100}})
        self.assertEqual(started_from, [(base, 60), (f"{base}/about", 40)])     # the last one gets what is left
        self.assertIn("crawl: 1 page(s) are not crawled in this run: the crawler's ceiling of 100 s is used", log)

    def test_the_profile_says_how_long_a_page_is_given(self):
        eng, base, started_from, log, asked, _ = self._crawl(profile={"katana_time": 20})
        self.assertEqual([seconds for _, seconds in started_from], [20, 20, 20])

    def test_a_run_that_fails_is_a_tool_problem(self):
        def runner(tool, template, subs, timeout=1800):
            if Path(subs["infile"]).read_text().strip().endswith("/about"):
                return {"rc": 1, "secs": 3, "stderr_tail": "[ERR] could not start the browser"}
            return {"rc": 0, "secs": 6}

        pipeline.reset_warnings()
        eng, base, started_from, log, asked, _ = self._crawl(runner=runner)
        self.assertEqual(pipeline.WARNINGS,
                         [f"katana: exit code 1 on {base}/about after 3s → [ERR] could not start the browser"])
        self.assertEqual([page for page, _ in started_from],   # the page after it is still crawled
                         [base, f"{base}/about", f"{base}/faq"])


SCRIPT = (b'fetch("/api/v2/items?limit=10");\n'
          b'this.http.post(this.hostServer + "/api/v2/orders", {a: 1});\n'
          b'const apiKey = "AKIAIOSFODNN7EXAMPLE"; var x = "https://cdn.other.com/app.min.js";\n')


class TestScopeWhereListsAreBuilt(_Engagement):
    """The store is checked when something enters it, and again wherever a stage
    builds a list from it. On 13 Dec an engagement narrowed to one host still asked
    for 171 script addresses of four others, from what its store held from before."""

    SCOPE = ("# narrowed after the passive stage: the store still holds the four others\n"
             "domain: honda.test\nin_scope:\n  domains: [one.honda.test]\n")

    def _narrowed(self, **kw):
        eng = self._eng(self.SCOPE, **kw)
        eng.store.add("live", "http://one.honda.test", "httpx")
        eng.store.add("live", "http://four.honda.test", "httpx")
        eng.store.add("url", "http://one.honda.test/app.js", "katana")
        eng.store.add("url", "http://four.honda.test/old.js", "waymore")
        eng.store.add("url", "http://four.honda.com/x.js", "waymore")
        eng.store.add("url", "http://four.honda.test/search?q=1", "waymore")
        return eng

    def test_the_crawl_lists_only_the_scripts_the_scope_allows(self):
        eng = self._narrowed(dry=True)
        log = []
        self.assertIsNone(pipeline.crawl(eng, log.append))
        self.assertIn("left alone: 1 live host(s) outside the scope: http://four.honda.test", log)
        # four addresses of the store: one live host and three URLs
        self.assertIn("js analysis: 4 address(es) outside the scope are left out", log)
        self.assertIn("scripts: (dry-run) would fetch 1 script file(s); 0 already on disk", log)

    def test_nothing_is_downloaded_from_outside_the_scope(self):
        eng = self._narrowed()
        with _server(TestScripts.Handler) as (base, hits):     # stands for a host outside the scope
            log = []
            self.assertEqual(pipeline._fetch_scripts(eng, log.append, [f"{base}/main.js", f"{base}/gone.js"]), {})
        self.assertEqual(hits, [])                              # not even the one that would 404
        self.assertEqual(log, ["scripts: 2 address(es) outside the scope are not asked for", "scripts: 0 on disk"])

    def test_arsenals_own_requests_stop_at_the_scope(self):
        from arsenal import web
        eng = self._narrowed()
        with _server(TestScripts.Handler) as (base, hits):
            for url in (f"{base}/main.js", "http://four.honda.test/main.js"):
                with self.assertRaises(web.OutOfScope, msg=url):
                    web.get(eng, url)
        self.assertEqual(hits, [])

    def test_no_stage_works_on_a_live_host_outside_the_scope(self):
        eng = self._eng(self.SCOPE, dry=True)
        eng.store.add("live", "http://four.honda.test", "httpx")
        log = []
        self.assertEqual(pipeline.crawl(eng, log.append), "no live hosts to crawl (run the active stage first)")
        self.assertEqual(pipeline.discover(eng, log.append),
                         "no live hosts to discover content on (run the active stage first)")
        self.assertEqual(pipeline.scan(eng, log.append), "no live hosts to scan (run the active stage first)")
        self.assertEqual(log, ["left alone: 1 live host(s) outside the scope: http://four.honda.test",
                              "crawl: no live hosts (run active first)",
                              "left alone: 1 live host(s) outside the scope: http://four.honda.test",
                              "discover: no live hosts",
                              "left alone: 1 live host(s) outside the scope: http://four.honda.test",
                              "scan: no live hosts"])
        self.assertEqual(self._runs(eng), [])


class TestJsPassesEndToEnd(_Engagement):
    """The crawl stage's JavaScript passes, run for real with the commands from
    tools.yaml against a throwaway server: one download, four passes, a store."""

    class Handler(_Handler):
        routes = {"/app/main.js": (200, "application/javascript", SCRIPT)}

    @unittest.skipUnless(shutil.which("jsluice"), "jsluice not installed")
    def test_every_pass_runs_on_one_download(self):
        with _server(self.Handler) as (base, hits):
            eng = self._eng()
            eng.store.add("live", base, "httpx")
            eng.store.add("url", f"{base}/app/main.js", "katana")
            eng.store.add("url", f"{base}/app/main.js?v=2", "katana")      # a cache-buster: one file
            self.assertEqual(pipeline.only_tools(eng, ["jsluice", "jsluice-strings",
                                                       "jsluice-methods", "jsluice-secrets"]), ["crawl"])
            self.assertTrue(pipeline.run_stage(eng, "crawl", lambda msg: None))
            self.assertEqual([p for _, p in hits], ["/app/main.js"])
            # four of the stage's tools: katana has not run, so this is not the stage
            self.assertIsNone(eng.store.stage_status("crawl"))
            # a pass can be run again without touching the target: the copy is on disk
            eng.selected = {"jsluice-secrets"}
            log = []
            self.assertTrue(pipeline.run_stage(eng, "crawl", log.append, force=True))
            self.assertEqual([p for _, p in hits], ["/app/main.js"])
            self.assertIn("scripts: 1 on disk", log)
        # endpoints: `jsluice urls` reports a root-relative path when it is passed
        # as a plain string (the fetch call); the strings pass finds every path.
        # (The script's own URL was put in the store by the test, as a crawler would.)
        found = [r for r in eng.store.rows("url") if not r["value"].startswith(f"{base}/app/main.js")]
        self.assertEqual([(r["value"], r["tools"]) for r in found], [
            (f"{base}/api/v2/items?limit=10", ["jsluice", "jsluice-strings"]),
            (f"{base}/api/v2/orders", ["jsluice", "jsluice-strings"])])
        # the address on another host is not the target's: dropped by the scope guard
        self.assertEqual((eng.dir / "out_of_scope.log").read_text().count("cdn.other.com"), 1)
        self.assertEqual([(r["value"], r["data"]["methods"]) for r in eng.store.rows("endpoint")], [
            (f"{base}/api/v2/items?limit=10", ["GET"]), (f"{base}/api/v2/orders", ["POST"])])
        # the kind of secret and the script it is in — never the value
        self.assertEqual([r["value"] for r in eng.store.rows("secret")],
                         [f"AWSAccessKey in {base}/app/main.js"])
        self.assertNotIn("AKIA", json.dumps(eng.store.rows("secret")))
        self.assertTrue((eng.dir / "recon/js/_manifest.tsv").exists())


# ---- directory listings --------------------------------------------------------
# Reduced from the real pages at /ftp and /ftp/quarantine on Juice Shop
# (serve-index): same titles, same link shapes.
JUICE_FTP = (b"<!DOCTYPE html><html><head><meta charset='utf-8'> <title>listing directory /ftp</title>"
             b"</head><body><h1><a href=\".\">~</a> / <a href=\"ftp\">ftp</a></h1>"
             b"<ul id=\"files\" class=\"view-tiles\">"
             b"<li><a href=\"ftp/quarantine\" class=\"icon icon-directory\" title=\"quarantine\">"
             b"<span class=\"name\">quarantine</span></a></li>"
             b"<li><a href=\"ftp/package.json.bak\" class=\"icon icon-default\" title=\"package.json.bak\">"
             b"<span class=\"name\">package.json.bak</span></a></li>"
             b"<li><a href=\"ftp/acquisitions.md\" class=\"icon icon-text\" title=\"acquisitions.md\">"
             b"<span class=\"name\">acquisitions.md</span></a></li></ul></body></html>")
JUICE_QUARANTINE = (b"<html><head><title>listing directory /ftp/quarantine</title></head><body>"
                    b"<h1><a href=\"./..\">~</a> / <a href=\".\">ftp</a> / <a href=\"quarantine\">quarantine</a>"
                    b"</h1><ul id=\"files\">"
                    b"<li><a href=\".\" title=\"..\">..</a></li>"
                    b"<li><a href=\"quarantine/secret.bak\" title=\"secret.bak\">"
                    b"<span class=\"name\">secret.bak</span></a></li>"
                    b"<li><a href=\"quarantine/hidden/\" class=\"icon icon-directory\" title=\"hidden\">"
                    b"<span class=\"name\">hidden</span></a></li></ul></body></html>")
APACHE = (b"<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>"
          b"<table><tr><th><img src=\"/icons/blank.gif\" alt=\"[ICO]\"></th>"
          b"<th><a href=\"?C=N;O=D\">Name</a></th></tr>"
          b"<tr><td><img src=\"/icons/back.gif\" alt=\"[DIR]\"></td>"
          b"<td><a href=\"/\">Parent Directory</a></td></tr>"
          b"<tr><td><img src=\"/icons/folder.gif\" alt=\"[DIR]\"></td><td><a href=\"backup/\">backup/</a>"
          b"</td></tr>"
          b"<tr><td><img src=\"/icons/compressed.gif\" alt=\"[   ]\"></td>"
          b"<td><a href=\"old.tgz\">old.tgz</a></td></tr></table></body></html>")
PY_LISTING = (b"<!DOCTYPE HTML><html><head><title>Directory listing for /</title></head><body>"
              b"<h1>Directory listing for /</h1><hr><ul>"
              b"<li><a href=\"cgi-bin/\">cgi-bin/</a></li><li><a href=\"src/\">src/</a></li>"
              b"</ul><hr></body></html>")
SPA_INDEX = (b"<!DOCTYPE html><html><head><title>OWASP Juice Shop</title></head><body><app-root/>"
             b"<script src=\"/main.js\"></script><script src=\"/polyfills.js\"></script>"
             b"<link href=\"/styles.css\" rel=\"stylesheet\"></body></html>")


class _ListingSite(_Handler):
    """A single-page application with one open directory, /ftp, that shows a
    directory of its own — and an API path that answers 404 like any unknown path."""
    routes = {"/": (200, "text/html", SPA_INDEX),
              "/ftp": (200, "text/html", JUICE_FTP),
              "/ftp/quarantine": (200, "text/html", JUICE_QUARANTINE),
              "/api/Users": (404, "application/json", b'{"error": "not found"}')}


class TestListings(_Engagement):
    """Asking the paths already known for a live host whether they list their
    directory. A fuzzer cannot: on Juice Shop /ftp answered like two dozen other
    paths while being the one that shows its files."""

    def setUp(self):
        super().setUp()
        self.eng = self._eng()

    def test_what_counts_as_a_listing(self):
        for page in (JUICE_FTP, APACHE, PY_LISTING,
                     b"<html><head><title>Directory Listing For /</title></head><body></body></html>",
                     # no title: the shape every listing has — directories, and a way up
                     b"<a href=\"../\">Parent Directory</a><a href=\"a/\">a/</a>"
                     b"<a href=\"b/\">b/</a><a href=\"c/\">c/</a>"):
            self.assertTrue(pipeline._is_listing(page.decode()), page[:60])
        for page in (SPA_INDEX, b"", b"<title>Index of terms</title>",
                     # a documentation index that links to directories by absolute path
                     b"<title>Index of terms</title><a href=\"/guides/a/\">a</a>"
                     b"<a href=\"/guides/b/\">b</a><a href=\"/guides/c/\">c</a>",
                     # relative directories but no way up: a tag cloud
                     b"<a href=\"linux/\">linux</a><a href=\"python/\">python</a>"
                     b"<a href=\"go/\">go</a>"):
            self.assertFalse(pipeline._is_listing(page.decode()), page[:60])

    def test_entries_are_names_and_directories_keep_a_slash(self):
        # the breadcrumb's link to the directory itself (<a href="ftp">ftp</a>) is not an entry
        self.assertEqual(pipeline._listing_entries(JUICE_FTP.decode(), "http://target.com/ftp"),
                         ["quarantine/", "package.json.bak", "acquisitions.md"])
        self.assertEqual(pipeline._listing_entries(APACHE.decode(), "http://target.com/files/"),
                         ["backup/", "old.tgz"])
        self.assertEqual(pipeline._listing_entries(PY_LISTING.decode(), "http://target.com/"),
                         ["cgi-bin/", "src/"])
        # the real page one level down: its breadcrumb's root link ("./..") and its
        # way-up row (href=".") are not entries either
        self.assertEqual(pipeline._listing_entries(JUICE_QUARANTINE.decode(), "http://target.com/ftp/quarantine"),
                         ["secret.bak", "hidden/"])
        body = "".join(f"<a href=\"f{i}.txt\">f{i}.txt</a>" for i in range(30))
        self.assertEqual(len(pipeline._listing_entries(body, "http://target.com/")), 15)

    def test_which_paths_are_asked(self):
        base = "http://127.0.0.1:3000"
        add = self.eng.store.add
        add("url", f"{base}/ftp", "ffuf", {"status": 200})              # what a fuzzer found
        add("url", f"{base}/login", "jsluice-strings")
        add("url", f"{base}/api/Users", "jsluice-strings")
        add("url", f"{base}/api/Challenges/", "jsluice-strings")
        add("url", f"{base}/api/Challenges", "katana")                  # the same path
        add("url", f"{base}/rest/products/search?q=x", "katana")        # its query dropped
        for dropped in (f"{base}/",                                   # the front page
                        f"{base}/main.js", f"{base}/api-docs/api.yaml",  # files
                        f"{base}/socket.io/?EIO=4",                    # a transport handshake
                        f"{base}/showthread.asp?id=1%3Cscript%3E",      # a payload
                        f"{base}/%7B%7Bhref%7D%7D"):                   # a template left in a path
            add("url", dropped, "gau")
        add("url", "http://other.com/ftp", "gau")                      # not a live host
        self.assertEqual(pipeline._listing_candidates(self.eng, [base]), [
            f"{base}/ftp",                        # what a fuzzer found goes first: it exists
            f"{base}/login", f"{base}/api/Users", f"{base}/api/Challenges",
            f"{base}/rest/products/search"])      # then the shorter paths

    def test_a_listing_is_found_on_a_path_that_was_already_known(self):
        with _server(_ListingSite) as (base, hits):
            self.eng.store.add("live", base, "httpx")
            self.eng.store.add("url", f"{base}/ftp", "ffuf", {"status": 200})
            self.eng.store.add("url", f"{base}/api/Users", "jsluice-strings")
            self.eng.store.add("url", f"{base}/", "katana")
            log = []
            pipeline._listings(self.eng, log.append)
            asked = [p for _, p in hits]
        rows = self.eng.store.rows("listing")
        self.assertEqual([r["value"] for r in rows], [f"{base}/ftp", f"{base}/ftp/quarantine"])
        self.assertEqual([r["tools"] for r in rows], [["listing"], ["listing"]])
        ftp = rows[0]["data"]
        self.assertEqual((ftp["status"], ftp["title"]), (200, "listing directory /ftp"))
        self.assertEqual(ftp["entries"], ["quarantine/", "package.json.bak", "acquisitions.md"])
        self.assertEqual(rows[1]["data"]["entries"], ["secret.bak", "hidden/"])
        self.assertEqual(log[-1], "listings: 2 directory listing(s) among 4 path(s) asked")
        # each path once; the directory the first listing shows was asked too, and so
        # was the one that shows — and nothing listed was downloaded
        self.assertEqual(asked, ["/ftp", "/api/Users", "/ftp/quarantine", "/ftp/quarantine/hidden/"])
        self.assertTrue(any("directory listing: " + f"{base}/ftp (quarantine/, package.json.bak" in l
                            for l in log), log)

    def test_a_page_that_answers_with_an_error_is_not_a_listing(self):
        class Site(_Handler):
            routes = {}

        with _server(Site) as (base, hits):
            self.eng.store.add("live", base, "httpx")
            self.eng.store.add("url", f"{base}/old", "ffuf", {"status": 200})
            log = []
            pipeline._listings(self.eng, log.append)
        self.assertEqual(self.eng.store.rows("listing"), [])
        self.assertEqual(log[-1], "listings: 0 directory listing(s) among 1 path(s) asked")

    def test_the_requests_obey_the_engagements_rate(self):
        eng = self._eng("domain: 127.0.0.1\nrate_limit: 30\n", "paced")
        with _server(_ListingSite) as (base, hits):
            eng.store.add("live", base, "httpx")
            eng.store.add("url", f"{base}/ftp", "ffuf", {"status": 200})
            started = time.monotonic()
            pipeline._listings(eng, [].append)
            elapsed = time.monotonic() - started
            self.assertEqual(len(hits), 3)                          # /ftp, /ftp/quarantine, …/hidden/
        self.assertGreaterEqual(elapsed, 2 / 30 - 0.01)

    def test_a_dry_run_asks_nothing(self):
        dry = self._eng(dry=True)
        dry.store.add("live", "http://127.0.0.1:9", "httpx")
        dry.store.add("url", "http://127.0.0.1:9/ftp", "ffuf", {"status": 200})
        log = []
        pipeline._listings(dry, log.append)
        self.assertEqual(log, ["listings: (dry-run) would ask 1 path(s)"])

    def test_when_nothing_answers_the_stage_is_told_to_stop(self):
        dead = self._dead_url()
        self.eng.store.add("live", dead, "httpx")
        for path in ("/a", "/b", "/c"):
            self.eng.store.add("url", f"{dead}{path}", "ffuf", {"status": 200})
        with self.assertRaises(pipeline.TargetDown):
            pipeline._listings(self.eng, [].append)

    def test_nothing_to_ask(self):
        log = []
        pipeline._listings(self.eng, log.append)
        self.assertEqual(log, ["listings: no directory-like paths known yet"])

    def test_it_is_a_step_of_the_discover_stage_and_can_be_run_alone(self):
        with _server(_ListingSite) as (base, hits):
            self.eng.store.add("live", base, "httpx")
            self.eng.store.add("url", f"{base}/ftp", "ffuf", {"status": 200})
            self.assertEqual(pipeline.only_tools(self.eng, ["listing"]), ["discover"])
            log = []
            self.assertTrue(pipeline.run_stage(self.eng, "discover", log.append))
        # no tool of the stage ran, and one line says so — not one line per tool
        self.assertEqual(self._runs(self.eng), [])
        self.assertIn("only listing: the other tools of this stage are not run", log)
        self.assertFalse([l for l in log if "not selected" in l], log)
        self.assertEqual([r["value"] for r in self.eng.store.rows("listing")],
                         [f"{base}/ftp", f"{base}/ftp/quarantine"])
        # one tool is not the stage: marked `done`, the next full run would skip it,
        # and with it every tool that did not run
        self.assertIsNone(self.eng.store.stage_status("discover"))
        self.assertIn("\\[discover] not marked done: only listing of its tools ran. A full run runs the "
                      "rest of the stage.", log)


class TestNucleiSelection(unittest.TestCase):
    """Which templates the scan stage runs is the profile's choice (profiles.yaml:
    nuclei). The choice becomes part of a command line."""

    @staticmethod
    def _eng(profile, scope=None):
        return type("Eng", (), {"profile": profile, "scope_cfg": scope or {}})()

    def setUp(self):
        # an empty templates directory of its own: what a profile selects is tested
        # here, not what this machine has installed. With the real templates, those
        # that send a request to another host are left out as well
        # (TestTemplatesThatLeaveTheTarget).
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name in ("http/exposures", "http/misconfiguration", "http/technologies",
                     "http/vulnerabilities", "http/miscellaneous", "http/cnvd",
                     "http/exposed-panels", "http/default-logins", "http/takeovers",
                     "http/token-spray", "http/credential-stuffing", "http/osint"):
            (Path(tmp.name) / name).mkdir(parents=True)
        for patch in (mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_DIRECTORY": ""}),
                      mock.patch.object(pipeline, "_NUCLEI_ROOTS", (Path(tmp.name),))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_quick_standard_and_deep(self):
        quick = config.load_profiles()["quick"]
        standard = config.load_profiles()["standard"]
        deep = config.load_profiles()["deep"]
        self.assertEqual(pipeline.nuclei_args(self._eng(quick)),
                         "-t http/exposures,http/misconfiguration,http/technologies")
        self.assertEqual(pipeline.nuclei_args(self._eng(standard)),
                         "-t " + ",".join(standard["nuclei"]["templates"]))
        self.assertEqual(pipeline.nuclei_args(self._eng(deep)),
                         "-t http -et http/token-spray,http/credential-stuffing,http/osint")
        # the three folders that do not test the target are in no set
        for profile in config.load_profiles().values():
            self.assertNotIn("http/token-spray", profile["nuclei"]["templates"])
            self.assertNotIn("http/credential-stuffing", profile["nuclei"]["templates"])

    def test_deep_leaves_out_what_does_not_test_the_target(self):
        templates, exclude = pipeline.nuclei_selection(self._eng(config.load_profiles()["deep"]))
        self.assertEqual((templates, exclude),
                         (["http"], ["http/token-spray", "http/credential-stuffing", "http/osint"]))

    def test_a_profile_without_a_set_gets_nucleis_automatic_mode(self):
        self.assertEqual(pipeline.nuclei_args(self._eng({})), "-as")
        self.assertEqual(pipeline.nuclei_set_label(self._eng({})), "automatic mode")

    def test_the_set_must_exist_under_the_templates_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "http/exposures").mkdir(parents=True)
            (root / "http/exposures/x.yaml").write_text("id: x")
            no_env = mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_DIRECTORY": ""})
            roots = mock.patch.object(pipeline, "_NUCLEI_ROOTS", (root,))
            with no_env, roots:
                self.assertEqual(pipeline.nuclei_args(self._eng({"nuclei": {"templates": ["http/exposures"]}})),
                                 "-t http/exposures")
                with self.assertRaises(ValueError) as caught:
                    pipeline.nuclei_args(self._eng({"nuclei": {"templates": ["http/exposures", "http/nope"]}}))
        self.assertIn("'http/nope' is not under", str(caught.exception))
        self.assertIn(str(root), str(caught.exception))

    def test_anything_that_is_not_a_folder_under_the_templates_is_refused(self):
        for bad in ("http/x;id", "http/$(id)", "http/a b", "", "-as", "http/../../etc", "./http",
                    "http//x", "http/./x", "../http"):
            with self.assertRaises(ValueError, msg=bad):
                pipeline.nuclei_args(self._eng({"nuclei": {"templates": [bad]}}))
        with self.assertRaises(ValueError):
            pipeline.nuclei_args(self._eng({"nuclei": {"templates": ["http"], "exclude": ["x;id"]}}))
        # a folder written with a leading slash is the same folder
        self.assertEqual(pipeline.nuclei_args(self._eng({"nuclei": {"templates": ["/http/exposures/"]}})),
                         "-t http/exposures")

    def test_an_engagement_takes_out_templates_of_its_own(self):
        # scope.yaml: nuclei: {exclude: [http/default-logins]} — what no profile may run
        # on this target. Until 16 Dec that took a copy of the templates and two variables
        standard = config.load_profiles()["standard"]
        scope = {"nuclei": {"exclude": ["http/default-logins"]}}
        self.assertEqual(pipeline.nuclei_args(self._eng(standard, scope)),
                         "-t " + ",".join(standard["nuclei"]["templates"]) + " -et http/default-logins")
        self.assertEqual(pipeline.nuclei_set_label(self._eng(standard, scope)),
                         " + ".join(standard["nuclei"]["templates"]) + ", minus http/default-logins")
        # in automatic mode as well
        self.assertEqual(pipeline.nuclei_args(self._eng({}, scope)), "-as -et http/default-logins")
        self.assertEqual(pipeline.nuclei_set_label(self._eng({}, scope)),
                         "automatic mode, minus http/default-logins")
        # and after the profile's own
        self.assertEqual(pipeline.nuclei_args(self._eng(config.load_profiles()["deep"], scope)),
                         "-t http -et http/token-spray,http/credential-stuffing,http/osint,http/default-logins")
        # one entry may be written without brackets
        self.assertEqual(pipeline.nuclei_own_exclusions(
            self._eng({}, {"nuclei": {"exclude": "http/default-logins"}})), ["http/default-logins"])

    def test_an_exclusion_that_matches_nothing_fails_instead_of_being_ignored(self):
        # nuclei ignores it (16 Dec, in listing mode: a folder that is not there, and
        # 5,973 of 5,973 templates still listed): so a misspelt one is found here
        for bad, said in (("http/default-login", "is not under"),
                          ("http/../../etc", "is not a template folder or file"),
                          ("http/x;id", "is not a template folder or file")):
            with self.assertRaises(ValueError, msg=bad) as caught:
                pipeline.nuclei_args(self._eng({}, {"nuclei": {"exclude": [bad]}}))
            self.assertIn(f"scope.yaml `nuclei.exclude`: {bad!r} {said}", str(caught.exception))
        for own in ("yes", [1], {"exclude": 5}):
            with self.assertRaises(ValueError, msg=repr(own)):
                pipeline.nuclei_own_exclusions(self._eng({}, {"nuclei": own}))


def _nuclei_finding(matcher=None):
    """A nuclei v3.11.1 `-jsonl` line: the missing-security-headers template on
    http://target.com/, one per missing header."""
    line = {"template": "http/misconfiguration/http-missing-security-headers.yaml",
            "template-id": "http-missing-security-headers", "host": "target.com",
            "matched-at": "http://target.com/",
            "info": {"name": "HTTP Missing Security Headers", "severity": "info", "tags": ["misconfig"]}}
    if matcher:
        line["matcher-name"] = matcher
    return json.dumps(line)


class TestNucleiStage(_Engagement):

    def setUp(self):
        super().setUp()
        # the profile's own selection, on an empty templates directory: with the real
        # templates a few are left out because they leave the target
        # (TestTemplatesThatLeaveTheTarget), and this command would end with them
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in config.load_profiles()["quick"]["nuclei"]["templates"]:
            (self.root / name).mkdir(parents=True)
        for patch in (mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_DIRECTORY": ""}),
                      mock.patch.object(pipeline, "_NUCLEI_ROOTS", (self.root,))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_command_carries_the_set_and_no_update_check(self):
        eng = self._eng("domain: target.com\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        log = []
        pipeline.scan(eng, log.append)
        cmd = dict(self._runs(eng))["nuclei"]
        self.assertTrue(cmd.endswith("-duc -rl 150 -t http/exposures,http/misconfiguration,http/technologies"), cmd)
        self.assertIn("-silent -stats ", cmd)        # what says whether the target answered
        self.assertNotIn("-as", cmd)
        self.assertNotIn("-severity", cmd)          # info findings are kept since v1.5
        self.assertIn("jsonl", cmd)
        self.assertIn("nuclei: +0 finding(s) on 1 host(s): nothing [http/exposures + http/misconfiguration "
                      "+ http/technologies]", log)

    def test_an_exclusion_in_scope_yaml_reaches_the_command_and_is_said(self):
        (self.root / "http/default-logins").mkdir()
        eng = self._eng("domain: target.com\nnuclei:\n  exclude: [http/default-logins]\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        log = []
        self.assertIsNone(pipeline.scan(eng, log.append))
        cmd = dict(self._runs(eng))["nuclei"]
        self.assertTrue(cmd.endswith("-t http/exposures,http/misconfiguration,http/technologies "
                                     "-et http/default-logins"), cmd)
        self.assertIn("nuclei: not run on this engagement, by scope.yaml: http/default-logins", log)
        self.assertTrue(any(line.endswith("+ http/technologies, minus http/default-logins]") for line in log), log)

    def test_a_misspelt_exclusion_in_scope_yaml_fails_the_stage_before_nuclei_runs(self):
        # nuclei ignores an exclusion that matches nothing: a typo must not run what it
        # was written to stop
        eng = self._eng("domain: target.com\nnuclei:\n  exclude: [http/default-login]\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        reason = pipeline.scan(eng, [].append)
        self.assertTrue(reason.startswith("scope.yaml `nuclei.exclude`: 'http/default-login' is not under"), reason)
        self.assertEqual(self._runs(eng), [])

    def test_a_set_that_does_not_exist_fails_the_stage_before_nuclei_runs(self):
        eng = self._eng("domain: target.com\n", dry=True)
        eng.profile["nuclei"]["templates"].append("http/no-such-folder")
        eng.store.add("live", "http://target.com", "httpx")
        reason = pipeline.scan(eng, [].append)
        self.assertTrue(reason.startswith("profiles.yaml `nuclei`: 'http/no-such-folder' is not under"), reason)
        self.assertEqual(self._runs(eng), [])

    def test_still_skipped_under_stealth(self):
        eng = self._eng("domain: target.com\n", profile="stealth", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        self.assertIsNone(pipeline.scan(eng, [].append))
        self.assertEqual(self._runs(eng), [])

    def _scan_with(self, stats, findings=1):
        """The scan stage with nuclei answering from `findings` stored lines and
        having counted `stats`."""
        self.eng = self._eng("domain: target.com\n")
        lines = [_nuclei_finding("x-frame-options")] if findings else []
        self.eng.out("nuclei.out").write_text("".join(line + "\n" for line in lines))
        done = {"rc": 0, "secs": 1, "stats": stats}
        log, warnings = [], []
        with mock.patch.object(pipeline, "_run_tool", lambda *a, **k: (done, None)), \
             mock.patch.object(pipeline, "WARNINGS", warnings):
            pipeline.scan(self.eng, log.append)
        return log, warnings

    def test_requests_that_failed_are_reported_with_the_findings(self):
        # a target that rate-limits or drops the scanner. With `-silent`, the progress
        # line is the only word nuclei spends on it
        self.eng = self._eng("domain: target.com\n")
        self.eng.store.add("live", "http://target.com", "httpx")
        label = " [http/exposures + http/misconfiguration + http/technologies]"
        found = "nuclei: +1 finding(s) on 1 host(s): 1 info"
        log, warnings = self._scan_with({"errors": "10", "requests": "100", "matched": "1"})
        self.assertIn(found + " — 10 error(s) on 100 request(s) by nuclei's count" + label, log)
        self.assertEqual(warnings, ["nuclei: 10 error(s) on 100 request(s): the scan is incomplete. Look at "
                                    "the target (rate limiting? a WAF?), then re-run with --force"])
        # a few are named in the same line, and are no problem; none are not mentioned
        log, warnings = self._scan_with({"errors": "2", "requests": "100", "matched": "1"})
        self.assertIn(found + " — 2 error(s) on 100 request(s) by nuclei's count" + label, log)
        self.assertEqual(warnings, [])
        log, warnings = self._scan_with({"errors": "0", "requests": "100", "matched": "1"})
        self.assertIn(found + label, log)
        self.assertEqual(warnings, [])
        # Nothing found: _run_tool says why that means little; the stage does not say
        # it twice.
        log, warnings = self._scan_with({"errors": "2", "requests": "1", "matched": "0"}, findings=0)
        self.assertIn("nuclei: +0 finding(s) on 1 host(s): nothing — 2 error(s) on 1 request(s) by "
                      "nuclei's count" + label, log)
        self.assertEqual(warnings, [])

    def test_what_v14_stored_is_brought_up_to_date_and_nothing_is_lost(self):
        # v1.4: every finding a `vuln`, named with the host as nuclei prints it, and
        # one row for every matcher of a template. A re-run would list them twice.
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        for value, data in [
            ("IIS - Short Name Detect @ target.com",
             {"severity": "info", "template": "iis-shortname-detect", "tags": ["iis"],
              "matched": "http://target.com/*~1*/a.aspx"}),
            ("HTTP Missing Security Headers @ target.com",
             {"severity": "info", "template": "http-missing-security-headers", "tags": ["misconfig"],
              "matched": "http://target.com/"}),
            ("OWASP Juice Shop @ target.com",
             {"severity": "info", "template": "owasp-juice-shop-detect", "tags": ["tech"],
              "matched": "http://target.com/"}),
            ("Old SQL injection @ target.com",
             {"severity": "high", "template": "old-sqli", "tags": ["sqli"],
              "matched": "http://target.com/a?id=1"}),
        ]:
            eng.store.add("vuln", value, "nuclei", data)
        first = {r["value"]: r["first_seen"] for r in eng.store.rows("vuln")}
        # today's run: two of the missing headers. The quick set looks for neither the
        # IIS template nor the old one.
        eng.out("nuclei.out").write_text(
            "\n".join(_nuclei_finding(m) for m in ("x-frame-options", "referrer-policy")) + "\n")
        ran = mock.patch.object(pipeline, "_run_tool", lambda *a, **k: ({"rc": 0, "secs": 1}, None))
        log = []
        with ran:
            self.assertIsNone(pipeline.scan(eng, log.append))
            self.assertTrue(any("nuclei: 4 row(s) from an earlier version of arsenal brought up to date" in l
                                for l in log), log)
            self.assertEqual(eng.store.values("vuln"), ["Old SQL injection @ http://target.com"])
            self.assertEqual(eng.store.values("tech"), ["OWASP Juice Shop @ http://target.com"])
            self.assertEqual(eng.store.values("info"), [
                "HTTP Missing Security Headers (referrer-policy) @ http://target.com",
                "HTTP Missing Security Headers (x-frame-options) @ http://target.com",
                "IIS - Short Name Detect @ http://target.com"])
            # a moved row keeps the day it was first seen
            self.assertEqual(eng.store.rows("info")[-1]["first_seen"],
                             first["IIS - Short Name Detect @ target.com"])
            # and once brought up to date, the next run leaves them alone
            log.clear()
            pipeline.scan(eng, log.append)
            self.assertFalse([l for l in log if "earlier version" in l], log)
            self.assertEqual(eng.store.counts(), {"live": 1, "vuln": 1, "info": 3, "tech": 1})


class TestTemplatesThatLeaveTheTarget(_Engagement):
    """A few of nuclei's templates do not test the target: they send a request to
    somebody else — a token found on the target to its vendor, the domain to
    Microsoft. The scope guard sees the hosts it hands to nuclei and nothing a
    template does with them (13 Dec: one request to login.microsoftonline.com, and
    the finding was stored under that host). So the templates themselves are read,
    every run, and those are left out."""

    # shapes taken from the shipped templates (nuclei-templates, 13 Dec)
    AZURE = ("id: azure-domain-tenant\ninfo:\n  name: Microsoft Entra ID Tenant ID - Detect\n"
             "flow: http(1) && http(2)\nhttp:\n  - raw:\n      - |\n"
             "        @Host: https://login.microsoftonline.com:443\n"
             "        GET /common/userrealm/?user=x HTTP/1.1\n        Host: login.microsoftonline.com\n")
    SLACK = ("id: slack-bot-token\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
             "  - raw:\n      - |\n        @Host: https://slack.com:443\n        POST /api/auth.test HTTP/1.1\n")
    MAPBOX = ("id: mapbox-token-disclosure\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
              "  - raw:\n      - |\n        @Host: https://api.mapbox.com:443\n"
              "        GET /geocoding/v5/mapbox.places/Los%20Angeles.json HTTP/1.1\n")
    RDAP = "id: rdap-whois\nhttp:\n  - method: GET\n    path:\n      - \"https://www.rdap.net/domain/{{Host}}\"\n"
    INTERCOM = ("id: intercom\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
                "  - method: POST\n    path:\n      - \"https://api-iam.intercom.io/messenger/web/ping\"\n")
    GEMINI = "id: gemini\nhttp:\n  - method: GET\n    path:\n      - \"https://generativelanguage.googleapis.com/v1/models?key={{token}}\"\n"
    # not another host: the target's own name, or another port of it
    UNIFI = "id: unifi\nhttp:\n  - raw:\n      - |\n        @Host: {{Host}}:9780\n        GET / HTTP/1.1\n"
    NOHOST = "id: no-host-header\nhttp:\n  - raw:\n      - |\n        @Host: {{Hostname}}\n        GET / HTTP/1.1\n"
    # a proxy-style request line: it is the target that is asked, to fetch something else
    PROXY = ("id: open-proxy-internal\nhttp:\n  - raw:\n      - |\n        GET http://192.168.0.1/ HTTP/1.1\n"
             "        Host: 192.168.0.1\n    unsafe: true\n")
    REFERENCE = ("id: ref\ninfo:\n  reference:\n    - https://blog.projectdiscovery.io/abusing-reverse-proxies/\n"
                 "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n")
    PLAIN = "id: plain\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"

    FILES = {
        "http/exposures/configs/azure-domain-tenant.yaml": AZURE,
        "http/exposures/tokens/slack/slack-bot-token.yaml": SLACK,
        "http/exposures/tokens/mapbox/mapbox-token-disclosure.yaml": MAPBOX,
        "http/exposures/tokens/google/google-gemini-key-exposure.yaml": GEMINI,
        "http/exposures/plain.yaml": PLAIN,
        "http/exposures/proxy/open-proxy-internal.yaml": PROXY,
        "http/misconfiguration/intercom-identity-misconfiguration.yaml": INTERCOM,
        "http/misconfiguration/directory-listing-no-host-header.yaml": NOHOST,
        "http/miscellaneous/rdap-whois.yaml": RDAP,
        "http/technologies/tech-detect.yaml": PLAIN,
        "http/vulnerabilities/unifi/unifi-create-user.yaml": UNIFI,
        "http/token-spray/api-slack.yaml": SLACK,
    }
    LEAVING = {
        "http/exposures/configs/azure-domain-tenant.yaml": ["login.microsoftonline.com"],
        "http/exposures/tokens/google/google-gemini-key-exposure.yaml": ["generativelanguage.googleapis.com"],
        "http/exposures/tokens/mapbox/mapbox-token-disclosure.yaml": ["api.mapbox.com"],
        "http/exposures/tokens/slack/slack-bot-token.yaml": ["slack.com"],
        "http/misconfiguration/intercom-identity-misconfiguration.yaml": ["api-iam.intercom.io"],
    }

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        # every folder a profile names, so its selection validates against this root
        for profile in config.load_profiles().values():
            for name in ((profile.get("nuclei") or {}).get("templates") or []) + \
                    ((profile.get("nuclei") or {}).get("exclude") or []):
                (self.root / name).mkdir(parents=True, exist_ok=True)
        for rel, text in self.FILES.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text)
        for patch in (mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_DIRECTORY": ""}),
                      mock.patch.object(pipeline, "_NUCLEI_ROOTS", (self.root,))):
            patch.start()
            self.addCleanup(patch.stop)

    def _profile(self, name):
        return type("Eng", (), {"profile": config.load_profiles()[name], "scope_cfg": {}})()

    def test_each_way_of_naming_another_host_is_found(self):
        for text, hosts in [(self.AZURE, ["login.microsoftonline.com"]), (self.SLACK, ["slack.com"]),
                            (self.MAPBOX, ["api.mapbox.com"]), (self.RDAP, ["www.rdap.net"]),
                            (self.INTERCOM, ["api-iam.intercom.io"]), (self.GEMINI, ["generativelanguage.googleapis.com"])]:
            self.assertEqual(pipeline._other_hosts(text), hosts, text)
        for text in (self.UNIFI, self.NOHOST, self.PROXY, self.REFERENCE, self.PLAIN):
            self.assertEqual(pipeline._other_hosts(text), [], text)

    def test_they_are_left_out_of_every_set_and_the_command_says_so(self):
        quick = self._profile("quick")
        self.assertEqual(pipeline.nuclei_leaving(quick, *pipeline.nuclei_selection(quick)), self.LEAVING)
        left_out = ",".join(sorted(self.LEAVING))
        self.assertEqual(pipeline.nuclei_args(quick),
                         "-t http/exposures,http/misconfiguration,http/technologies -et " + left_out)
        # standard selects more folders: the WHOIS lookup is in, and the list is sorted
        with_rdap = ",".join(sorted([*self.LEAVING, "http/miscellaneous/rdap-whois.yaml"]))
        standard = self._profile("standard")
        self.assertEqual(pipeline.nuclei_args(standard), "-t " + ",".join(
            config.load_profiles()["standard"]["nuclei"]["templates"]) + " -et " + with_rdap)
        # deep: what the profile already leaves out is not named twice
        deep = self._profile("deep")
        self.assertEqual(pipeline.nuclei_args(deep),
                         "-t http -et http/token-spray,http/credential-stuffing,http/osint," + with_rdap)
        # automatic mode takes what it detects from everything: everything is read,
        # and no folder is left out by a profile
        self.assertEqual(pipeline.nuclei_args(type("Eng", (), {"profile": {}, "scope_cfg": {}})()),
                         "-as -et " + ",".join(sorted([*self.LEAVING, "http/miscellaneous/rdap-whois.yaml",
                                                       "http/token-spray/api-slack.yaml"])))

    def test_without_a_templates_directory_nothing_can_be_checked_and_the_scan_says_so(self):
        eng = self._eng("domain: target.com\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        with mock.patch.object(pipeline, "_NUCLEI_ROOTS", (self.root / "nowhere",)), \
             mock.patch.object(pipeline, "WARNINGS", []):
            pipeline.scan(eng, [].append)
            self.assertEqual(pipeline.WARNINGS, [
                "nuclei: no templates directory was found, so none could be checked for the requests "
                "it sends to another host"])
            self.assertEqual(pipeline.nuclei_leaving(eng, ["http"], []), {})

    def test_a_template_that_cannot_be_named_fails_the_stage_instead_of_running(self):
        (self.root / "http/exposures/bad name.yaml").write_text(self.SLACK)
        eng = self._eng("domain: target.com\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        reason = pipeline.scan(eng, [].append)
        self.assertTrue(reason.startswith("template 'http/exposures/bad name.yaml' sends a request to "
                                          "another host, and its file name cannot be given to nuclei"), reason)
        self.assertEqual(self._runs(eng), [])                    # nuclei was not started

    def test_the_scan_names_what_it_left_out_and_keeps_the_list(self):
        eng = self._render_only(self._eng("domain: target.com\n"))
        eng.store.add("live", "http://target.com", "httpx")
        log = []
        self.assertIsNone(pipeline.scan(eng, log.append))
        self.assertEqual(log[0], "nuclei: 5 template(s) of the set are not run: they send a request to "
                                 "another host (api-iam.intercom.io, api.mapbox.com, generativelanguage.googleapis.com, "
                                 "login.microsoftonline.com, slack.com). The list: recon/nuclei_left_out.txt")
        self.assertEqual((eng.dir / "recon/nuclei_left_out.txt").read_text(), "".join(
            f"{t}\t{', '.join(hs)}\n" for t, hs in sorted(self.LEAVING.items())))
        self.assertIn("-et http/exposures/configs/azure-domain-tenant.yaml", pipeline.nuclei_args(eng))

    def test_a_finding_from_outside_the_scope_is_not_stored(self):
        # the real line's shape (13 Dec): `host` is the target, `matched-at` is Microsoft
        outside = json.dumps({
            "template": "http/exposures/configs/azure-domain-tenant.yaml", "template-id": "azure-domain-tenant",
            "type": "http", "host": "target.com", "matched-at": "https://login.microsoftonline.com:443/honda.com/v2.0/.well-known/openid-configuration",
            "info": {"name": "Microsoft Entra ID Tenant ID - Detect", "severity": "info",
                     "tags": ["azure", "exposure"]}, "extracted-results": ["11111111-2222-3333-4444-555555555555"]})
        eng = self._render_only(self._eng("domain: target.com\n"))
        eng.store.add("live", "http://target.com", "httpx")

        def run(tool, template, subs, timeout=1800):
            if tool == "nuclei":
                Path(subs["outfile"]).write_text(_nuclei_finding("x-frame-options") + "\n" + outside + "\n")
            return {"tool": tool, "cmd": template.format(**subs), "rc": 0, "secs": 0}
        eng.runner.run = run
        log = []
        self.assertIsNone(pipeline.scan(eng, log.append))
        self.assertEqual(eng.store.values("info"), ["HTTP Missing Security Headers (x-frame-options) @ http://target.com"])
        self.assertIn("nuclei: +1 finding(s) on 1 host(s): 1 info (1 outside the scope dropped)", "\n".join(log))
        self.assertIn("nuclei\tinfo\tMicrosoft Entra ID Tenant ID - Detect @ https://login.microsoftonline.com:443",
                      (eng.dir / "out_of_scope.log").read_text())
        # and the row an earlier run stored under that host is not shown as a finding
        eng.store.add("info", "Microsoft Entra ID Tenant ID - Detect @ https://login.microsoftonline.com:443",
                      "nuclei", {"severity": "info", "template": "azure-domain-tenant"})
        from arsenal import report
        md = report.build_markdown(eng)
        self.assertNotIn("login.microsoftonline.com", md)
        self.assertIn("HTTP Missing Security Headers (x-frame-options)", md)


class TestFuzzerRefused(_Engagement):
    """On 13 Dec a CDN refused ffuf on sight — 403 on every path — and ffuf's own
    calibration filtered the lot: "+0 paths found", after 279–324 s, on four of five
    hosts. One request to the front page with each fuzzer's own client comes first."""

    def _engagement(self, host, front, httpx=200, answer=True):
        """An engagement whose fuzzers are answered `front` on the front page
        ({tool: status}; 200 for the rest), where httpx was answered `httpx`. What each
        was asked is kept: (tool, command, whether it was the one request)."""
        eng = self._eng()
        eng.store.add("live", host, "httpx", {"status": httpx})
        eng.asked = []

        def run(tool, template, subs, timeout=1800):
            cmd = template.format(**subs)
            eng.asked.append((tool, cmd, "probe" in subs))
            if "probe" in subs and answer:
                status = front.get(tool, 200)
                body = ('{"results": [{"input": {"FUZZ": ""}, "url": "%s/", "status": %d, "length": 10}]}'
                        % (subs["target"], status) if tool == "ffuf" else
                        '{"type":"configuration"}\n{"type":"response","url":"%s/","status":%d}\n'
                        '{"type":"statistics"}\n' % (subs["target"], status))
                Path(subs["outfile"]).write_text(body)
            return {"tool": tool, "cmd": cmd, "rc": 0, "secs": 0}
        eng.runner.run = run
        return eng

    def test_a_fuzzer_refused_on_the_front_page_is_not_run_and_says_so(self):
        with _server(_Handler) as (base, hits):
            eng = self._engagement(base, {"ffuf": 403})
            pipeline.only_tools(eng, ["ffuf", "feroxbuster"])
            log = []
            self.assertIsNone(pipeline.discover(eng, log.append))
            self.assertEqual(len(hits), 0)                    # a scripted runner: nothing was sent
        self.assertIn(f"ffuf: not run on {base}: the target answers its request for the front page "
                      "with 403, where httpx was answered 200. Every path would read the same, and ffuf's "
                      "own calibration would report it as 0 paths found", log)
        self.assertFalse([line for line in log if "feroxbuster: not run" in line], log)
        # one request each; then feroxbuster's real run, and never ffuf's
        self.assertEqual([(t, one) for t, _, one in eng.asked],
                         [("ffuf", True), ("feroxbuster", True), ("feroxbuster", False)])

    def test_the_one_request_is_the_front_page_asked_with_the_tools_own_command(self):
        with _server(_Handler) as (base, _):
            eng = self._engagement(base, {})
            pipeline.only_tools(eng, ["ffuf", "feroxbuster"])
            said = []                                       # what the tool runner prints, per tool
            with mock.patch.object(pipeline, "_LOG", said.append):
                pipeline.discover(eng, [].append)
        ffuf, ferox = [c for t, c, one in eng.asked if one and t == "ffuf"][0], \
                      [c for t, c, one in eng.asked if one and t == "feroxbuster"][0]
        self.assertTrue(ffuf.startswith(f"ffuf -u {base}/FUZZ -w "), ffuf)
        self.assertIn(" -se -mc all -rate ", ffuf)                       # every status kept: the one asked for
        self.assertNotIn(" -ac ", ffuf)                                   # no calibration to hide behind
        self.assertEqual(Path(ffuf.split(" -w ")[1].split()[0]).read_text(), "\n")     # FUZZ is the front page
        self.assertTrue(ferox.startswith(f"feroxbuster -u {base} -w "), ferox)
        self.assertIn(" --depth 1 ", ferox)
        self.assertIn(" --dont-filter", ferox)                          # a refusal must reach the output
        self.assertEqual(len(Path(ferox.split(" -w ")[1].split()[0]).read_text().split()), 1)   # one word
        self.assertIn("  [green]✓[/green] ffuf [front page] (0s)", said)

    def test_what_httpx_is_refused_too_is_no_refusal_of_the_fuzzer(self):
        # the front page answers 403 to everybody: nothing says the fuzzer is singled out
        with _server(_Handler) as (base, _):
            eng = self._engagement(base, {"ffuf": 403, "feroxbuster": 403}, httpx=403)
            pipeline.only_tools(eng, ["ffuf", "feroxbuster"])
            log = []
            pipeline.discover(eng, log.append)
        self.assertFalse([line for line in log if "not run on" in line], log)
        self.assertEqual([one for _, _, one in eng.asked], [True, False, True, False])

    def test_without_an_answer_recorded_the_real_run_is_made(self):
        # a render-only runner, or a tool that wrote nothing: only a recorded refusal counts
        with _server(_Handler) as (base, _):
            eng = self._engagement(base, {}, answer=False)
            pipeline.only_tools(eng, ["ffuf", "feroxbuster"])
            pipeline.discover(eng, [].append)
        self.assertEqual([one for _, _, one in eng.asked], [True, False, True, False])

    def test_a_dry_run_makes_no_request(self):
        with _server(_Handler) as (base, hits):
            eng = self._eng(dry=True)
            eng.store.add("live", base, "httpx", {"status": 200})
            pipeline.only_tools(eng, ["ffuf", "feroxbuster"])
            pipeline.discover(eng, [].append)
            self.assertEqual(len(hits), 0)
        rendered = " ".join(c for _, c in self._runs(eng))
        self.assertNotIn("_front", rendered)                  # the real commands only
        self.assertIn("ffuf -u " + base + "/FUZZ -w ", rendered)

    class Refusing(_Handler):
        """The pages to everybody but one fuzzer's own client, which is answered 403 on every path."""
        routes = {"/": (200, "text/html", b"<html><body>front page</body></html>")}
        refuses = "Fuzz Faster"                  # ffuf's User-Agent

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            agent = self.headers.get("User-Agent") or ""
            self.server.hits.append((time.monotonic(), path, agent))
            if agent.lower().startswith(self.refuses.lower()):
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "7")
                self.end_headers()
                self.wfile.write(b"refused")
                return
            hit = self.routes.get(path)
            if hit is None:
                self.send_error(404)
                return
            self.send_response(hit[0])
            self.send_header("Content-Type", hit[1])
            self.send_header("Content-Length", str(len(hit[2])))
            self.end_headers()
            self.wfile.write(hit[2])

    @unittest.skipUnless(shutil.which("ffuf"), "ffuf is not installed")
    def test_with_the_real_ffuf(self):
        with _server(self.Refusing) as (base, hits):
            eng = self._eng()
            eng.store.add("live", base, "httpx", {"status": 200})
            pipeline.only_tools(eng, ["ffuf"])
            log = []
            self.assertIsNone(pipeline.discover(eng, log.append))
            by_ffuf = [p for _, p, agent in hits if agent.startswith("Fuzz Faster")]
        self.assertEqual(by_ffuf, ["/"])                    # the one request; no run on the wordlist
        self.assertTrue(any(line.startswith(f"ffuf: not run on {base}: ") and "with 403, where httpx was "
                             "answered 200" in line for line in log), log)

    class RefusingFerox(Refusing):
        refuses = "feroxbuster"                 # feroxbuster's User-Agent

    @unittest.skipUnless(shutil.which("feroxbuster"), "feroxbuster is not installed")
    def test_with_the_real_feroxbuster(self):
        class Site(self.RefusingFerox):
            pass

        with _server(Site) as (base, hits):
            eng = self._eng()
            eng.store.add("live", base, "httpx", {"status": 200})
            pipeline.only_tools(eng, ["feroxbuster"])
            log = []
            self.assertIsNone(pipeline.discover(eng, log.append))
            by_ferox = [p for _, p, agent in hits if agent.lower().startswith("feroxbuster")]
        self.assertLessEqual(len(by_ferox), 12)             # its start-up requests, and no run on the wordlist
        self.assertIn("/", by_ferox)
        self.assertTrue(any(line.startswith(f"feroxbuster: not run on {base}: ") and "with 403, where httpx "
                             "was answered 200" in line for line in log), log)

    def test_an_answer_from_an_earlier_run_is_not_read_again(self):
        # feroxbuster appends to an output file that is there: a refusal recorded on an
        # earlier run would have been read on every run since
        with _server(_Handler) as (base, _):
            eng = self._engagement(base, {})
            (eng.dir / "recon/feroxbuster_front.json").write_text('{"type":"response","url":"' + base +
                                                                  '/","status":403}\n')
            pipeline.only_tools(eng, ["feroxbuster"])
            log = []
            pipeline.discover(eng, log.append)
        self.assertFalse([line for line in log if "not run on" in line], log)
        self.assertEqual([one for _, _, one in eng.asked], [True, False])


class TestParallelDiscover(_Engagement):
    """The discover stage runs one scheduler task per host, with a shared rate."""

    def test_two_hosts_share_the_ceiling_and_a_dry_run_records_no_task(self):
        eng = self._eng("domain: target.com\n", dry=True)
        eng.workers = 2
        eng.store.add("live", "http://a.target.com", "httpx", {"status": 200})
        eng.store.add("live", "http://b.target.com", "httpx", {"status": 200})
        pipeline.only_tools(eng, ["ffuf"])
        log = []
        pipeline.discover(eng, log.append)
        cmds = [c for t, c in self._runs(eng) if t == "ffuf"]
        self.assertEqual(len(cmds), 2)
        self.assertTrue(all("-rate 75 " in c for c in cmds), cmds)
        self.assertIn("discover: 2 host(s), 2 worker(s), 75/s each", log)
        self.assertEqual(eng.store.task_rows(), [])      # a dry run writes no ledger


class TestRedirects(_Engagement):
    """httpx no longer follows a redirect itself (tools.yaml): it followed every one
    silently, to the https of a site already probed on http — two live hosts for
    one — and to hosts the scope did not cover. The active stage follows a redirect
    where the scope allows the address it points at, and only there."""

    # an address scope adds the bare address to the probe list; this one covers
    # 127.0.0.1 and no name, so the probe list is what naabu is taken to have found
    SCOPE = "in_scope:\n  cidrs: [127.0.0.0/8]\n"

    class Front(_Handler):
        """A front end: its front page sends the browser to the API host."""
        api = ""

        def do_GET(self):
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", f"{self.api}/api/root")
                self.end_headers()
            else:
                super().do_GET()

    class Api(_Handler):
        routes = {"/api/root": (200, "text/html",
                                b"<html><head><title>API</title></head><body>{}</body></html>")}

    def _engagement(self, port, answers):
        """An engagement with that one port open, and a runner whose httpx answers
        from `answers`: {address asked: what it says}. What httpx is asked is kept."""
        eng = self._eng(self.SCOPE)
        eng.httpx_inputs = []
        eng.store.add("port", f"127.0.0.1:{port}", "naabu", {"ip": "127.0.0.1", "port": port})

        def run(tool, template, subs, timeout=1800):
            if tool == "httpx":
                asked = [u for u in Path(subs["infile"]).read_text().split("\n") if u]
                eng.httpx_inputs.append(asked)
                Path(subs["outfile"]).write_text("".join(
                    json.dumps(answers.get(u, {"url": u, "status_code": 200})) + "\n" for u in asked))
            return {"tool": tool, "cmd": template.format(**subs), "rc": 0, "secs": 0}
        eng.runner.run = run
        return eng

    def test_the_api_host_a_front_end_redirects_to_becomes_a_live_host(self):
        # until now the API host was never recorded, so no stage ever looked at it
        with _server(self.Front) as (front, _), _server(self.Api) as (api, _):
            eng = self._engagement(front.rsplit(":", 1)[1], {
                front.rsplit("://", 1)[1]: {"url": front, "status_code": 302, "location": f"{api}/api/root"},
                f"{api}/api/root": {"url": f"{api}/api/root", "status_code": 200, "title": "API",
                                    "webserver": "nginx"}})
            log = []
            self.assertIsNone(pipeline.active(eng, log.append))
            self.assertEqual(eng.httpx_inputs, [[front.rsplit("://", 1)[1]], [f"{api}/api/root"]])
        self.assertEqual(eng.store.values("live"), [api])                # the front end itself is not a host
        live = eng.store.rows("live")[0]
        self.assertEqual((live["data"]["at"], live["data"]["title"], live["data"]["webserver"]),
                         (f"{api}/api/root", "API", "nginx"))
        self.assertEqual([(r["value"], r["data"]) for r in eng.store.rows("redirect")],
                         [(front, {"status": 302, "location": f"{api}/api/root"})])
        self.assertIn("httpx: following 1 redirect(s) the scope allows", log)
        self.assertIn("httpx: +1 live web host(s) behind redirects", log)

    def test_a_redirect_inside_the_same_origin_makes_that_origin_live(self):
        # a site whose front page sends every visitor to a page of its own
        with _server(self.Front) as (front, _):
            eng = self._engagement(front.rsplit(":", 1)[1], {
                front.rsplit("://", 1)[1]: {"url": front, "status_code": 301, "location": "/final"},
                f"{front}/final": {"url": f"{front}/final", "status_code": 200, "title": "final page"}})
            log = []
            self.assertIsNone(pipeline.active(eng, log.append))
        self.assertEqual(eng.store.values("live"), [front])              # once, and as an origin
        self.assertEqual(eng.store.rows("live")[0]["data"]["title"], "final page")
        self.assertEqual(len(eng.httpx_inputs), 2)

    def test_to_an_address_the_scope_does_not_cover_it_is_not_followed_and_says_so(self):
        # the same machine, by a name this scope does not cover
        with _server(self.Front) as (front, _):
            other = front.replace("127.0.0.1", "localhost")
            eng = self._engagement(front.rsplit(":", 1)[1], {
                front.rsplit("://", 1)[1]: {"url": front, "status_code": 302, "location": f"{other}/api/root"}})
            log = []
            reason = pipeline.active(eng, log.append)
        self.assertEqual(reason, "no live web hosts, so the target was never reached (see the warnings above)")
        self.assertEqual(log[-1], f"httpx: {front} redirects to {other}, which the scope does not cover: "
                                  f"not followed. Add it to scope.yaml if the programme allows it")
        self.assertEqual(eng.store.values("live"), [])
        self.assertEqual(len(eng.httpx_inputs), 1)                       # asked once

    def test_a_refusal_is_said_once(self):
        # the lab run of 13 Dec: one origin redirects out of scope and another in, and
        # the refusal came a second time after the round that followed the other one
        with _server(self.Front) as (front, _), _server(self.Api) as (api, _):
            other = front.replace("127.0.0.1", "localhost")
            eng = self._engagement(front.rsplit(":", 1)[1], {})
            eng.store.add("redirect", front, "httpx", {"status": 301, "location": f"{api}/api/root"})
            eng.store.add("redirect", f"{front}/old", "httpx", {"status": 302, "location": f"{other}/api/root"})
            log = []
            pipeline._follow_redirects(eng, log.append)
        self.assertEqual([l for l in log if "not followed" in l],
                         [f"httpx: {front}/old redirects to {other}, which the scope does not cover: "
                          f"not followed. Add it to scope.yaml if the programme allows it"])
        self.assertEqual(eng.store.values("live"), [api])

    def test_an_origin_that_is_live_already_is_not_asked_for_again(self):
        # the shape of 13 Dec: http://site answers 301 to https://site, which is live
        with _server(self.Front) as (front, _):
            https = front.replace("http://", "https://")
            eng = self._engagement(front.rsplit(":", 1)[1], {front: {"url": front, "status_code": 200}})
            eng.store.add("live", https, "httpx")
            eng.store.add("redirect", front, "httpx", {"status": 301, "location": f"{https}/"})
            log = []
            pipeline._follow_redirects(eng, log.append)
            self.assertEqual((eng.httpx_inputs, log), ([], []))

    def test_a_loop_of_redirects_does_not_go_round_forever(self):
        # each address is asked once; then nothing is left that was not followed
        with _server(self.Front) as (front, _):
            a, b = f"{front}/a", f"{front}/b"
            eng = self._engagement(front.rsplit(":", 1)[1], {
                a: {"url": a, "status_code": 302, "location": b},
                b: {"url": b, "status_code": 302, "location": a}})
            eng.store.add("redirect", front, "httpx", {"status": 302, "location": a})
            pipeline._follow_redirects(eng, [].append)
            self.assertEqual(eng.httpx_inputs, [[a], [b]])

    @unittest.skipUnless(shutil.which("httpx"), "httpx is not installed")
    def test_with_the_real_httpx(self):
        with _server(self.Api) as (api, hits), _server(self.Front) as (front, _):
            self.Front.api = api
            eng = self._eng(self.SCOPE)
            infile, out = eng.out("_httpx_in.txt"), eng.out("httpx.out")
            infile.write_text(front.rsplit("://", 1)[1] + "\n")
            res, msg = pipeline._run_tool(eng, "httpx", pipeline._cmd(eng, "httpx"),
                                          {"infile": str(infile), "outfile": str(out)})
            self.assertIsNone(msg)
            self.assertEqual(eng.ingest("httpx", out)[0], 1)
            self.assertEqual((eng.store.values("live"), eng.store.values("redirect")), ([], [front]))
            pipeline._follow_redirects(eng, [].append)
            self.assertEqual(eng.store.values("live"), [api])
            self.assertEqual(eng.store.rows("live")[0]["data"]["title"], "API")
            self.assertIn("/api/root", [p for _, p in hits])              # asked for by the second pass
            # the commands of both passes, as the real runner logged them
            commands = " ".join(r.get("cmd", "") for r in map(
                json.loads, (eng.dir / "activity.log").read_text().splitlines()))
            self.assertEqual(commands.count("-location -json"), 2)
            self.assertNotIn("-fr", commands)


class TestOnlyTools(_Engagement):
    """`arsenal run <name> --stage <s> --tool <t>`: one tool, inside its stage."""

    def setUp(self):
        super().setUp()
        self.eng = self._eng("domain: target.com\n", dry=True)

    def test_the_stages_of_the_tools_in_pipeline_order_and_the_rest_disabled(self):
        self.assertEqual(pipeline.only_tools(self.eng, ["ffuf", "arjun"]), ["discover"])
        self.assertEqual(pipeline.only_tools(self.eng, ["jsluice-methods", "ffuf", "naabu"]),
                         ["active", "crawl", "discover"])
        self.assertEqual(self.eng.selected, {"jsluice-methods", "ffuf", "naabu"})
        reason = "not selected (--tool jsluice-methods ffuf naabu)"
        self.assertEqual(self.eng.tools["dalfox"]["disabled"], reason)
        self.assertEqual(self.eng.tools["katana"]["disabled"], reason)
        for tool in ("jsluice-methods", "ffuf", "naabu"):
            self.assertNotIn("disabled", self.eng.tools[tool])

    def test_a_tool_disabled_in_tools_yaml_keeps_its_own_reason(self):
        reason = self.eng.tools["xnLinkFinder"]["disabled"]
        pipeline.only_tools(self.eng, ["xnLinkFinder", "ffuf"])
        self.assertEqual(self.eng.tools["xnLinkFinder"]["disabled"], reason)

    def test_an_unknown_tool_or_a_tool_of_another_stage_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            pipeline.only_tools(self.eng, ["nmap", "nope"])
        self.assertEqual(str(caught.exception), "unknown tool(s): nope (tools and steps: " + ", ".join(pipeline.TOOL_STAGE) + ")")
        with self.assertRaises(ValueError) as caught:
            pipeline.only_tools(self.eng, ["ffuf"], stage="scan")
        self.assertEqual(str(caught.exception), "ffuf belongs to the discover stage, not to scan")

    def test_a_step_that_is_not_wanted_does_not_run(self):
        pipeline.only_tools(self.eng, ["ffuf"])
        self.assertTrue(pipeline._wanted(self.eng, "ffuf"))
        self.assertFalse(pipeline._wanted(self.eng, "listing"))
        self.assertFalse(pipeline._wanted(self.eng, "jsluice-secrets"))
        other = self._eng("domain: target.com\n", "other", dry=True)
        self.assertTrue(pipeline._wanted(other, "anything"))        # no selection: everything

    def test_the_selection_can_be_narrowed_again(self):
        pipeline.only_tools(self.eng, ["ffuf", "arjun"])
        self.assertEqual(pipeline.only_tools(self.eng, ["ffuf"]), ["discover"])
        self.assertNotIn("disabled", self.eng.tools["ffuf"])
        self.assertEqual(self.eng.tools["arjun"]["disabled"], "not selected (--tool ffuf)")
        self.assertEqual(self.eng.tools["nuclei"]["disabled"], "not selected (--tool ffuf)")
        pipeline.only_tools(self.eng, ["nuclei"])
        self.assertNotIn("disabled", self.eng.tools["nuclei"])
        self.assertEqual(self.eng.tools["ffuf"]["disabled"], "not selected (--tool nuclei)")

    def test_a_stage_run_with_a_selection_says_so(self):
        with _server(_Handler) as (base, _):
            eng = self._render_only(self._eng())
            eng.store.add("live", base, "httpx")
            pipeline.only_tools(eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(eng, "discover", log.append, force=True))
        self.assertIn("only listing: the other tools of this stage are not run", log)
        # said once: not again for every other tool of the stage
        self.assertFalse([line for line in log if "not selected" in line], log)

    def test_a_stage_is_not_marked_done_by_one_of_its_tools(self):
        # `done` would make the next full run skip the stage, and with it every tool
        # that did not run: on a fresh engagement, ffuf, feroxbuster and arjun
        with _server(_Handler) as (base, _):
            eng = self._render_only(self._eng())
            eng.store.add("live", base, "httpx")
            pipeline.only_tools(eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(eng, "discover", log.append, force=True))
        self.assertIsNone(eng.store.stage_status("discover"))
        self.assertIn("\\[discover] not marked done: only listing of its tools ran. A full run runs the "
                      "rest of the stage.", log)

    def test_a_done_stage_stays_done_when_one_of_its_tools_is_run_again(self):
        with _server(_Handler) as (base, _):
            eng = self._render_only(self._eng())
            eng.store.mark_stage("discover", "done")
            eng.store.add("live", base, "httpx")
            pipeline.only_tools(eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(eng, "discover", log.append, force=True))
        self.assertEqual(eng.store.stage_status("discover"), "done")
        self.assertFalse([line for line in log if "not marked done" in line], log)

    def test_selecting_every_tool_of_a_stage_is_the_stage(self):
        with _server(_Handler) as (base, _):
            eng = self._render_only(self._eng())
            eng.store.add("live", base, "httpx")
            self.assertEqual(pipeline.only_tools(eng, list(pipeline.STAGE_TOOLS["scan"])), ["scan"])
            self.assertTrue(pipeline.run_stage(eng, "scan", lambda msg: None, force=True))
        self.assertEqual(eng.store.stage_status("scan"), "done")

    def test_a_tool_disabled_in_tools_yaml_does_not_keep_its_stage_open(self):
        # xnLinkFinder never runs: the crawl stage is complete without it
        with _server(_Handler) as (base, _):
            eng = self._render_only(self._eng())
            eng.store.add("live", base, "httpx")
            pipeline.only_tools(eng, [t for t in pipeline.STAGE_TOOLS["crawl"] if t != "xnLinkFinder"])
            self.assertTrue(pipeline.run_stage(eng, "crawl", lambda msg: None, force=True))
        self.assertEqual(eng.store.stage_status("crawl"), "done")

    def test_a_dry_run_stores_nothing_and_marks_no_stage(self):
        # Until 13 Dec a dry run marked its stage `done` like any other, and the real
        # run that followed skipped it: the stealth engagement's passive stage on
        # honda.com. It also filed again whatever an earlier run had left in recon/.
        eng = self._eng("domain: target.com\n", dry=True)
        eng.store.add("live", "http://target.com", "httpx")
        eng.out("gau.out").write_text("http://target.com/x?y=1\nhttp://other.com/z\n")
        eng.out("katana.out").write_text("http://target.com/app.js\n")
        log = []
        self.assertTrue(pipeline.run_stage(eng, "passive", log.append, force=True))
        self.assertTrue(pipeline.run_stage(eng, "crawl", log.append, force=True))
        tools = [t for t, _ in self._runs(eng)]
        self.assertEqual(tools.count("gau"), 1)                        # the commands were rendered
        self.assertEqual(tools.count("katana"), 1)
        self.assertEqual((eng.store.stage_status("passive"), eng.store.stage_status("crawl")), (None, None))
        self.assertIsNone(eng.store.get_meta("profile"))
        self.assertEqual(eng.store.counts(), {"live": 1})              # nothing filed, nothing dropped
        self.assertFalse((eng.dir / "out_of_scope.log").exists())
        self.assertEqual([l for l in log if "dry run" in l], [
            "\\[passive] dry run: nothing was run and nothing was stored",
            "\\[crawl] dry run: nothing was run and nothing was stored"])
        # a stage that would end with nothing to show is not marked failed either
        bare = self._eng("domain: target.com\n", "bare", dry=True)
        self.assertFalse(pipeline.run_stage(bare, "discover", log.append, force=True))
        self.assertIsNone(bare.store.stage_status("discover"))
        # nor does the scan stage bring old rows up to date or redact what they hold
        eng.out("nuclei.out").write_text(_nuclei_finding("x-frame-options"))
        eng.store.add("vuln", "HTTP Missing Security Headers @ target.com", "nuclei",
                      {"severity": "info", "template": "http-missing-security-headers", "tags": ["misconfig"],
                       "matched": "http://target.com/"})
        eng.store.add("info", "X @ http://target.com", "nuclei",
                      {"severity": "info", "template": "x", "matched": "http://target.com/",
                       "extracted": ["API_key=AAAAAAAAAAAAAAAAAAAAAAAA"]})
        before = {r["value"]: r["data"] for r in eng.store.rows("vuln") + eng.store.rows("info")}
        with mock.patch.object(pipeline, "_NUCLEI_ROOTS", (self.home / "no-templates",)):
            self.assertTrue(pipeline.run_stage(eng, "scan", log.append, force=True))
        after = {r["value"]: r["data"] for r in eng.store.rows("vuln") + eng.store.rows("info")}
        self.assertEqual(after, before)
        self.assertEqual(eng.store.stage_status("scan"), None)

    def test_a_stage_that_fails_on_one_tool_is_marked_failed_whatever_ran(self):
        eng = self._eng("domain: 127.0.0.1\n")
        eng.store.add("live", self._dead_url(), "httpx")
        pipeline.only_tools(eng, ["ffuf"])
        log = []
        self.assertFalse(pipeline.run_stage(eng, "discover", log.append, force=True))
        self.assertEqual(eng.store.stage_status("discover"), "failed")

    def test_the_stage_map_names_every_tool_and_nothing_else(self):
        # `--tool` and `arsenal doctor` rely on it: a tool added to tools.yaml without
        # a stage here could never be run on its own
        tools = config.load_tools()
        self.assertEqual(set(tools), set(pipeline.TOOL_STAGE) - pipeline.BUILT_IN)
        self.assertEqual(pipeline.BUILT_IN,
                         {"listing", "shodan", "censys", "dorks", "github-code"})

    def test_every_tool_that_needs_a_command_placeholder_gets_it(self):
        import string
        known = {"domain", "target", "infile", "outfile", "outdir", "rate", "threads",
                 "wordlist", "resolvers", "ports", "scope_regex", "nuclei_args", "outprefix", "params"}
        for tool, spec in config.load_tools().items():
            for command in spec["commands"]:
                for field in string.Formatter().parse(command):
                    if field[1]:
                        self.assertIn(field[1], known, f"{tool}: {{{field[1]}}}")


class TestPassiveStage(_Engagement):
    """The passive stage runs its independent tools at the same time."""

    def test_every_source_runs_even_before_any_name_is_known(self):
        eng = self._eng("domain: target.com\n", dry=True)
        eng.store.add("subdomain", "www.target.com", "subfinder")
        log = []
        self.assertIsNone(pipeline.passive(eng, log.append))
        runs = self._runs(eng)
        self.assertEqual(collections.Counter(t for t, _ in runs), collections.Counter(
            {"asnmap": 1, "subfinder": 1, "amass": 2, "theHarvester": 1, "dnsreaper": 1,
             "gau": 1, "waymore": 1, "urlfinder": 1}))
        self.assertEqual(runs[0][0], "asnmap")              # first, alone: it takes seconds
        cmds = dict(runs)
        self.assertIn("-b all -f ", cmds["theHarvester"])
        self.assertIn("--out-format json", cmds["dnsreaper"])
        self.assertTrue(any("trufflehog: skipped (no github_org in scope.yaml)" in line for line in log))

    def test_the_harvester_writes_its_report_under_a_prefix_that_ends_in_a_dot(self):
        # it cuts the `-f` value at its last dot to name the files: a dot in a
        # directory name further up would send the report somewhere else
        eng = self._eng("domain: target.com\n", dry=True)
        pipeline.passive(eng, lambda msg: None)
        prefix = dict(self._runs(eng))["theHarvester"].split(" -f ", 1)[1]
        self.assertTrue(prefix.endswith("/recon/theHarvester.report"), prefix)

    def test_without_names_there_is_no_takeover_check(self):
        eng = self._eng("domain: target.com\n", dry=True)
        log = []
        pipeline.passive(eng, log.append)
        self.assertNotIn("dnsreaper", dict(self._runs(eng)))
        self.assertIn("dnsreaper: no names found by the sources before it", log)

    def test_a_private_address_still_skips_the_stage(self):
        eng = self._eng("domain: 172.24.77.67\n", dry=True)
        log = []
        self.assertIsNone(pipeline.passive(eng, log.append))
        self.assertEqual(self._runs(eng), [])
        self.assertTrue(any("passive: skipped" in line for line in log))

    def test_a_time_cap_in_the_profile_reaches_the_tool(self):
        eng = self._eng("domain: target.com\n", dry=True)
        seen = []
        real = eng.runner.run

        def spy(tool, template, subs, timeout=1800):
            seen.append((tool, timeout))
            return real(tool, template, subs, timeout)

        eng.runner.run = spy
        pipeline.passive(eng, lambda msg: None)
        self.assertIn(("amass", 600), seen)          # enum: 900 s, capped by the quick profile
        self.assertIn(("waymore", 300), seen)        # 1800 s, capped
        self.assertIn(("subfinder", 1800), seen)     # uncapped tools keep their own limit

    def test_jobs_really_run_at_the_same_time(self):
        # two jobs that each wait for the other to arrive: only possible side by side
        gate = threading.Barrier(2, timeout=5)

        def job():
            gate.wait()                              # BrokenBarrierError if nothing else comes

        pipeline._side_by_side({"a": job, "b": job})

    def test_one_job_runs_on_its_own_and_an_exception_ends_the_stage(self):
        ran = []
        pipeline._side_by_side({"only": lambda: ran.append(1)})
        self.assertEqual(ran, [1])

        def boom():
            raise RuntimeError("a tool broke")

        done = []
        with self.assertRaises(RuntimeError):
            pipeline._side_by_side({"a": boom, "b": lambda: done.append(1)})
        self.assertEqual(done, [1])                  # the others finish first

    def test_the_engagements_rate_is_the_profile_under_the_ceiling(self):
        self.assertEqual(self._eng("domain: 127.0.0.1\nrate_limit: 30\n").rate, 30)
        self.assertEqual(self._eng("domain: 127.0.0.1\nrate_limit: 10000\n").rate, 150)
        self.assertEqual(self._eng("domain: 127.0.0.1\nrate_limit: 100\n", profile="stealth").rate, 15)
        self.assertEqual(self._eng("domain: 127.0.0.1\nrate_limit: 0\n").rate, 1)     # never a division by zero
        self.assertEqual(self._eng("domain: 127.0.0.1\nrate_limit: 30\n").subs()["rate"], "30")


class TestKnownAddresses(_Engagement):
    """An address the pipeline resolved itself is in scope for the whole engagement,
    not only for the run that resolved it. On 11 Dec theHarvester's IP for
    testasp.vulnweb.com — the one dnsx had resolved a day earlier — was dropped."""

    def test_what_a_resolution_found_earlier_is_still_known_in_a_later_run(self):
        eng = self._eng("domain: target.com\n")
        eng.store.add("ip", "203.0.113.7", "dnsx")
        # named by a tool that did not resolve it from an in-scope name: not known
        eng.store.add("ip", "203.0.113.8", "theHarvester")
        again = self._eng("domain: target.com\n")
        self.assertEqual({str(ip) for ip in again.scope.known_ips}, {"203.0.113.7"})
        self.assertTrue(again.scope.allows("203.0.113.7"))
        self.assertFalse(again.scope.allows("203.0.113.8"))


class TestActiveStage(_Engagement):
    """The active stage with a runner that answers like a tool would."""

    def _nothing_resolves(self, scope_yaml="domain: taarget.com\n", profile="quick"):
        eng = self._eng(scope_yaml, profile=profile)
        eng.asked = []

        def run(tool, template, subs, timeout=1800):
            eng.asked.append(tool)
            return {"rc": 0, "secs": 0.1}          # every tool exits 0 and writes nothing
        eng.runner.run = run
        return eng

    def test_nothing_resolving_ends_the_stage_with_the_reason_and_no_tool_problem(self):
        # a misspelt domain used to end in naabu's "no valid ipv4 or ipv6 targets were
        # found" and in dnsx and httpx being reported for writing nothing
        eng = self._nothing_resolves()
        warnings, log = [], []
        with mock.patch.object(pipeline, "WARNINGS", warnings):
            reason = pipeline.active(eng, log.append)
        self.assertEqual(reason, "no name in scope resolves (taarget.com): check the spelling, "
                                 "and that DNS works from here")
        self.assertEqual((eng.asked, warnings), (["alterx", "puredns", "dnsx"], []))

    def test_a_dry_run_renders_every_command_regardless(self):
        eng = self._eng("domain: taarget.com\n", dry=True)
        pipeline.active(eng, lambda msg: None)
        self.assertIn("httpx", dict(self._runs(eng)))

    def test_dnsx_writing_nothing_although_puredns_resolved_is_reported(self):
        eng = self._eng("domain: target.com\n")

        def run(tool, template, subs, timeout=1800):
            if tool == "puredns":
                Path(subs["outfile"]).write_text("sub.target.com\n")
            return {"rc": 0, "secs": 0.1}
        eng.runner.run = run
        warnings = []
        with mock.patch.object(pipeline, "WARNINGS", warnings):
            pipeline.active(eng, lambda msg: None)
        self.assertEqual(warnings, ["dnsx: wrote nothing, although puredns resolved 1 name(s) of the "
                                    "same list a moment before: its command is in activity.log"])

    def test_no_open_port_means_nothing_to_probe(self):
        # naabu found none of the named ports open: httpx is not handed an empty list
        eng = self._eng("domain: 172.24.77.67\nports: [3000]\n")
        asked = []

        def run(tool, template, subs, timeout=1800):
            asked.append(tool)
            return {"rc": 0, "secs": 0.1}
        eng.runner.run = run
        log = []
        reason = pipeline.active(eng, log.append)
        self.assertEqual(reason, "no live web hosts: no open port is known on any host in scope")
        self.assertIn("httpx: nothing to probe: no open port is known on any host", log)
        self.assertEqual(asked, ["naabu"])
        # a dry run still shows the command it would run
        eng = self._eng("domain: 172.24.77.67\nports: [3000]\n", dry=True)
        pipeline.active(eng, lambda msg: None)
        self.assertIn("httpx", dict(self._runs(eng)))


# Lines nuclei v3.11.1 printed with `-silent -stats` (11 Dec): every few seconds on
# stderr, the last one after the scan. The first: a lab server that answered. The
# second: one that accepted the connection and never said a word.
_STATS_ANSWERED = ('{"duration":"0:00:00","errors":"0","hosts":"1","matched":"10","percent":"100",'
                   '"requests":"1","rps":"3","startedAt":"2026-12-11T23:01:00.453298835+05:30",'
                   '"templates":"1","total":"1"}')
_STATS_SILENT = ('{"duration":"0:00:10","errors":"2","hosts":"1","matched":"0","percent":"100",'
                 '"requests":"1","rps":"0","startedAt":"2026-12-11T23:00:39.28676145+05:30",'
                 '"templates":"1","total":"1"}')


class TestNothingFound(_Engagement):
    """A tool that ran and found nothing is not a tool problem. On 11 Dec a domain
    without a takeover ended the run with "1 tool problem(s)": dnsReaper prints its
    summary on stderr. And a tool that counted its own requests says whether
    "nothing found" means anything."""

    def _probe(self, said="", seed=None, **spec):
        """A tool that exits 0, writes nothing, and prints `said` on stderr. `seed` is
        (kind, value, tool): an asset put in the store before the run."""
        # the braces of a JSON line mean a placeholder to the runner: doubled here
        command = ": > '{outfile}'; echo '" + said.replace("{", "{{").replace("}", "}}") + "' >&2"
        eng = self._eng()
        if seed:
            eng.store.add(*seed)
        eng.tools["probe"] = {"bin": "sh", "commands": [command], **spec}
        log, warnings = [], []
        with mock.patch.object(pipeline, "_LOG", log.append), \
             mock.patch.object(pipeline, "WARNINGS", warnings):
            res, msg = pipeline._run_tool(eng, "probe", command, {"outfile": str(eng.out("probe.out"))})
        return res, msg, "\n".join(log), warnings

    def test_chatter_on_stderr_with_nothing_found_is_no_problem(self):
        # what dnsReaper prints on a clean run that found nothing
        res, msg, log, warnings = self._probe("We found 0 takeovers | We completed in 0.79 seconds "
                                              "| ...Thats all folks!")
        self.assertEqual((res["rc"], msg, warnings), (0, None, []))
        self.assertRegex(log, r"✓\[/green\] probe \(\d+\.\ds, nothing found\)")

    def test_an_error_on_stderr_with_nothing_found_is_a_problem(self):
        for said in ("[ERR] could not resolve the domain",
                     "Wayback - [ 503 ] The Wayback Machine (archive.org) is currently unavailable."):
            # the second is what waymore printed on 11 Dec: a source was down
            res, msg, log, warnings = self._probe(said)
            self.assertEqual(warnings, [f"probe: no output after {res['secs']}s; stderr → {said}"])

    def test_a_line_that_says_it_is_a_warning_is_not_a_failure(self):
        # gau prints this on every run without ~/.gau.toml: "error" and "not found" in it
        res, msg, log, warnings = self._probe(
            'time="2026-12-11T22:41:59+05:30" level=warning msg="error reading config: Config file '
            '/home/x/.gau.toml not found, using default config"')
        self.assertEqual(warnings, [])
        self.assertIn("nothing found)", log)

    def test_a_legend_is_not_a_failure(self):
        # dnsReaper explains its notation on every run: "x = error" in it made a clean
        # run with nothing to take over a tool problem (13 Dec, on two profiles)
        res, msg, log, warnings = self._probe(
            "[ . = success, + = non-existent domain, x = error (likely rate-limiting)]\n"
            "We found 0 takeovers, lucky you!\n...Thats all folks!")
        self.assertEqual(warnings, [])
        self.assertRegex(log, r"✓\[/green\] probe \(\d+\.\ds, nothing found\)")

    def test_requests_the_tool_counted_as_failed_make_an_empty_result_a_problem(self):
        res, msg, log, warnings = self._probe(_STATS_SILENT, stats=True)
        self.assertEqual(warnings, ["probe: no finding, and 2 error(s) on 1 request(s): the target did not "
                                    "answer it as it should have. Look at the target, then re-run with --force"])
        self.assertNotIn("nothing found", log)
        self.assertEqual(res["stats"]["errors"], "2")

    def test_a_few_failed_requests_are_the_noise_of_any_target(self):
        # 23 of about 4,300 on a lab server that answered
        stats = dict(json.loads(_STATS_SILENT), errors="23", requests="4312")
        res, msg, log, warnings = self._probe(json.dumps(stats), stats=True)
        self.assertEqual(warnings, [])
        self.assertRegex(log, r"✓\[/green\] probe \(\d+\.\ds, nothing found\)")

    def test_the_last_progress_line_is_the_one_that_counts(self):
        stderr = f"[INF] something else\n{_STATS_ANSWERED}\n{_STATS_SILENT}\n"
        self.assertEqual(pipeline._counted(stderr)["errors"], "2")
        self.assertEqual(pipeline._counted("nothing here"), None)
        self.assertEqual(pipeline._failed_requests(json.loads(_STATS_ANSWERED)), "")
        self.assertEqual(pipeline._failed_requests(json.loads(_STATS_SILENT)), "2 error(s) on 1 request(s)")
        self.assertEqual(pipeline._failed_requests(None), "")

    def test_a_tool_that_always_writes_output_is_still_expected_to(self):
        for command in (": > '{outfile}'", ": > '{outfile}'; echo 'We found 0 takeovers' >&2"):
            res, msg, log, warnings = self._probe(command, expect_output=True)
            self.assertEqual(warnings, [f"probe: wrote nothing in {res['secs']}s with exit 0: nothing to "
                                        f"report, or it failed without saying so — its command is in activity.log"])

    def test_a_source_is_not_expected_to_come_back_empty_once_it_has_stored_something(self):
        # gau on 13 Dec: 233 s and nothing written, an hour after 181 s had brought
        # 46,702 — and it read exactly like a domain with nothing archived
        res, msg, log, warnings = self._probe(expect_output_once_found=True)
        self.assertEqual(warnings, [])                          # nothing for it here yet: found nothing
        self.assertRegex(log, r"nothing found\)")
        # what another tool stored says nothing about this one
        res, msg, log, warnings = self._probe(expect_output_once_found=True,
                                              seed=("url", "http://127.0.0.1/old", "another-tool"))
        self.assertEqual(warnings, [])
        res, msg, log, warnings = self._probe(expect_output_once_found=True,
                                              seed=("url", "http://127.0.0.1/old", "probe"))
        self.assertEqual(warnings, [f"probe: wrote nothing in {res['secs']}s, and 1 address(es) of this "
                                    f"engagement were probe's on an earlier run: it may have been refused by "
                                    f"its sources. Its stderr is in activity.log"])
        # gau's verbose lines are information and warnings: none is a failure by itself
        res, msg, log, warnings = self._probe(
            'time="2026-12-14T08:13:46+05:30" level=info msg="fetching example.com" page=1 provider=wayback\n'
            'time="2026-12-14T08:13:48+05:30" level=warning msg="example.com - failed to fetch alienvault(1): '
            'API responded with non-200 status code" provider=otx')
        self.assertEqual(warnings, [])
        self.assertRegex(log, r"nothing found\)")

    def test_an_archive_source_says_which_of_its_sources_did_not_answer(self):
        # gau with --verbose, on a name with nothing archived (14 Dec): it names each
        # source that did not answer, so "nothing found" no longer means "said nothing"
        wayback = ('time="2026-12-14T08:12:44+05:30" level=info msg="fetching example.com" '
                   'page=0 provider=wayback\n')
        alien = ('time="2026-12-14T08:13:48+05:30" level=warning msg="example.com - failed to fetch '
                 'alienvault(1): API responded with non-200 status code" provider=otx\n')
        urlscan = ('time="2026-12-14T08:13:49+05:30" level=warning msg="example.com - failed to fetch '
                   'urlscan(1): API responded with non-200 status code"\n')
        pattern = {"source_failed": r"failed to fetch (\w+)"}
        res, msg, log, warnings = self._probe(wayback + alien + alien + urlscan, **pattern)
        self.assertEqual(warnings, [])                          # not a failure of the tool
        self.assertIn("nothing found; 2 sources did not answer: alienvault, urlscan)", log)
        res, msg, log, warnings = self._probe(wayback + alien, **pattern)
        self.assertIn("nothing found; 1 source did not answer: alienvault)", log)
        # the warning, when it has stored addresses here before, names them too
        res, msg, log, warnings = self._probe(alien + urlscan, expect_output_once_found=True,
                                              seed=("url", "http://127.0.0.1/old", "probe"), **pattern)
        self.assertEqual(warnings, [f"probe: wrote nothing in {res['secs']}s, and 1 address(es) of this "
                                    f"engagement were probe's on an earlier run: it may have been refused by "
                                    f"its sources; 2 sources did not answer: alienvault, urlscan. Its stderr "
                                    f"is in activity.log"])
        # nothing to name: every source answered, the tool has no such key, or a pattern
        # that does not compile
        for said, spec in ((wayback, pattern), (alien, {}), (alien, {"source_failed": "("})):
            res, msg, log, warnings = self._probe(said, **spec)
            self.assertRegex(log, r"nothing found\)")
            self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
