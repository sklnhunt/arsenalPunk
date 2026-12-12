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
from arsenal.pipeline import _each_port, _ports_spec, _private_address, _subdomain_targets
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

    def test_a_dry_run_fetches_nothing(self):
        dry = self._eng(dry=True)
        log = []
        files = pipeline._fetch_scripts(dry, log.append, [f"{self._dead_url()}/main.js"])
        self.assertEqual(len(files), 1)                               # where it would be put
        self.assertFalse(next(iter(files.values())).exists())
        self.assertIn("would fetch 1 script file(s)", log[0])


SCRIPT = (b'fetch("/api/v2/items?limit=10");\n'
          b'this.http.post(this.hostServer + "/api/v2/orders", {a: 1});\n'
          b'const apiKey = "AKIAIOSFODNN7EXAMPLE"; var x = "https://cdn.other.com/app.min.js";\n')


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
    def _eng(profile):
        return type("Eng", (), {"profile": profile})()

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
        self.assertIn(found + " — 10 error(s) on 100 request(s)" + label, log)
        self.assertEqual(warnings, ["nuclei: 10 error(s) on 100 request(s): the scan is incomplete. Look at "
                                    "the target (rate limiting? a WAF?), then re-run with --force"])
        # a few are named in the same line, and are no problem; none are not mentioned
        log, warnings = self._scan_with({"errors": "2", "requests": "100", "matched": "1"})
        self.assertIn(found + " — 2 error(s) on 100 request(s)" + label, log)
        self.assertEqual(warnings, [])
        log, warnings = self._scan_with({"errors": "0", "requests": "100", "matched": "1"})
        self.assertIn(found + label, log)
        self.assertEqual(warnings, [])
        # Nothing found: _run_tool says why that means little; the stage does not say
        # it twice.
        log, warnings = self._scan_with({"errors": "2", "requests": "1", "matched": "0"}, findings=0)
        self.assertIn("nuclei: +0 finding(s) on 1 host(s): nothing — 2 error(s) on 1 request(s)" + label, log)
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
            self.eng.store.add("live", base, "httpx")
            pipeline.only_tools(self.eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(self.eng, "discover", log.append, force=True))
        self.assertIn("only listing: the other tools of this stage are not run", log)
        # said once: not again for every other tool of the stage
        self.assertFalse([line for line in log if "not selected" in line], log)

    def test_a_stage_is_not_marked_done_by_one_of_its_tools(self):
        # `done` would make the next full run skip the stage, and with it every tool
        # that did not run: on a fresh engagement, ffuf, feroxbuster and arjun
        with _server(_Handler) as (base, _):
            self.eng.store.add("live", base, "httpx")
            pipeline.only_tools(self.eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(self.eng, "discover", log.append, force=True))
        self.assertIsNone(self.eng.store.stage_status("discover"))
        self.assertIn("\\[discover] not marked done: only listing of its tools ran. A full run runs the "
                      "rest of the stage.", log)

    def test_a_done_stage_stays_done_when_one_of_its_tools_is_run_again(self):
        self.eng.store.mark_stage("discover", "done")
        with _server(_Handler) as (base, _):
            self.eng.store.add("live", base, "httpx")
            pipeline.only_tools(self.eng, ["listing"])
            log = []
            self.assertTrue(pipeline.run_stage(self.eng, "discover", log.append, force=True))
        self.assertEqual(self.eng.store.stage_status("discover"), "done")
        self.assertFalse([line for line in log if "not marked done" in line], log)

    def test_selecting_every_tool_of_a_stage_is_the_stage(self):
        self.eng.store.add("live", "http://target.com", "httpx")
        self.assertEqual(pipeline.only_tools(self.eng, list(pipeline.STAGE_TOOLS["scan"])), ["scan"])
        self.assertTrue(pipeline.run_stage(self.eng, "scan", lambda msg: None, force=True))
        self.assertEqual(self.eng.store.stage_status("scan"), "done")

    def test_a_tool_disabled_in_tools_yaml_does_not_keep_its_stage_open(self):
        # xnLinkFinder never runs: the crawl stage is complete without it
        with _server(_Handler) as (base, _):
            self.eng.store.add("live", base, "httpx")
            pipeline.only_tools(self.eng, [t for t in pipeline.STAGE_TOOLS["crawl"] if t != "xnLinkFinder"])
            self.assertTrue(pipeline.run_stage(self.eng, "crawl", lambda msg: None, force=True))
        self.assertEqual(self.eng.store.stage_status("crawl"), "done")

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
        self.assertEqual(pipeline.BUILT_IN, {"listing"})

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

    def _probe(self, said="", **spec):
        """A tool that exits 0, writes nothing, and prints `said` on stderr."""
        # the braces of a JSON line mean a placeholder to the runner: doubled here
        command = ": > '{outfile}'; echo '" + said.replace("{", "{{").replace("}", "}}") + "' >&2"
        eng = self._eng()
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


if __name__ == "__main__":
    unittest.main()
