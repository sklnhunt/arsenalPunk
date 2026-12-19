"""Surface stage tests: third-party intelligence, scope, keys and the stage map."""
import contextlib
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import config, pipeline, surface
from arsenal.engagement import Engagement


@contextlib.contextmanager
def _api(routes):
    """A local API server. Yields (base URL, the server); the server records each
    request as (path, query dict, headers); POST bodies go to server.posts. A route
    is a JSON object, or (status, JSON object)."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _respond(self, parsed):
            route = routes.get(parsed.path)
            if route is None:
                self.send_error(404)
                return
            status, body = route if isinstance(route, tuple) else (200, route)
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            self.server.hits.append((
                parsed.path, urllib.parse.parse_qs(parsed.query), dict(self.headers)))
            self._respond(parsed)

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = None
            self.server.posts.append((
                parsed.path, urllib.parse.parse_qs(parsed.query),
                dict(self.headers), body))
            self._respond(parsed)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    srv.hits = []
    srv.posts = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}", srv
    finally:
        srv.shutdown()
        srv.server_close()


class _SurfaceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.keys_file = self.home / "keys.yaml"
        env = mock.patch.dict(os.environ, {
            "ARSENAL_HOME": str(self.home),
            "ARSENAL_KEYS": str(self.keys_file),
        })
        env.start()
        self.addCleanup(env.stop)
        fast = mock.patch.dict(
            surface._PROVIDER_INTERVAL,
            {name: 0.0 for name in surface._PROVIDER_INTERVAL})
        fast.start()
        self.addCleanup(fast.stop)
        self.logs = []
        self.warnings = []

    def _eng(self):
        d = self.home / "lab"
        d.mkdir(exist_ok=True)
        (d / "scope.yaml").write_text(
            "domain: example.com\n"
            "in_scope:\n"
            "  domains: [example.com, '*.example.com']\n"
            "  cidrs: ['203.0.113.0/24']\n"
            "rate_limit: 100\n")
        eng = Engagement("lab", profile="quick")
        self.addCleanup(eng.store.close)
        return eng

    def _keys(self, text):
        self.keys_file.write_text(text)

    def _log(self, msg):
        self.logs.append(msg)

    def _warn(self, tool, msg):
        self.warnings.append(f"{tool}: {msg}")

    def _calls(self, srv, path):
        return [query for p, query, _ in srv.hits if p == path]

    def _headers(self, srv, path):
        return next(headers for p, _, headers in srv.hits if p == path)


class TestShodanCensys(_SurfaceTest):
    def test_shodan_names_and_services_follow_the_scope(self):
        payload = {
            "total": 2,
            "matches": [
                {"ip_str": "203.0.113.10", "port": 443,
                 "hostnames": ["app.example.com", "other.example.net"],
                 "product": "nginx", "version": "1.2.3", "transport": "tcp",
                 "cpe": ["cpe:2.3:a:nginx:nginx:1.2.3:*:*:*:*:*:*:*"]},
                {"ip_str": "198.51.100.20", "port": 80,
                 "hostnames": ["dev.example.com"], "product": "apache", "transport": "tcp"},
            ],
        }
        with _api({"/shodan/host/search": payload}) as (base, srv), \
                mock.patch.object(surface, "SHODAN_API", base):
            eng = self._eng()
            self._keys("shodan: shodan-secret-test\n")
            surface.shodan(eng, self._log, self._warn)
        self.assertEqual(sorted(eng.store.values("subdomain")),
                         ["app.example.com", "dev.example.com"])
        self.assertEqual(eng.store.values("port"), ["203.0.113.10:443"])
        service = eng.store.rows("service")[0]
        self.assertEqual(service["value"], "203.0.113.10:443")
        self.assertEqual(service["data"]["product"], "nginx")
        self.assertFalse(eng.scope.allows("198.51.100.20"))
        queries = [q["query"][0] for q in self._calls(srv, "/shodan/host/search") if q.get("query")]
        self.assertIn("hostname:example.com", queries)
        self.assertIn("net:203.0.113.0/24", queries)
        self.assertNotIn("shodan-secret-test", "\n".join(self.logs + self.warnings))

    def test_shodan_cache_avoids_a_second_api_call(self):
        payload = {"total": 0, "matches": []}
        with _api({"/shodan/host/search": payload}) as (base, srv), \
                mock.patch.object(surface, "SHODAN_API", base):
            eng = self._eng()
            self._keys("shodan: k\n")
            surface.shodan(eng, self._log, self._warn)
            first = len(srv.hits)
            surface.shodan(eng, self._log, self._warn)
            self.assertEqual(len(srv.hits), first)
            self.assertGreater(first, 0)

    def test_shodan_query_budget_limits_the_api_calls(self):
        payload = {"total": 0, "matches": []}
        with _api({"/shodan/host/search": payload}) as (base, srv), \
                mock.patch.object(surface, "SHODAN_API", base):
            eng = self._eng()
            self._keys("shodan: k\nlimits:\n  shodan: 1\n")
            surface.shodan(eng, self._log, self._warn)
        self.assertEqual(len(srv.hits), 1)
        self.assertTrue(any("query budget 1" in line for line in self.logs))

    def test_repeated_shodan_matches_are_counted_once(self):
        payload = {"total": 2, "matches": [
            {"ip_str": "203.0.113.10", "port": 443,
             "hostnames": ["app.example.com"]},
            {"ip_str": "203.0.113.10", "port": 443,
             "hostnames": ["app.example.com"]},
        ]}
        with _api({"/shodan/host/search": payload}) as (base, _), \
                mock.patch.object(surface, "SHODAN_API", base):
            eng = self._eng()
            self._keys("shodan: k\nlimits:\n  shodan: 1\n")
            surface.shodan(eng, self._log, self._warn)
        self.assertEqual(len(eng.store.values("subdomain")), 1)
        self.assertTrue(any("+1 name(s), +1 service(s)" in line
                            for line in self.logs), self.logs)

    def test_censys_pat_without_organization_id_is_skipped(self):
        eng = self._eng()
        self._keys("censys:\n  personal_access_token: test-token\n")
        surface.censys(eng, self._log, self._warn)
        self.assertTrue(any("no organization_id" in line for line in self.logs))
        self.assertEqual(self.warnings, [])

    def test_censys_tier_and_limits_set_the_query_budget(self):
        self.assertEqual(
            surface._query_limit({"censys": {"tier": "starter"}}, "censys", "starter"), 5)
        self.assertEqual(
            surface._query_limit({"censys": {"tier": "search"}}, "censys", "search"), 20)
        self.assertEqual(
            surface._query_limit({"limits": {"censys": 3}}, "censys", "core"), 3)
        self.assertEqual(
            surface._query_limit({"limits": {"censys": 99}}, "censys", "starter"), 5)

    def test_an_api_error_does_not_echo_the_key(self):
        with _api({"/shodan/host/search": (401, {"error": "bad key"})}) as (base, _), \
                mock.patch.object(surface, "SHODAN_API", base):
            eng = self._eng()
            self._keys("shodan: never-print-this-key\n")
            surface.shodan(eng, self._log, self._warn)
        self.assertTrue(any("HTTP 401" in w for w in self.warnings))
        self.assertNotIn("never-print-this-key", "\n".join(self.logs + self.warnings))

    def test_censys_platform_pat_and_organization_id(self):
        payload = {"result": {"hits": [
            {"host_v1": {"resource": {
                "ip": "203.0.113.10", "dns": {"names": ["app.example.com"]},
                "services": [{"port": 443, "protocol": "HTTP", "transport_protocol": "TCP",
                              "software": [{"product": "nginx", "version": "1.2.3",
                                            "cpe": "cpe:2.3:a:nginx:nginx:1.2.3:*:*:*:*:*:*:*"}]}]}}},
            {"host_v1": {"resource": {
                "ip": "198.51.100.20", "dns": {"names": ["dev.example.com"]},
                "services": [{"port": 80, "protocol": "HTTP", "transport_protocol": "TCP"}]}}},
        ]}}
        with _api({"/v3/global/search/query": payload}) as (base, srv), \
                mock.patch.object(surface, "CENSYS_PLATFORM_API", base + "/v3/global"):
            eng = self._eng()
            self._keys("censys:\n  personal_access_token: censys-pat-test\n"
                       "  organization_id: org-test-123\n")
            surface.censys(eng, self._log, self._warn)
        self.assertEqual(sorted(eng.store.values("subdomain")),
                         ["app.example.com", "dev.example.com"])
        self.assertEqual(eng.store.values("port"), ["203.0.113.10:443"])
        data = eng.store.rows("service")[0]["data"]
        self.assertEqual((data["product"], data["version"]), ("nginx", "1.2.3"))
        self.assertTrue(srv.posts)
        path, _, headers, body = srv.posts[0]
        self.assertEqual(path, "/v3/global/search/query")
        auth = next(v for k, v in headers.items() if k.lower() == "authorization")
        self.assertEqual(auth, "Bearer censys-pat-test")
        org = next(v for k, v in headers.items() if k.lower() == "x-organization-id")
        self.assertEqual(org, "org-test-123")
        self.assertEqual(body["query"], 'host.dns.names: "example.com"')
        self.assertIn("host.dns.names", body["fields"])
        self.assertIn("host.services.software", body["fields"])
        queries = [b["query"] for _, _, _, b in srv.posts if b and b.get("query")]
        self.assertIn('host.ip: "203.0.113.0/24"', queries)
        self.assertNotIn("censys-pat-test", "\n".join(self.logs + self.warnings))

    def test_censys_legacy_api_id_secret_still_works(self):
        payload = {"code": 200, "status": "OK", "result": {"hits": [
            {"ip": "203.0.113.10", "name": "app.example.com", "services": [
                {"port": 443, "service_name": "HTTP", "transport_protocol": "TCP",
                 "software": [{"uniform_resource_identifier":
                               "cpe:2.3:a:nginx:nginx:1.2.3:*:*:*:*:*:*:*"}]}]},
        ]}}
        with _api({"/api/v2/hosts/search": payload}) as (base, srv), \
                mock.patch.object(surface, "CENSYS_API", base + "/api"):
            eng = self._eng()
            self._keys("censys:\n  api_id: test-id\n  api_secret: censys-secret-test\n")
            surface.censys(eng, self._log, self._warn)
        self.assertEqual(eng.store.values("subdomain"), ["app.example.com"])
        self.assertEqual(eng.store.values("port"), ["203.0.113.10:443"])
        headers = self._headers(srv, "/api/v2/hosts/search")
        auth = next(v for k, v in headers.items() if k.lower() == "authorization")
        self.assertTrue(auth.startswith("Basic "))
        queries = [q["q"][0] for q in self._calls(srv, "/api/v2/hosts/search") if q.get("q")]
        self.assertIn('dns.names: "example.com"', queries)
        self.assertIn('ip: "203.0.113.0/24"', queries)
        self.assertNotIn("censys-secret-test", "\n".join(self.logs + self.warnings))

    def test_a_missing_key_is_a_skip_not_a_failure(self):
        surface.shodan(self._eng(), self._log, self._warn)
        self.assertTrue(any("no shodan key" in line for line in self.logs))
        self.assertEqual(self.warnings, [])


class TestDorks(_SurfaceTest):
    def test_dork_list_is_written_without_google_key(self):
        eng = self._eng()
        surface.dorks(eng, self._log, self._warn)
        text = (eng.dir / "recon" / "dorks.txt").read_text()
        self.assertIn("site:example.com filetype:pdf", text)
        self.assertEqual(len(eng.store.rows("dork")), 11)
        self.assertTrue(any("not run (no google" in line for line in self.logs))

    def test_google_results_keep_only_in_scope_urls_and_never_log_the_key(self):
        payload = {"items": [
            {"link": "https://app.example.com/doc.pdf", "title": "doc"},
            {"link": "https://outside.example.net/page", "title": "outside"},
        ]}
        with _api({"/customsearch/v1": payload}) as (base, srv), \
                mock.patch.object(surface, "GOOGLE_API", base + "/customsearch/v1"):
            eng = self._eng()
            self._keys("google:\n  api_key: google-secret-test\n  cx: test-cx\n")
            surface.dorks(eng, self._log, self._warn)
        self.assertEqual(eng.store.values("url"), ["https://app.example.com/doc.pdf"])
        self.assertEqual(len(srv.hits), 11)
        self.assertNotIn("google-secret-test", "\n".join(self.logs + self.warnings))

    def test_dry_run_writes_nothing(self):
        eng = self._eng()
        eng.runner.dry_run = True
        surface.dorks(eng, self._log, self._warn)
        self.assertFalse((eng.dir / "recon" / "dorks.txt").exists())
        self.assertEqual(eng.store.rows("dork"), [])
        self.assertTrue(any("(dry-run)" in line for line in self.logs))


class TestGitHub(_SurfaceTest):
    def test_code_hits_are_metadata_and_not_secret_fragments(self):
        payload = {"total_count": 2, "items": [
            {"path": "app/config.py", "html_url": "https://github.com/acme/x/blob/main/app/config.py",
             "repository": {"full_name": "acme/x", "html_url": "https://github.com/acme/x"},
             "text_matches": [{"fragment": "password=hunter2"}]},
            {"path": "data/privacy_policy.md",
             "html_url": "https://github.com/other/data/blob/main/data/privacy_policy.md",
             "repository": {"full_name": "other/data", "html_url": "https://github.com/other/data"}}]}
        with _api({"/search/code": payload}) as (base, srv), \
                mock.patch.object(surface, "GITHUB_API", base):
            eng = self._eng()
            eng.store.add("code", "other/data:data/old_privacy.md", "github-code",
                          {"path": "data/old_privacy.md"})
            self._keys("github: github-secret-test\n")
            surface.github_code(eng, self._log, self._warn)
        rows = eng.store.rows("code")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], "acme/x:app/config.py")
        self.assertEqual(rows[0]["data"]["url"],
                         "https://github.com/acme/x/blob/main/app/config.py")
        self.assertNotIn("hunter2", json.dumps(rows))
        headers = self._headers(srv, "/search/code")
        auth = next(v for k, v in headers.items() if k.lower() == "authorization")
        self.assertEqual(auth, "Bearer github-secret-test")
        self.assertNotIn("github-secret-test", "\n".join(self.logs + self.warnings))
        self.assertTrue(any("+1 code hit(s) from 5 query(ies)" in line
                            for line in self.logs), self.logs)
        self.assertTrue(any("1 data/doc hit(s) skipped" in line for line in self.logs),
                        self.logs)
        self.assertTrue(any("pruned 1 data/doc hit(s)" in line for line in self.logs),
                        self.logs)

    def test_a_missing_token_is_a_skip(self):
        eng = self._eng()
        surface.github_code(eng, self._log, self._warn)
        self.assertTrue(any("no github token" in line for line in self.logs))
        self.assertEqual(eng.store.rows("code"), [])


class TestSurfaceStage(_SurfaceTest):
    def test_it_is_between_passive_and_active(self):
        self.assertEqual(pipeline.STAGES,
                         ["passive", "surface", "active", "crawl", "discover", "scan"])
        self.assertEqual(pipeline.STAGE_TOOLS["surface"],
                         ["shodan", "censys", "dorks", "github-code"])

    def test_one_surface_step_does_not_finish_the_stage(self):
        eng = self._eng()
        pipeline.only_tools(eng, ["shodan"])
        log = []
        self.assertTrue(pipeline.run_stage(eng, "surface", log.append))
        self.assertIsNone(eng.store.stage_status("surface"))
        self.assertTrue(any("not marked done" in line for line in log))
        self.assertEqual(eng.store.rows("dork"), [])

    def test_all_surface_steps_mark_it_done(self):
        eng = self._eng()
        pipeline.only_tools(eng, list(pipeline.STAGE_TOOLS["surface"]))
        self.assertTrue(pipeline.run_stage(eng, "surface", lambda msg: None))
        self.assertEqual(eng.store.stage_status("surface"), "done")
        self.assertTrue((eng.dir / "recon" / "dorks.txt").exists())


if __name__ == "__main__":
    unittest.main()
