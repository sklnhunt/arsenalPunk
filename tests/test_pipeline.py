"""Pipeline helper tests. Run: python3 tests/test_pipeline.py"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import pipeline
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


class TestAddressScopeStages(unittest.TestCase):
    """An engagement scoped to an address (a lab app on 172.24.77.67:3000), run
    through a real engagement whose runner only renders commands."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        quiet = mock.patch.object(pipeline, "_LOG", lambda msg: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def _eng(self, scope_yaml, name="lab", profile="quick"):
        d = self.home / name
        d.mkdir()
        (d / "scope.yaml").write_text(scope_yaml)
        with mock.patch.dict(os.environ, {"ARSENAL_HOME": str(self.home)}):
            eng = Engagement(name, profile=profile, dry_run=True)
        self.addCleanup(eng.store.close)
        # render every command, also on a machine where the tool is not installed
        eng.runner.have = staticmethod(lambda bin_: True)
        return eng

    @staticmethod
    def _runs(eng):
        """[(tool, command)] the stage rendered, in order."""
        path = eng.dir / "activity.log"
        return [(r["tool"], r["cmd"]) for r in map(json.loads, path.read_text().splitlines())] \
            if path.exists() else []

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

    def test_crawl_reads_js_with_both_jsluice_passes(self):
        # jsluice urls alone returned 4 chunk imports from a bundle holding 42 API paths
        eng = self._eng("domain: target.com\n")
        eng.store.add("live", "http://target.com", "httpx")
        eng.store.add("url", "http://target.com/main.js", "katana")
        log = []
        pipeline.crawl(eng, log.append)
        runs = dict(self._runs(eng))
        self.assertEqual([t for t, _ in self._runs(eng)], ["katana", "jsluice", "jsluice-strings"])
        self.assertIn("jsluice query", runs["jsluice-strings"])
        # disabled in tools.yaml with the reason, which the run shows
        self.assertTrue(any(line.startswith("xnLinkFinder: skipped (") for line in log), log)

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


if __name__ == "__main__":
    unittest.main()
