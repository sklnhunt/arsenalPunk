"""Tool-version checks. Run: python3 tests/test_versions.py"""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal import config, versions


class TestReadingAVersion(unittest.TestCase):
    def test_from_the_python_package_it_was_installed_with(self):
        with tempfile.TemporaryDirectory() as d:
            venv = Path(d) / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
            site = venv / "lib/python3.12/site-packages"
            for dist in ("arjun-2.2.7.dist-info", "requests-2.34.2.dist-info",
                         "theHarvester-4.11.1.dist-info", "detect_secrets-1.5.0.dist-info",
                         "xnlinkfinder-8.2.dist-info"):
                (site / dist).mkdir(parents=True)
            for script in ("arjun", "theHarvester", "xnLinkFinder", "detect-secrets", "not-installed"):
                (venv / "bin" / script).write_text(f"#!{venv}/bin/python3\n")

            def version(binary):
                return versions.python_package_version(venv / "bin" / binary, binary)

            self.assertEqual(version("arjun"), "2.2.7")
            # the binary need not be spelled like the package
            self.assertEqual(version("theHarvester"), "4.11.1")
            self.assertEqual(version("xnLinkFinder"), "8.2")
            self.assertEqual(version("detect-secrets"), "1.5.0")
            self.assertEqual(version("not-installed"), None)

    def test_a_compiled_program_is_never_taken_for_a_python_package_of_the_same_name(self):
        # real case, the first time `arsenal doctor` compared versions: the Go tool
        # httpx was reported as 0.28.1 — the Python httpx library installed beside it
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home / ".local/lib/python3.12/site-packages/httpx-0.28.1.dist-info").mkdir(parents=True)
            (home / "bin").mkdir()
            go_binary = home / "bin/httpx"
            go_binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 40)
            shell_wrapper = home / "bin/dnsreaper"                  # runs Python, but is not a Python script
            shell_wrapper.write_text("#!/bin/sh\nexec python main.py \"$@\"\n")
            with mock.patch.object(versions.Path, "home", return_value=home):
                self.assertIsNone(versions.python_package_version(go_binary, "httpx"))
                self.assertIsNone(versions.python_package_version(shell_wrapper, "dnsreaper"))

    def test_from_the_user_site_when_the_tool_has_no_environment_of_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home / ".local/lib/python3.12/site-packages/waymore-8.9.dist-info").mkdir(parents=True)
            script = home / ".local/bin/waymore"
            script.parent.mkdir(parents=True)
            script.write_text("#!/usr/bin/python3\n")
            with mock.patch.object(versions.Path, "home", return_value=home):
                self.assertEqual(versions.python_package_version(script, "waymore"), "8.9")

    def test_from_the_system_packages(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "some-package-1.0.dist-info").mkdir()
            script = Path(d) / "some-package"
            script.write_text("#!/usr/bin/python3\n")
            with mock.patch.object(versions, "_SYSTEM_SITES", (d,)):
                self.assertEqual(versions.python_package_version(script, "some_package"), "1.0")

    def test_a_number_inside_a_word_or_a_path_is_not_a_version(self):
        # real case: dnsreaper printed a traceback, and "3.12" of "python3.12/" in it
        # was taken for a version
        py = Path(sys.executable)

        def prints(text):
            return versions.printed_version(py, ["-c", f"print({text!r})"])

        self.assertIsNone(prints('  File "/home/x/.venv/lib/python3.12/site-packages/d/main.py", line 6'))
        self.assertIsNone(prints("built with go1.26.0"))
        self.assertIsNone(prints("see /releases/v2.1.1/ for details"))
        self.assertEqual(prints("built with go1.26.0; tool v1.2.3"), "1.2.3")

    def test_from_what_the_tool_prints(self):
        py = Path(sys.executable)
        self.assertEqual(versions.printed_version(py, ["-c", "print('[INF] Current Version: v2.17.0')"]), "2.17.0")
        self.assertEqual(versions.printed_version(
            py, ["-c", "import sys; sys.stderr.write('puredns version v2.1.1')"]), "2.1.1")
        self.assertEqual(versions.printed_version(py, ["-c", "print('ffuf version: 2.1.0-dev')"]), "2.1.0-dev")
        self.assertEqual(versions.printed_version(py, ["-c", "print('usage: tool [options]')"]), None)
        self.assertEqual(versions.printed_version(py, ["-c", "print('tool v1.4')"],
                                                  re.compile(r"tool v(\d+\.\d+)")), "1.4")

    def test_why_a_banner_with_an_address_in_it_cannot_be_the_source(self):
        # arjun's help text names 127.0.0.1 before any version: the first
        # version-shaped token would be an address
        py = Path(sys.executable)
        self.assertEqual(versions.printed_version(py, ["-c", "print('--proxy 127.0.0.1:8080  v2.2.7')"]),
                         "127.0.0.1")

    def test_the_module_version_inside_a_go_binary(self):
        def fake_go(text):
            d = tempfile.TemporaryDirectory()
            self.addCleanup(d.cleanup)
            go = Path(d.name) / "go"
            go.write_text("#!/bin/sh\ncat <<'OUT'\n" + text + "\nOUT\n")
            go.chmod(0o755)
            return d.name

        built = ("/usr/bin/jsluice: go1.27.4\n\tpath\tgithub.com/BishopFox/jsluice/cmd/jsluice\n"
                 "\tmod\tgithub.com/BishopFox/jsluice\tv0.0.0-20240110145140-0ddfab153e06\th1:xa\n"
                 "\tdep\tgithub.com/x/y\tv1.0.0\th1:zz")
        with mock.patch.dict(os.environ, {"PATH": fake_go(built) + os.pathsep + os.environ["PATH"]}):
            self.assertEqual(versions.go_module_version(Path("/usr/bin/jsluice")),
                             "v0.0.0-20240110145140-0ddfab153e06")
        # what pdtm builds: `go build` outside a module leaves no version in the binary
        outside = "/home/x/.pdtm/go/bin/subfinder: go1.26.0\n\tpath\tcommand-line-arguments"
        with mock.patch.dict(os.environ, {"PATH": fake_go(outside) + os.pathsep + os.environ["PATH"]}):
            self.assertIsNone(versions.go_module_version(Path("/x/subfinder")))
        with mock.patch.dict(os.environ, {"PATH": tempfile.gettempdir()}):      # no go anywhere
            self.assertIsNone(versions.go_module_version(Path("/x/subfinder")))


class TestInstalledVersion(unittest.TestCase):
    def _fake(self, text):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        fake = Path(d.name) / "sometool"
        fake.write_text("#!/bin/sh\n" + text + "\n")
        fake.chmod(0o755)
        return str(fake)

    def test_not_installed(self):
        with mock.patch.object(versions.shutil, "which", return_value=None):
            self.assertIsNone(versions.installed_version({"bin": "nope"}, {}))

    def test_asked_once_per_binary_until_it_changes(self):
        path = self._fake("echo 'sometool version v9.9.9'")
        spec = {"bin": "sometool"}
        with mock.patch.object(versions.shutil, "which", return_value=path):
            cache = {}
            self.assertEqual(versions.installed_version(spec, cache), "9.9.9")
            with mock.patch.object(versions, "printed_version", side_effect=AssertionError("asked again")):
                self.assertEqual(versions.installed_version(spec, cache), "9.9.9")
            Path(path).write_text("#!/bin/sh\necho 'sometool version v10.0.0'\n")     # reinstalled
            self.assertEqual(versions.installed_version(spec, cache), "10.0.0")

    def test_version_args_override_and_a_python_package_is_tried_first(self):
        with tempfile.TemporaryDirectory() as d:
            venv = Path(d) / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "pyvenv.cfg").write_text("")
            (venv / "lib/python3.12/site-packages/arjun-2.2.7.dist-info").mkdir(parents=True)
            script = venv / "bin/arjun"
            script.write_text(f"#!{venv}/bin/python3\n")
            with mock.patch.object(versions.shutil, "which", return_value=str(script)):
                # nothing is run: the package says 2.2.7, and the banner would have said 127.0.0.1
                with mock.patch.object(versions, "printed_version", side_effect=AssertionError("ran the tool")):
                    self.assertEqual(versions.installed_version({"bin": "arjun"}, {}), "2.2.7")

    def test_a_tool_that_prints_no_version_takes_the_one_in_its_binary(self):
        path = self._fake("echo 'Usage: jsluice <mode> [options] [file...]'")
        spec = {"bin": "jsluice"}
        with mock.patch.object(versions.shutil, "which", return_value=path), \
                mock.patch.object(versions, "go_module_version", return_value="v0.1.0") as gomod:
            self.assertEqual(versions.installed_version(spec, {}), "v0.1.0")
            gomod.assert_called_once_with(Path(path).resolve())


class TestCheck(unittest.TestCase):
    TOOLS = {"jsluice": {"bin": "jsluice", "validated_with": "v0.1.0"},
             "jsluice-strings": {"bin": "jsluice"},                # shares the binary and its pin
             "nuclei": {"bin": "nuclei", "validated_with": "3.11.1"},
             "graphw00f": {"bin": "graphw00f"}}

    def _check(self, installed):
        """installed: {binary: version as read, or None when it cannot be read}."""
        with mock.patch.object(versions.shutil, "which",
                               side_effect=lambda b: f"/bin/{b}" if b in installed else None), \
                mock.patch.object(versions, "installed_version",
                                  side_effect=lambda spec, cache: installed.get(spec["bin"])), \
                mock.patch.object(versions, "_save"):
            return versions.check(self.TOOLS)

    def test_a_tool_without_its_own_pin_takes_that_of_the_tool_with_the_same_binary(self):
        self.assertEqual(versions.validated_with(self.TOOLS, "jsluice-strings"), "0.1.0")
        self.assertEqual(versions.validated_with(self.TOOLS, "jsluice"), "0.1.0")
        self.assertIsNone(versions.validated_with(self.TOOLS, "graphw00f"))

    def test_every_state(self):
        rows = self._check({"jsluice": "0.1.0", "nuclei": "3.12.0", "graphw00f": None})
        self.assertEqual({r["tool"]: r["state"] for r in rows},
                         {"jsluice": "ok", "jsluice-strings": "ok", "nuclei": "differs",
                          "graphw00f": "unknown"})
        by_tool = {r["tool"]: r for r in rows}
        self.assertEqual((by_tool["nuclei"]["version"], by_tool["nuclei"]["validated"]), ("3.12.0", "3.11.1"))
        self.assertTrue(all(r["installed"] for r in rows))

    def test_missing_and_never_validated(self):
        states = {r["tool"]: r["state"] for r in self._check({"graphw00f": "1.0"})}
        self.assertEqual(states, {"jsluice": "missing", "jsluice-strings": "missing",
                                  "nuclei": "missing", "graphw00f": "unpinned"})

    def test_a_warning_per_tool_of_another_version_than_the_validated_one(self):
        with mock.patch.object(versions, "check", return_value=self._check(
                {"jsluice": "0.1.0", "nuclei": "3.12.0", "graphw00f": None})):
            self.assertEqual(versions.warnings(self.TOOLS), [
                "nuclei 3.12.0 is installed; its template and parser were validated with 3.11.1"])


class TestThePinsInToolsYaml(unittest.TestCase):
    def test_every_pin_looks_like_a_version(self):
        tools = config.load_tools()
        for tool, spec in tools.items():
            if spec.get("validated_with"):
                self.assertRegex(spec["validated_with"], r"^\d+\.\d+", tool)
            for args in ([spec["version_args"]] if spec.get("version_args") else []):
                self.assertIsInstance(args, list, tool)
                self.assertTrue(all(isinstance(a, str) for a in args), tool)

    def test_every_jspass_resolves_to_the_jsluice_pin(self):
        tools = config.load_tools()
        for tool in ("jsluice", "jsluice-strings", "jsluice-methods", "jsluice-secrets"):
            self.assertEqual(versions.validated_with(tools, tool),
                             str(tools["jsluice"]["validated_with"]).lstrip("v"), tool)


if __name__ == "__main__":
    unittest.main()
