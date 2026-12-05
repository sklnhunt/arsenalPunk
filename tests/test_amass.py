"""amass v5 lifecycle tests. A stub `amass` script is put first on PATH, so these
need neither the real tool nor the network. They cover the part that must not go
wrong on a pentest machine: an engine that listens on every interface must not be
left running, and one the user started themselves must not be killed.
Run: python3 tests/test_amass.py"""
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from arsenal import pipeline
from arsenal.runner import Runner

COMMANDS = yaml.safe_load((ROOT / "config" / "tools.yaml").read_text())["amass"]["commands"]

# stub amass: `engine` listens on the port until killed; `enum` records whether the
# engine was already listening when it ran; `subs` prints two names.
STUB = """#!/bin/bash
case "$1" in
  engine)
    exec python3 -c "import socket, time
s = socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(); time.sleep(120)" ;;
  enum)
    if python3 -c "import socket; socket.create_connection(('127.0.0.1', {port}), timeout=1)"; then
      echo "enum engine-up" >> "{work}/calls"
    else
      echo "enum engine-DOWN" >> "{work}/calls"
    fi ;;
  subs)
    echo "subs" >> "{work}/calls"
    printf 'a.target.com\\nb.target.com\\n' ;;
esac
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AmassCase(unittest.TestCase):
    """Base: a stub amass on PATH, a captured console log, a free port."""

    def setUp(self):
        self.port = _free_port()
        self.work = Path(tempfile.mkdtemp(prefix="arsenal test "))
        bindir = self.work / "bin"
        bindir.mkdir()
        stub = bindir / "amass"
        stub.write_text(STUB.format(port=self.port, work=self.work))
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self._path = os.environ["PATH"]
        os.environ["PATH"] = f"{bindir}{os.pathsep}{self._path}"
        self._log = pipeline._LOG
        self.lines = []
        pipeline._LOG = self.lines.append
        pipeline.reset_warnings()
        self.out = self.work / "amass.out"

    def tearDown(self):
        self.assertFalse(pipeline._listening(self.port), "an engine was left listening")
        os.environ["PATH"] = self._path
        pipeline._LOG = self._log
        shutil.rmtree(self.work, ignore_errors=True)

    def eng(self, bin="amass", dry_run=False):
        return type("Eng", (), {
            "tools": {"amass": {"bin": bin, "commands": list(COMMANDS)}},
            "runner": Runner(self.work, dry_run=dry_run),
            # staticmethod: a plain function in a class body would be bound, unlike the real one
            "subs": staticmethod(lambda extra=None, **_: {"domain": "target.com", "outfile": str(self.out)}),
        })()

    def calls(self):
        f = self.work / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def started_commands(self):
        return [r["cmd"] for r in self.records() if "cmd" in r and "done" not in r and "mode" not in r]

    def records(self):
        return [json.loads(l) for l in (self.work / "activity.log").read_text().splitlines()]


class TestEngineStartedByArsenal(AmassCase):
    def test_engine_is_up_before_enum_and_stopped_afterwards(self):
        self.assertIsNone(pipeline._amass(self.eng(), self.out, port=self.port))
        self.assertEqual(self.calls(), ["enum engine-up", "subs"])
        self.assertEqual(self.out.read_text(), "a.target.com\nb.target.com\n")
        self.assertTrue(any("starting its collection engine" in l for l in self.lines), self.lines)

    def test_both_commands_are_logged(self):
        pipeline._amass(self.eng(), self.out, port=self.port)
        cmds = self.started_commands()
        self.assertEqual(len(cmds), 2, cmds)
        self.assertTrue(cmds[0].startswith("amass enum -d target.com"), cmds)
        self.assertTrue(cmds[1].startswith("amass subs -d target.com -names >"), cmds)


class TestEngineAlreadyRunning(AmassCase):
    def setUp(self):
        super().setUp()
        self.own = socket.socket()          # stands in for an engine the user started
        self.own.bind(("127.0.0.1", self.port))
        self.own.listen()

    def tearDown(self):
        self.own.close()
        super().tearDown()

    def test_it_is_used_and_left_alone(self):
        self.assertIsNone(pipeline._amass(self.eng(), self.out, port=self.port))
        self.assertEqual(self.calls(), ["enum engine-up", "subs"])
        self.assertFalse(any("starting its collection engine" in l for l in self.lines), self.lines)
        self.assertTrue(pipeline._listening(self.port), "an engine that was already running was stopped")
        self.own.close()                    # so tearDown's "nothing left listening" check holds


class TestEngineCannotStart(AmassCase):
    def setUp(self):
        super().setUp()
        # a broken engine: it exits at once instead of listening
        (self.work / "bin" / "amass").write_text('#!/bin/bash\n[ "$1" = engine ] && exit 3\nexit 0\n')

    def test_nothing_is_run_and_it_is_reported(self):
        result = pipeline._amass(self.eng(), self.out, port=self.port, startup_wait=2)
        self.assertEqual(result, "amass: not run (no collection engine)")
        self.assertEqual(self.calls(), [])
        self.assertTrue(any("did not start" in w for w in pipeline.WARNINGS), pipeline.WARNINGS)


class TestSkipConditions(AmassCase):
    def test_disabled(self):
        eng = self.eng()
        eng.tools["amass"]["disabled"] = "not on this machine"
        self.assertEqual(pipeline._amass(eng, self.out, port=self.port),
                         "amass: skipped (not on this machine)")

    def test_binary_missing(self):
        self.assertEqual(pipeline._amass(self.eng(bin="no-such-amass"), self.out, port=self.port),
                         "skip amass: no-such-amass not found")

    def test_dry_run_starts_no_engine_and_runs_nothing(self):
        self.assertIsNone(pipeline._amass(self.eng(dry_run=True), self.out, port=self.port))
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.out.exists())
        self.assertTrue(any("(dry-run) amass subs" in l for l in self.lines), self.lines)


if __name__ == "__main__":
    unittest.main()
