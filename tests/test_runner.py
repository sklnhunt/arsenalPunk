"""Runner tests — coreutils only, no network.
Run: python3 tests/test_runner.py"""
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from arsenal.runner import Runner


class TestRunner(unittest.TestCase):
    def setUp(self):
        # a space in the path on purpose: substituted paths must survive shell mode
        self.dir = Path(tempfile.mkdtemp(prefix="arsenal test "))
        self.runner = Runner(self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_pipe_character_in_a_value_does_not_enable_the_shell(self):
        res = self.runner.run("t", "printf {x}", {"x": "a|b"})
        self.assertEqual((res["rc"], res["stdout_tail"]), (0, "a|b"))

    def test_shell_template_with_a_pipe(self):
        infile = self.dir / "in file.txt"
        infile.write_text("a\nb\n")
        res = self.runner.run("t", "cat '{infile}' | wc -l", {"infile": str(infile)})
        self.assertEqual(res["rc"], 0)
        self.assertEqual(res["stdout_tail"].strip(), "2")

    def test_shell_template_with_redirection(self):
        outfile = self.dir / "out file.txt"
        res = self.runner.run("t", "printf hello > '{outfile}'", {"outfile": str(outfile)})
        self.assertEqual(res["rc"], 0)
        self.assertEqual(outfile.read_text(), "hello")

    def test_non_utf8_output_is_not_an_error(self):
        # urlfinder prints bytes that are not valid UTF-8; the run must still be a success
        res = self.runner.run("t", "printf '\\xa9\\x9a'", {})
        self.assertEqual(res["rc"], 0)
        self.assertIn("\ufffd", res["stdout_tail"])

    def test_exit_code_and_stderr_are_reported(self):
        res = self.runner.run("t", "sh -c 'echo boom >&2; exit 3'", {})
        self.assertEqual(res["rc"], 3)
        self.assertIn("boom", res["stderr_tail"])

    def test_timeout_kills_the_whole_pipeline(self):
        # killing only the shell would leave `sleep` running after the "stage" moved on
        marker = 9873                      # a sleep length unique enough to look for
        res = self.runner.run("t", f"sleep {marker} | cat > /dev/null", {}, timeout=1)
        self.assertEqual(res["error"], "timeout")
        time.sleep(0.3)
        # exact process name: a -f pattern would also match any shell whose command
        # line merely mentions this test
        alive = subprocess.run(["pgrep", "-a", "-x", "sleep"], capture_output=True, text=True)
        self.assertNotIn(f"sleep {marker}", alive.stdout, "a timed-out tool outlived its run")

    def test_every_invocation_is_logged(self):
        self.runner.run("t", "true", {})
        self.runner.run("t", "false", {})
        lines = (self.dir / "activity.log").read_text().strip().splitlines()
        self.assertEqual(len(lines), 4)      # one "started" + one "done" record per run

    def test_capture_keeps_the_whole_output(self):
        res = self.runner.run("t", "printf hello", {}, capture=True)
        self.assertEqual(res["stdout"], "hello")
        self.assertNotIn("stdout", self.runner.run("t", "printf hello", {}))


if __name__ == "__main__":
    unittest.main()
