"""Command runner: substitutes placeholders, runs tools, logs every invocation."""
from __future__ import annotations
import os
import shlex
import shutil
import signal
import subprocess
import threading
import time
import json
from pathlib import Path
from datetime import datetime, timezone

# Characters that mean a template needs a shell (a pipe or redirection). Checked on
# the *template*, never on the rendered command: a "|" inside a harvested URL must
# not be able to switch a plain command into shell mode.
SHELL_CHARS = "><|"


def _kill_group(proc):
    """SIGKILL the command's whole process group. Killing only the shell would leave
    a timed-out scanner running as an orphan, still sending traffic after the
    stage has given up on it."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.kill()


class Runner:
    def __init__(self, eng_dir: Path, dry_run: bool = False):
        self.eng_dir = Path(eng_dir)
        self.dry_run = dry_run
        self.log_path = self.eng_dir / "activity.log"
        self._log_lock = threading.Lock()

    def _log(self, record: dict):
        record["ts"] = datetime.now(timezone.utc).isoformat()
        # The scheduler runs tasks in threads; one JSON line at a time.
        with self._log_lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    @staticmethod
    def have(binary: str) -> bool:
        return shutil.which(binary) is not None

    def run(self, tool: str, template: str, subs: dict, timeout: int = 1800,
            capture: bool = False) -> dict:
        """Render a command template and execute it. Returns a result dict with
        rc, secs, stdout_tail, stderr_tail and (on failure) error."""
        cmd = template.format(**subs)
        started = time.time()
        if self.dry_run:
            self._log({"tool": tool, "cmd": cmd, "mode": "dry-run"})
            return {"tool": tool, "cmd": cmd, "rc": 0, "dry_run": True, "secs": 0}

        self._log({"tool": tool, "cmd": cmd, "target": subs.get("target") or subs.get("domain")})
        # errors="replace": a tool printing one non-UTF-8 byte must not turn a
        # finished run into a Python decode error with an unknown exit code.
        # start_new_session: the command leads its own process group, so a timeout
        # can take the tool (and any pipeline it is part of) down with it.
        use_shell = any(ch in template for ch in SHELL_CHARS)
        try:
            proc = subprocess.Popen(cmd if use_shell else shlex.split(cmd), shell=use_shell,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, errors="replace", start_new_session=True)
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:   # a descendant kept the pipe open
                    out, err = "", ""
                res = {"tool": tool, "cmd": cmd, "rc": -1, "error": "timeout",
                       "stderr_tail": (err or "")[-2000:]}
                if capture:
                    res["stdout"] = out or ""
                    res["stderr"] = err or ""
            else:
                res = {"tool": tool, "cmd": cmd, "rc": proc.returncode,
                       "stdout_tail": (out or "")[-2000:], "stderr_tail": (err or "")[-2000:]}
                if capture:
                    res["stdout"] = out or ""
                    res["stderr"] = err or ""
        except Exception as e:  # noqa: BLE001
            res = {"tool": tool, "cmd": cmd, "rc": -1, "error": str(e), "stderr_tail": ""}
        res["secs"] = round(time.time() - started, 1)
        record = {"tool": tool, "rc": res["rc"], "secs": res["secs"], "done": True}
        if res["rc"] != 0:
            # keep the evidence of what went wrong
            record["error"] = res.get("error")
            record["stderr_tail"] = (res.get("stderr_tail") or res.get("stdout_tail") or "")[-800:]
        self._log(record)
        return res
