"""Command runner: substitutes placeholders, runs tools, logs every invocation."""
from __future__ import annotations
import shlex
import shutil
import subprocess
import time
import json
from pathlib import Path
from datetime import datetime, timezone


class Runner:
    def __init__(self, eng_dir: Path, dry_run: bool = False):
        self.eng_dir = Path(eng_dir)
        self.dry_run = dry_run
        self.log_path = self.eng_dir / "activity.log"

    def _log(self, record: dict):
        record["ts"] = datetime.now(timezone.utc).isoformat()
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    @staticmethod
    def have(binary: str) -> bool:
        return shutil.which(binary) is not None

    def run(self, tool: str, template: str, subs: dict, timeout: int = 1800) -> dict:
        """Render a command template and execute it. Returns a result dict with
        rc, secs, stdout_tail, stderr_tail and (on failure) error."""
        cmd = template.format(**subs)
        started = time.time()
        if self.dry_run:
            self._log({"tool": tool, "cmd": cmd, "mode": "dry-run"})
            return {"tool": tool, "cmd": cmd, "rc": 0, "dry_run": True, "secs": 0}

        self._log({"tool": tool, "cmd": cmd, "target": subs.get("target") or subs.get("domain")})
        try:
            if ">" in cmd:
                # shell needed for redirection
                proc = subprocess.run(cmd, shell=True, capture_output=True,
                                      text=True, timeout=timeout)
            else:
                proc = subprocess.run(shlex.split(cmd), capture_output=True,
                                      text=True, timeout=timeout)
            res = {"tool": tool, "cmd": cmd, "rc": proc.returncode,
                   "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:]}
        except subprocess.TimeoutExpired as e:
            err = e.stderr.decode(errors="ignore") if isinstance(e.stderr, bytes) else (e.stderr or "")
            res = {"tool": tool, "cmd": cmd, "rc": -1, "error": "timeout",
                   "stderr_tail": err[-2000:]}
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
