"""Human-approved validation actions (Option A).

A request names a capability and one in-scope target. It is stored as pending and
nothing is executed. `approve` checks the scope again, runs the capability once
through the Runner, and keeps the command and its full output under evidence/. The
agent layer will create requests here; a person still runs approve.
"""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import capabilities

_PARAM = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$")
_UNSAFE_TARGET = set("'\"`\\${} \t\r\n")


def _target(eng, target: str) -> str:
    value = str(target).strip()
    if not value:
        raise ValueError("a target URL is required")
    if any(ch in _UNSAFE_TARGET for ch in value):
        raise ValueError("the target URL contains characters not allowed in a command")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("the target must be an http(s) URL")
    if not eng.scope.allows(value):
        raise ValueError(f"{value} is outside the scope of this engagement")
    return value


def _subs(capability, eng, task_id: str, target: str, params: dict) -> dict:
    if capability.id == "validate.sqli":
        param = str(params.get("param") or "").strip()
        if not _PARAM.fullmatch(param):
            raise ValueError("a parameter name is required for validate.sqli")
        if param not in parse_qs(urlsplit(target).query, keep_blank_values=True):
            raise ValueError(f"the target URL does not carry the parameter '{param}'")
        params = {"param": param}
    return {
        "target": target,
        "param": params.get("param", ""),
        "outdir": str(eng.dir / "evidence" / task_id),
    }


def request(eng, capability_id: str, target: str, params: dict | None = None) -> dict:
    cap = capabilities.get(capability_id)
    if cap is None:
        raise ValueError(f"unknown capability: {capability_id}")
    if not cap.approval or not cap.command:
        raise ValueError(f"{capability_id} does not need approval; it is part of the pipeline")
    url = _target(eng, target)
    task_id = f"req-{uuid.uuid4().hex[:12]}"
    subs = _subs(cap, eng, task_id, url, params or {})
    command = cap.command.format(**subs)
    eng.store.request_approval(task_id, cap.id, url, subs_param(subs),
                               cap.risk, command)
    return eng.store.approval(task_id)


def subs_param(subs: dict) -> dict:
    """Only the payload fields; the path and target are stored separately."""
    return {"param": subs["param"]} if subs.get("param") else {}


def list_pending(eng, status: str | None = None) -> list[dict]:
    return eng.store.approvals(status)


def reject(eng, task_id: str, operator: str | None = None) -> dict:
    row = eng.store.approval(task_id)
    if row is None:
        raise ValueError(f"no request {task_id}")
    if row["status"] != "pending":
        raise ValueError(f"{task_id} is {row['status']}, not pending")
    eng.store.decide_approval(task_id, "rejected", operator)
    return eng.store.approval(task_id)


def approve(eng, task_id: str, operator: str | None = None) -> dict:
    row = eng.store.approval(task_id)
    if row is None:
        raise ValueError(f"no request {task_id}")
    if row["status"] != "pending":
        raise ValueError(f"{task_id} is {row['status']}, not pending")
    cap = capabilities.get(row["capability"])
    if cap is None or not cap.command:
        eng.store.decide_approval(task_id, "failed", operator,
                                  error="capability has no command")
        raise ValueError(f"{row['capability']} has no command")

    try:
        url = _target(eng, row["target"])
        subs = _subs(cap, eng, task_id, url, row["params"])
    except ValueError as e:
        eng.store.decide_approval(task_id, "failed", operator, error=str(e))
        raise

    directory = Path(subs["outdir"])
    directory.mkdir(parents=True, exist_ok=True)
    eng.store.decide_approval(task_id, "approved", operator)
    eng.store.task_started(task_id, "validate", cap.id, url, None,
                           {"capability": cap.id, "risk": cap.risk})
    result = eng.runner.run(cap.id, cap.command, subs,
                            timeout=cap.timeout, capture=True)
    (directory / "command.txt").write_text(result.get("cmd", ""), encoding="utf-8")
    (directory / "stdout.txt").write_text(result.get("stdout", ""), encoding="utf-8")
    (directory / "stderr.txt").write_text(result.get("stderr", ""), encoding="utf-8")
    (directory / "result.json").write_text(json.dumps({
        "capability": cap.id, "target": url, "params": row["params"],
        "rc": result.get("rc"), "error": result.get("error"),
        "secs": result.get("secs"),
    }, indent=2), encoding="utf-8")
    failed = result.get("error") or result.get("rc") != 0
    status = "failed" if failed else "done"
    error = result.get("error") or (None if not failed else f"exit code {result.get('rc')}")
    eng.store.task_finished(task_id, status, error)
    eng.store.decide_approval(task_id, status, operator, error=error,
                              evidence=str(directory))
    return eng.store.approval(task_id)
