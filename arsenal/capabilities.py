"""Capability registry: what arsenal may run, how risky it is, and whether a
person has to approve it.

The pipeline's tools are registered from its stage map. Offensive capabilities are
added explicitly and are never part of the automatic pipeline: they carry an
approval requirement and a command template that only the approval path runs.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    stage: str
    risk: str                  # passive|active|intrusive|exploit
    approval: bool
    description: str
    tool: str | None = None
    command: str | None = None
    timeout: int = 900
    produces: tuple[str, ...] = ()


_STAGE_RISK = {
    "passive": "passive",
    "surface": "passive",
    "active": "active",
    "crawl": "active",
    "discover": "active",
    "scan": "active",
}
_STAGE_DESCRIPTION = {
    "passive": "Public sources; no traffic to the target.",
    "surface": "Third-party intelligence; no traffic to the target.",
    "active": "Resolution, port scanning, service detection and web probing.",
    "crawl": "Headless crawl and script analysis.",
    "discover": "Content, parameter, listing, WAF and TLS discovery.",
    "scan": "Known-issue and XSS scanning.",
}

# Capabilities outside the automatic pipeline. The command is a template for the
# Runner; no shell is involved (the template has no pipe/redirection).
_OFFENSIVE = {
    "validate.sqli": Capability(
        id="validate.sqli",
        stage="validate",
        risk="intrusive",
        approval=True,
        description="Detect SQL injection in one parameter with SQLMap; no data dump.",
        tool="sqlmap",
        command=(
            "sqlmap -u '{target}' -p {param} --batch --risk 1 --level 2 "
            "--technique=B --threads 1 --timeout 10 --retries 0 "
            "--output-dir '{outdir}'"
        ),
        produces=("vuln",),
    ),
}


def registry() -> dict[str, Capability]:
    """Every pipeline tool, plus the approval-gated offensive capabilities."""
    from . import config, pipeline

    tools = config.load_tools()
    caps = dict(_OFFENSIVE)
    for stage in pipeline.STAGES:
        for tool in pipeline.STAGE_TOOLS[stage]:
            caps[tool] = Capability(
                id=tool,
                stage=stage,
                risk=_STAGE_RISK.get(stage, "active"),
                approval=False,
                description=_STAGE_DESCRIPTION.get(stage, ""),
                tool=tool if tool in tools else None,
            )
    return caps


def get(name: str) -> Capability | None:
    return registry().get(name)


def requires_approval(name: str) -> bool:
    cap = get(name)
    return bool(cap and cap.approval)
