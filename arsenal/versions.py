"""Tool versions: what is installed against the version each command template and
output parser was validated with (tools.yaml: `validated_with`).

A tool that is not the version arsenal was tested with is the most common reason a
template or a parser stops working quietly — it caused most of the bugs listed in
STATUS.md — so `arsenal doctor` compares the two and `arsenal run` says so before
its first stage. It is a warning and never a block: a newer tool is often fine.

A version is read, in this order:
  1. from the Python package the tool belongs to — but only when the tool is a
     script a Python interpreter runs (pip, pipx), never a compiled program: the
     Python `httpx` library must not answer for the Go tool of the same name. It
     is read out of the package's `<name>-<version>.dist-info` directory;
  2. from the tool itself: `version_args` in tools.yaml, otherwise `-version`;
     the first version it prints;
  3. for a Go binary that prints none (jsluice), from the module version embedded
     in it (`go version -m`).

Answers are cached by binary path, size and modification time: asking twenty tools
takes eight seconds, and a binary changes only when it is reinstalled."""
from __future__ import annotations

import glob
import json
import re
import shutil
import subprocess
from pathlib import Path

# A version as a tool prints it — "v2.17.0", "2.1.0-dev" — and not a number that is
# part of a word or a path: "python3.12/site-packages" in a traceback, "go1.26.0".
VERSION_TOKEN = re.compile(r"(?<![A-Za-z0-9./-])v?(?P<version>\d+\.\d+(?:\.\d+)?(?:[-.][0-9A-Za-z.]+)?)(?![\w/])")
_DIST_INFO = re.compile(r"^(?P<pkg>.+)-(?P<ver>\d[^-]*)\.dist-info$")
_CACHE = Path.home() / ".cache" / "arsenal" / "versions.json"
_SYSTEM_SITES = ("/usr/local/lib/python*/dist-packages", "/usr/lib/python3/dist-packages")
# How the version is read. It is part of every cache key: when the lookup changes,
# answers read the old way are not answers any more.
_HOW = "3"


def _package_name(name: str) -> str:
    """The way a dist-info directory spells a package name: `theHarvester`,
    `detect_secrets` and `xnLinkFinder` all become lower-case words joined by `-`."""
    return re.sub(r"[-_.]+", "-", name.lower()).strip("-")


def _python_script(binary: Path) -> bool:
    """Whether `binary` is a script a Python interpreter runs — a tool installed
    with pip or pipx — and not a compiled program."""
    try:
        with open(binary, "rb") as fh:
            first = fh.readline(300)
    except OSError:
        return False
    return first.startswith(b"#!") and b"python" in first


def python_package_version(binary: Path, name: str) -> str | None:
    """The version of the Python package a tool was installed with, or None."""
    if not _python_script(binary):
        return None
    venv = binary.parent.parent                        # <venv>/bin/<tool>
    if (venv / "pyvenv.cfg").exists():
        patterns = [str(venv / "lib/python*/site-packages")]
    else:
        patterns = [str(Path.home() / ".local/lib/python*/site-packages"), *_SYSTEM_SITES]
    want = _package_name(name)
    for pattern in patterns:
        for site in sorted(glob.glob(pattern)):
            for dist in Path(site).glob("*.dist-info"):
                m = _DIST_INFO.match(dist.name)
                if m and _package_name(m.group("pkg")) == want:
                    return m.group("ver")
    return None


def go_module_version(binary: Path) -> str | None:
    """The module version a Go binary was built from, or None: a binary built with
    `go build` outside its module (what pdtm does) carries none."""
    go = shutil.which("go")
    if not go:
        return None
    try:
        r = subprocess.run([go, "version", "-m", str(binary)], capture_output=True,
                           text=True, errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in r.stdout.splitlines():
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) >= 4 and parts[1] == "mod":
            return parts[3]
    return None


def printed_version(binary: Path, args: list[str], pattern: re.Pattern = VERSION_TOKEN) -> str | None:
    """The first version a tool prints for `args`, or None."""
    try:
        r = subprocess.run([str(binary), *args], capture_output=True, text=True,
                           errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = pattern.search((r.stdout or "") + "\n" + (r.stderr or ""))
    if not m:
        return None
    return m.group(1) if m.groups() else m.group(0)


def installed_version(spec: dict, cache: dict) -> str | None:
    """The version of an installed tool, or None when it is not installed or does
    not say."""
    found = shutil.which(spec["bin"])
    if not found:
        return None
    binary = Path(found).resolve()
    try:
        key = f"{_HOW}|{binary}|{binary.stat().st_size}|{binary.stat().st_mtime_ns}|{spec.get('version_args')}"
    except OSError:
        return None
    if key in cache:
        return cache[key]
    args = spec.get("version_args") or ["-version"]
    version = None if spec.get("version_args") else python_package_version(binary, spec["bin"])
    if version is None:
        version = printed_version(binary, args)
    if version is None:
        version = go_module_version(binary)
    cache[key] = version
    return version


def validated_with(tools: dict, name: str) -> str | None:
    """The version a tool's template and parser were validated with. A tool without
    its own takes that of the first tool with the same binary: the jsluice passes."""
    spec = tools[name]
    if spec.get("validated_with"):
        return str(spec["validated_with"]).lstrip("v")
    for other in tools.values():
        if other.get("bin") == spec.get("bin") and other.get("validated_with"):
            return str(other["validated_with"]).lstrip("v")
    return None


def _load() -> dict:
    try:
        return json.loads(_CACHE.read_text(encoding="utf-8") or "{}")
    except (OSError, ValueError):
        return {}


def _save(cache: dict):
    try:
        _CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = _CACHE.with_name(_CACHE.name + ".tmp")
        tmp.write_text(json.dumps(cache), encoding="utf-8")
        tmp.replace(_CACHE)
    except OSError:
        pass        # a cache that cannot be written only costs the next run eight seconds


def check(tools: dict) -> list[dict]:
    """One row per tool: tool, bin, installed, version, validated, state — with
    state one of ok, differs, unknown (installed, version not readable), unpinned
    (nothing recorded to compare with), missing."""
    cache = _load()
    rows = []
    for name, spec in tools.items():
        installed = shutil.which(spec["bin"]) is not None
        version = installed_version(spec, cache) if installed else None
        validated = validated_with(tools, name)
        if not installed:
            state = "missing"
        elif version is None:
            state = "unknown"
        elif validated is None:
            state = "unpinned"
        else:
            state = "ok" if version.lstrip("v").lower() == validated.lower() else "differs"
        rows.append({"tool": name, "bin": spec["bin"], "installed": installed,
                     "version": version, "validated": validated, "state": state})
    _save(cache)
    return rows


def warnings(tools: dict) -> list[str]:
    """A sentence per installed tool whose version is not the validated one."""
    out = []
    for r in check(tools):
        if r["state"] == "differs":
            out.append(f"{r['tool']} {r['version']} is installed; its template and parser were "
                       f"validated with {r['validated']}")
    return out
