"""The recon/enumeration pipeline. Each stage runs its tools, filters by scope,
and merges results into the asset store with per-tool provenance."""
from __future__ import annotations
import collections
import hashlib
import html
import http.client
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

from . import surface, web
from .candidates import (CONTROL, JUNK, TRANSPORT, crawl_seeds, plausible_endpoint_path, wrong_scheme)
from .parsers import _NUCLEI_VULN, _strip_default_port
from .scheduler import Scheduler, Task
from .scope import Scope

STAGES = ["passive", "surface", "active", "crawl", "discover", "scan"]

# Tools per stage, in the order the stage runs them. Overlapping tools are
# intentional: results are merged+deduped. `listing` is not a tool in tools.yaml but
# a step arsenal performs itself (BUILT_IN, see _listings).
STAGE_TOOLS = {
    "passive":  ["asnmap", "subfinder", "amass", "theHarvester", "dnsreaper",
                 "gau", "waymore", "urlfinder", "trufflehog"],
    "surface":  ["shodan", "censys", "dorks", "github-code"],
    "active":   ["alterx", "puredns", "dnsx", "naabu", "nmap", "httpx"],
    "crawl":    ["katana", "jsluice", "jsluice-strings", "jsluice-methods", "jsluice-secrets",
                 "xnLinkFinder"],
    "discover": ["ffuf", "feroxbuster", "arjun", "listing", "wafw00f", "tlsx"],
    "scan":     ["nuclei", "dalfox"],
}
BUILT_IN = {"listing", "shodan", "censys", "dorks", "github-code"}
TOOL_STAGE = {tool: stage for stage, tools in STAGE_TOOLS.items() for tool in tools}


# Console logger + per-run warning list. run_stage() points _LOG at the CLI logger.
_LOG = print
WARNINGS: list[str] = []


def reset_warnings():
    WARNINGS.clear()


def _tail(text: str, n: int = 3) -> str:
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    return " | ".join(lines[-n:])[:300]


def _plain(text) -> str:
    """Text that goes into a log line. The lines carry Rich's colour tags, and a
    bracket in the text itself — an IPv6 address, "[INF]" in a tool's stderr, the
    list in "ports must look like [80, 443]" — would be taken for a tag and vanish
    from the output. Before v1.5 the stage name did, from every FAILED line."""
    return str(text).replace("[", "\\[")


def _warn(tool: str, msg: str):
    WARNINGS.append(f"{tool}: {msg}")
    _LOG(f"  [yellow]⚠ {tool}: {_plain(msg)}[/yellow]")


class TargetDown(Exception):
    """A host that was live no longer accepts connections. Raised before a tool
    would send traffic, so the stage stops instead of firing at a closed port."""


# How often, and how far apart, a host is asked whether it is still there.
_ALIVE_TRIES = 3
_ALIVE_WAIT = 2


def _accepts_connections(url: str) -> bool:
    """One TCP connection, no request. False for a closed port, an unreachable
    host, or a URL without a host."""
    p = urlparse(url)
    if not p.hostname:
        return False
    port = p.port or (443 if p.scheme == "https" else 80)
    try:
        with socket.create_connection((p.hostname, port), timeout=4):
            return True
    except OSError:
        return False


def _target_down(eng, target=None) -> str | None:
    """The host that stopped answering, or None.
    Before a tool sends traffic the target is asked whether it is still there. A tool
    that names a `target` is checked against that host only; otherwise the live hosts
    count and one that answers is enough. Several tries, because a host under load can
    refuse a single connection.
    On 5 Dec a lab application restarted during content discovery, and the next fuzzer
    fired at the closed port until somebody looked."""
    if eng.runner.dry_run:
        return None
    urls = [target] if target else eng.store.values("live")
    # scope first, also for a connection that sends nothing
    urls = [u for u in urls if eng.scope.allows(u)][:10]
    if not urls:
        return None
    for i in range(_ALIVE_TRIES):
        if any(_accepts_connections(u) for u in urls):
            return None
        if i + 1 < _ALIVE_TRIES:
            time.sleep(_ALIVE_WAIT)
    return ", ".join(sorted({urlparse(u).netloc for u in urls}))


def _live(eng, log=None) -> list[str]:
    """The live hosts a stage may work on: those of the store that the scope allows
    today. A host the scope no longer covers — the engagement was narrowed after
    the active stage — is left alone, and said so once."""
    live = eng.store.values("live")
    kept = eng.scope.in_scope(live)
    left = [u for u in live if u not in set(kept)]
    if log is not None and left:
        log(f"left alone: {len(left)} live host(s) outside the scope: "
            + ", ".join(_plain(u) for u in left[:5]) + (", …" if len(left) > 5 else ""))
    return kept


# What a tool says on stderr when it failed — as against what several of them print
# on a clean run that simply found nothing (dnsReaper: "We found 0 takeovers … Thats
# all folks!", subfinder and amass: their progress lines). On 11 Dec a domain with
# no takeover was reported as a tool problem.
_FAILED_IN = re.compile(
    r"\berr\b|error|traceback|exception|fatal|panic|fail|cannot|can't|could not|unable|"
    r"not found|no such|invalid|not defined|not permitted|denied|refused|unavailable|"
    r"timeout|timed out|reset by peer|unexpected eof|usage:", re.I)
# …and a line that says of itself that it is no such thing. gau logs
# level=warning msg="error reading config: Config file ~/.gau.toml not found, using
# default config" on every run without that file — "error" and "not found" in it.
_CHATTER = re.compile(
    r"^\W*(?:inf|info|wrn|warn|warning|dbg|debug|verbose|ver|notice)\b|"
    r"\blevel=(?:info|warn|warning|debug|trace)\b", re.I)
# …and a line that explains a notation. dnsReaper prints its legend, `[ . = success,
# + = non-existent domain, x = error (likely rate-limiting)]`, on every run, and "error"
# in it made a clean run with nothing to take over a tool problem (13 Dec, twice).
_LEGEND = re.compile(r"(?:^|[\s,\[])(\S) = \S.*(?:^|[\s,\[])(\S) = \S")


def _stats_line(line: str) -> dict | None:
    """One JSON progress line, as nuclei prints them with `-stats`."""
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) and "requests" in obj else None


def _counted(stderr: str) -> dict | None:
    """The last progress line a tool printed (tools.yaml: stats). With `-silent`,
    that is all nuclei says about a target that never answered it: no finding,
    exit 0 (seen on 11 Dec in a lab under load). Its last line counts requests,
    errors and matches."""
    for line in reversed((stderr or "").splitlines()):
        obj = _stats_line(line)
        if obj:
            return obj
    return None


def _failed_requests(stats) -> str:
    """"2 error(s) on 1 request(s)" when a tool's count says enough of its requests
    did — one in ten: a few are the noise of any real target (23 of about 4,300 on
    a lab server) — else ""."""
    if not stats:
        return ""
    errors, requests = int(stats.get("errors") or 0), int(stats.get("requests") or 0)
    if not errors or (requests and errors < requests / 10):
        return ""
    return f"{errors} error(s) on {requests} request(s)"


def _failures(stderr: str) -> list[str]:
    """The lines of a tool's stderr that tell of a failure."""
    lines = []
    for line in (stderr or "").splitlines()[-40:]:
        text = line.strip()
        if (text and not _CHATTER.search(text) and not _LEGEND.search(text)
                and not _stats_line(text) and _FAILED_IN.search(text)):
            lines.append(text)
    return lines


def _not_answered(tool: str, spec: dict, stderr: str) -> str:
    """`; 2 sources did not answer: alienvault, urlscan` for a tool that says which of its
    own sources did not (tools.yaml: source_failed, a pattern with the source's name in
    it). It is not a failure of the tool — a name with nothing archived has a source or two
    that do not answer — so "nothing found" stands, and says what it is made of. A pattern
    that does not compile is ignored: it would only have added a note."""
    pattern = spec.get("source_failed")
    if not pattern:
        return ""
    try:
        failed = sorted(set(re.findall(pattern, stderr or "")))
    except re.error:
        return ""
    if not failed:
        return ""
    return f"; {len(failed)} source{'s' if len(failed) > 1 else ''} did not answer: {', '.join(failed)}"


def _run_tool(eng, tool: str, template: str, extra: dict, timeout=1800, step=None):
    """Run one tool, print progress, and flag failures instead of hiding them.
    `step` labels one command of a tool that needs several (amass: enum, subs).
    A tool that sends traffic to the target is not started once the target has
    stopped answering: TargetDown is raised and the stage ends (run_stage)."""
    spec = eng.tools[tool]
    if spec.get("disabled"):
        return None, f"{tool}: skipped ({spec['disabled']})"
    if not eng.runner.have(spec["bin"]):
        return None, f"skip {tool}: {spec['bin']} not found"
    if spec.get("sends_traffic"):
        down = _target_down(eng, extra.get("target"))
        if down:
            raise TargetDown(down)
    # A profile may put a ceiling under a tool that can run for an hour on a large
    # target (profiles.yaml: caps). A ceiling that hits is reported like any timeout.
    timeout = min(timeout, int((getattr(eng, "profile", None) or {}).get("caps", {}).get(tool, timeout)))
    target = extra.get("target")
    label = f"{tool} [{step}]" if step else tool
    _LOG(_plain(f"▶ {label}{(' → ' + target) if target else ''} …"))
    res = eng.runner.run(tool, template, eng.subs(extra), timeout=timeout)
    if res.get("dry_run"):
        _LOG(f"  [dim](dry-run) {_plain(res['cmd'])}[/dim]")
        return res, None
    secs = res.get("secs")
    outfile = extra.get("outfile")
    out_empty = bool(outfile) and (not Path(outfile).exists() or Path(outfile).stat().st_size == 0)
    stderr = res.get("stderr_tail") or ""
    err_tail = _tail(stderr)
    failed = _failures(stderr)
    res["stats"] = _counted(stderr) if spec.get("stats") else None
    failed_requests = _failed_requests(res["stats"])
    if res.get("error") == "timeout":
        _warn(tool, f"timed out after {timeout}s (partial output kept)")
    elif res.get("rc", 0) != 0 and res["rc"] not in (spec.get("ok_exit_codes") or []):
        detail = err_tail or _tail(res.get("stdout_tail") or "") or res.get("error") or "no error output"
        _warn(tool, f"exit code {res['rc']} after {secs}s → {detail}")
    elif res.get("rc", 0) != 0 and out_empty:
        # an exit code that means "found something" is only believable with results
        _warn(tool, f"exit code {res['rc']} with no output after {secs}s")
    elif res.get("rc", 0) != 0:
        _LOG(f"  [green]✓[/green] {label} ({secs}s, exit code {res['rc']} = findings)")
    elif out_empty and failed:
        # exit 0 but nothing written and an error on stderr: a silent failure
        _warn(tool, f"no output after {secs}s; stderr → {_tail(chr(10).join(failed))}")
    elif failed_requests:
        # it counted its own requests: too many failed for "nothing found" to mean anything
        _warn(tool, f"no finding, and {failed_requests}: the target did not answer it as it "
                    f"should have. Look at the target, then re-run with --force")
    elif out_empty and spec.get("expect_output_once_found") and eng.store.stored_by(tool):
        # A source may come back empty from a target with nothing for it (11 Dec: gau,
        # 108 s and nothing, for a name that does not resolve). Not from one it has
        # stored addresses for before: then it most likely was refused, and said
        # nothing (13 Dec: gau wrote nothing in 233 s, an hour after 181 s brought
        # 46,702). tools.yaml: expect_output_once_found.
        was = eng.store.stored_by(tool)
        _warn(tool, f"wrote nothing in {secs}s, and {was} address(es) of this engagement were {tool}'s "
                    f"on an earlier run: it may have been refused by its sources"
                    f"{_not_answered(tool, spec, stderr)}. Its stderr is in activity.log")
    elif out_empty and spec.get("expect_output"):
        # a tool that always writes output (tools.yaml: expect_output) went quiet with
        # exit 0 and no stderr — otherwise indistinguishable from a clean run
        _warn(tool, f"wrote nothing in {secs}s with exit 0: nothing to report, or it failed "
                    f"without saying so — its command is in activity.log")
    elif out_empty:
        # Nothing written, nothing wrong on stderr: the tool ran and found nothing.
        _LOG(f"  [green]✓[/green] {label} ({secs}s, nothing found{_not_answered(tool, spec, stderr)})")
    else:
        _LOG(f"  [green]✓[/green] {label} ({secs}s)")
    return res, None


def _cmd(eng, tool: str) -> str:
    return eng.tools[tool]["commands"][0]


# ---------------- amass (v5) ----------------
# The collection engine's API port. amass binds it on every interface, so the engine
# is not something to leave running unnoticed on a pentest machine.
AMASS_PORT = 4000


def _listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _port_owner(port: int):
    """Pid of the process listening on the port, per `ss` (own processes only)."""
    out = subprocess.run(["ss", "-ltnp", f"sport = :{port}"],
                         capture_output=True, text=True, errors="replace").stdout
    m = re.search(r"pid=(\d+)", out)
    return int(m.group(1)) if m else None


def _stop_amass(proc, port: int) -> bool:
    """Stop the engine arsenal started: its whole process group, and whatever is
    listening on the port in case the engine moved to a session of its own. Nothing
    is matched by name, so nothing of the user's can be caught by accident.
    Returns True once nothing listens on the port."""
    def signal_engine(sig):
        try:
            os.killpg(proc.pid, sig)        # started with start_new_session: it leads this group
        except (ProcessLookupError, PermissionError):
            pass
        owner = _port_owner(port)
        if owner:
            try:
                os.kill(owner, sig)
            except (ProcessLookupError, PermissionError):
                pass

    signal_engine(signal.SIGTERM)
    for _ in range(10):
        if not _listening(port):
            break
        time.sleep(1)
    else:
        signal_engine(signal.SIGKILL)
    try:
        proc.wait(timeout=5)       # reap it: no zombie left behind for the CLI's lifetime
    except subprocess.TimeoutExpired:
        pass
    return not _listening(port)


def _amass(eng, out: Path, port: int = AMASS_PORT, startup_wait: int = 60):
    """amass v5 is two commands around a collection engine (tools.yaml has both):
    `enum` has the engine collect into amass's own database (~/.config/amass/asset.db),
    `subs` prints the names found for the domain. The engine is a daemon on `port`.
    `amass enum` can start one by itself, but on this machine that start-up timed out
    once in three tries, and amass never stops it. So arsenal starts an engine only
    when none is listening and stops the one it started; an engine that was already
    running (the user's own) is left alone. Returns a skip message, or None."""
    spec = eng.tools["amass"]
    if spec.get("disabled"):
        return f"amass: skipped ({spec['disabled']})"
    if not eng.runner.have(spec["bin"]):
        return f"skip amass: {spec['bin']} not found"
    enum_cmd, subs_cmd = spec["commands"]
    engine = None
    if not eng.runner.dry_run and not _listening(port):
        _LOG(f"amass: starting its collection engine (amass binds port {port} on every "
             f"interface); arsenal stops it when the stage is done")
        engine = subprocess.Popen([spec["bin"], "engine", "-silent"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        for _ in range(startup_wait):
            if _listening(port):
                break
            time.sleep(1)
        if not _listening(port):
            _stop_amass(engine, port)
            _warn("amass", f"its collection engine did not start listening on port {port}")
            return "amass: not run (no collection engine)"
    try:
        # enum's exit is a warning, not the end: subs still prints what the database holds
        _run_tool(eng, "amass", enum_cmd, {}, timeout=900, step="enum")
        res, msg = _run_tool(eng, "amass", subs_cmd, {"outfile": str(out)}, timeout=120, step="subs")
        return msg
    finally:
        if engine is not None and not _stop_amass(engine, port):
            _warn("amass", f"could not stop the collection engine it started (port {port} still open)")


# ---------------- passive ----------------
def _private_address(value: str) -> bool:
    ip = Scope.ip_of(value)
    return ip is not None and not ip.is_global


def _side_by_side(jobs: dict):
    """Run jobs that do not depend on each other in one thread each, and wait for
    all of them. The first exception ends the stage once the others are done."""
    if len(jobs) == 1:
        return next(iter(jobs.values()))()
    with ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="arsenal") as pool:
        for f in [pool.submit(job) for job in jobs.values()]:
            f.result()


def _harvest(eng, log, tool: str, timeout: int = 1800, extra: dict | None = None,
             noun: str = "assets", scope_filter: bool = True) -> bool:
    """Run one tool that writes one output file, ingest what it wrote and say how
    much that was. Returns False when the tool was skipped."""
    extra = {"outfile": str(eng.out(f"{tool}.out")), **(extra or {})}
    res, msg = _run_tool(eng, tool, _cmd(eng, tool), extra, timeout=timeout)
    if msg:
        log(msg)
        return False
    k, dr = eng.ingest(tool, Path(extra["outfile"]), scope_filter=scope_filter)
    log(f"{tool}: +{k} {noun} ({dr} out-of-scope dropped)")
    return True


def _names(eng, log):
    """The name sources, one after the other, and then the takeover check on what
    they put in the store."""
    _harvest(eng, log, "subfinder")
    out = eng.out("amass.out")
    msg = _amass(eng, out)
    if msg:
        log(msg)
    else:
        k, dr = eng.ingest("amass", out)
        log(f"amass: +{k} assets ({dr} out-of-scope dropped)")
    subs = [s for s in eng.store.values("subdomain") if eng.scope.allows(s)]
    if not subs:
        log("dnsreaper: no names found by the sources before it")
        return
    infile = eng.out("_dnsreaper_in.txt")
    infile.write_text("\n".join(subs) + "\n")
    _harvest(eng, log, "dnsreaper", timeout=900, extra={"infile": str(infile)},
             noun="subdomain takeover(s)")


def _theharvester(eng, log):
    """theHarvester takes a file-name prefix and writes <prefix>.json and .xml — by
    cutting the prefix at its last dot, so the prefix ends in one (.report) and a
    dot in a directory name further up cannot send the report somewhere else."""
    prefix = eng.out("theHarvester.report")
    _harvest(eng, log, "theHarvester", timeout=900, noun="names, hosts, addresses and e-mails",
             extra={"outprefix": str(prefix), "outfile": str(prefix)[:-len(".report")] + ".json"})


def passive(eng, log):
    root = (eng.scope_cfg.get("domain") or "").strip()
    if _private_address(root):
        log(f"passive: skipped ({root} is a private address: public sources hold nothing for it)")
        return
    _harvest(eng, log, "asnmap")

    def archive(tool):
        return lambda: _harvest(eng, log, tool, noun="urls")

    def github():
        org = eng.scope_cfg.get("github_org")
        if org:
            _harvest(eng, log, "trufflehog", timeout=3600, extra={"target": org},
                     noun="secrets", scope_filter=False)
        else:
            log("trufflehog: skipped (no github_org in scope.yaml)")

    # The name sources, theHarvester, the three URL archives and the GitHub scan
    # know nothing about each other, so they run at the same time. One after the
    # other they took 200 s on testasp.vulnweb.com before theHarvester existed;
    # theHarvester alone takes 170 s there, most of it waiting on sources that
    # answer late or not at all.
    _side_by_side({"names": lambda: _names(eng, log),
                   "theHarvester": lambda: _theharvester(eng, log),
                   "gau": archive("gau"), "waymore": archive("waymore"),
                   "urlfinder": archive("urlfinder"), "trufflehog": github})


# ---------------- active ----------------
def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [l.strip() for l in path.read_text(errors="ignore").splitlines() if l.strip()]


def _subdomain_targets(eng) -> list[str]:
    """Every name the active stage must enumerate: what passive sources found, plus
    the scope's own root domains. Passive sources never report the apex itself, so
    without this a run can enumerate a handful of stale names and never the target."""
    names = set(eng.store.values("subdomain"))
    roots = set()
    for pattern in eng.scope.in_domains:
        root = pattern[2:] if pattern.startswith("*.") else pattern
        if root and eng.scope.allows(root):
            roots.add(root)
    for root in sorted(roots):         # in_domains often lists the apex twice: bare + wildcard
        eng.store.add("subdomain", root, "scope")
    return sorted(names | roots)


def _resolve_names(eng, log, subs) -> int | None:
    """Permute and resolve the names in scope: alterx → puredns, then dnsx. Returns
    how many the resolvers kept, or None when neither ran."""
    kept = None
    subs_file = eng.out("_subs_in.txt")
    subs_file.write_text("\n".join(subs))
    # permutations -> resolve
    alt = eng.out("alterx.out")
    res, msg = _run_tool(eng, "alterx", _cmd(eng, "alterx"),
                         {"infile": str(subs_file), "outfile": str(alt)})
    if msg: log(msg)
    # puredns input = the known names PLUS their permutations (alterx omits the originals)
    perm_file = eng.out("_puredns_in.txt")
    perm_file.write_text("\n".join(sorted(set(subs) | set(_read_lines(alt)))))
    if eng.active_ok():
        pd = eng.out("puredns.out")
        res, msg = _run_tool(eng, "puredns", _cmd(eng, "puredns"),
                             {"infile": str(perm_file), "outfile": str(pd)})
        if msg: log(msg)
        else:
            k, dr = eng.ingest("puredns", pd)
            log(f"puredns: +{k} resolved ({dr} out-of-scope dropped)")
            kept = k
    else:
        log("puredns: skipped (stealth profile)")
    # dnsx records + IPs for everything known to resolve (plus the originals)
    dnsx_in = eng.out("_dnsx_in.txt")
    dnsx_in.write_text("\n".join(sorted(set(subs) | set(eng.store.values("resolved")))))
    dx = eng.out("dnsx.out")
    res, msg = _run_tool(eng, "dnsx", _cmd(eng, "dnsx"),
                         {"infile": str(dnsx_in), "outfile": str(dx)})
    if msg: log(msg)
    else:
        k, dr = eng.ingest("dnsx", dx); log(f"dnsx: +{k} records/IPs ({dr} dropped)")
        if kept and not k:
            # puredns resolved names from this list a moment ago
            _warn("dnsx", "wrote nothing, although puredns resolved "
                          f"{kept} name(s) of the same list a moment before: its command is in activity.log")
        kept = k if kept is None else kept + k
    return kept


def _scope_addresses(eng) -> list[str]:
    """Addresses the engagement itself is scoped to (scope.yaml `domain` set to an
    IP). They are stored as 'ip' assets found by "scope", so they are found again
    when a stage is resumed."""
    return sorted(eng.store.values("ip", tool="scope"))


# ---------------- names served through a CDN ----------------
# CNAME suffixes of shared CDN edges. A name whose chain ends in one of them resolves
# to the CDN's address, not the target's, and a port found there is the CDN's port: it
# says nothing about the target. So naabu leaves the name out, and nmap — which reads
# the ports naabu stored, on any run — never sees a port on that address. naabu's own
# -exclude-cdn goes by address ranges and did not know an Akamai edge (on 13 Dec it
# started a 1,000-port scan of an address other sites share, and the ports were named
# by hand instead); nmap then ran -sV -sC on the edges of three of the five names an
# engagement was scoped to. httpx still asks the name for web pages: it is in scope.
_CDN = ("akamaiedge.net", "akamaiedge-st.net", "edgekey.net", "edgesuite.net", "akamaihd.net",
        "akamai.net", "akamaized.net",                           # Akamai
        "cloudfront.net",                                        # Amazon CloudFront
        "fastly.net", "fastlylb.net",                            # Fastly
        "azurefd.net", "azureedge.net", "msecnd.net",            # Azure Front Door and CDN
        "cdn.cloudflare.net", "b-cdn.net", "kxcdn.com", "llnwd.net", "sucuridns.com",
        "stackpathdns.com", "edgio.net")


def _in_cdn(name: str) -> str | None:
    """The CDN suffix `name`'s chain ends in, by whole label: `notedgekey.net` and
    `edgekey.net.example.com` are not `edgekey.net`."""
    n = name.lower().rstrip(".")
    for suffix in _CDN:
        if n == suffix or n.endswith("." + suffix):
            return suffix
    return None


def _cdn_fronted(eng) -> tuple[dict[str, str], set[str], set[str]]:
    """(name → the CDN suffix its CNAME chain ends in, every name served through a CDN,
    the IPv4 addresses those names resolve to).
    Read from the records dnsx stored (`resolved` rows: `cname`, `a`), so a dry run,
    where dnsx does not run, knows only what an earlier real run stored.
    A name goes into the second set also when it has no CNAME of its own but shares an
    address with one that has: it is the same edge. An address is returned so that nmap
    leaves out ports an earlier run found on it."""
    fronted, addresses = {}, {}
    for r in eng.store.rows("resolved"):
        chain = [c for c in (r["data"].get("cname") or []) if isinstance(c, str)]
        hit = next((s for c in reversed(chain) if (s := _in_cdn(c))), None)
        if hit:
            fronted[r["value"]] = hit
        if r["data"].get("a"):
            addresses[r["value"]] = set(r["data"]["a"])
    edge = set().union(*(addresses[n] for n in fronted)) if fronted else set()
    behind = set(fronted) | {n for n, a in addresses.items() if a & edge}
    return fronted, behind, edge


_PORTS = re.compile(r"\d{1,5}(?:-\d{1,5})?(?:,\s*\d{1,5}(?:-\d{1,5})?)*")


def _ports_spec(eng) -> str | None:
    """The ports named in scope.yaml (`ports: [80, 443, 3000-3010]`) as naabu's
    `-p` argument, or None when it names none. An application on a non-standard
    port is not among naabu's top 1000. The list is validated: it becomes part of
    a command line."""
    ports = eng.scope_cfg.get("ports")
    if not ports:
        return None
    items = [str(p).strip() for p in ports] if isinstance(ports, (list, tuple)) else [str(ports).strip()]
    spec = ",".join(dict.fromkeys(items))
    valid = _PORTS.fullmatch(spec) and all(0 < int(n) < 65536 for n in re.findall(r"\d+", spec))
    if not valid:
        raise ValueError(f"scope.yaml `ports` must look like [80, 443, 3000-3010]; got {ports!r}")
    return spec.replace(" ", "")


def _each_port(spec: str) -> list[str]:
    """Expand "3000-3002,80" to ["3000", "3001", "3002", "80"]: a range is naabu's
    syntax, httpx takes one host:port per line."""
    out = []
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        out.extend(str(n) for n in range(int(lo), int(hi or lo) + 1))
    return out


def _naabu_command(eng, spec: str | None) -> str:
    """naabu's command for the ports in `spec` (None: the template as written)."""
    tmpl = _cmd(eng, "naabu")
    if spec is None:
        return tmpl
    if "-top-ports 1000" not in tmpl:
        raise ValueError("tools.yaml `naabu` no longer has `-top-ports 1000`, so "
                         "scope.yaml `ports` cannot be applied to it")
    return tmpl.replace("-top-ports 1000", f"-p {spec}")


def _say_cdn(fronted, behind, probe: str) -> str:
    def how(name):
        return f"{name} ({fronted[name]})" if name in fronted else f"{name} (the same address as one of them)"
    return (f"naabu: {len(behind)} name(s) served through a CDN — their address is the CDN's, not the "
            f"target's — are not port-scanned, and nmap is not run on them: "
            + ", ".join(how(n) for n in sorted(behind)) + f". httpx still asks them for web pages ({probe})")


def active(eng, log):
    subs = _subdomain_targets(eng)
    resolved = None
    if subs:
        resolved = _resolve_names(eng, log, subs)
    else:
        log("no names in scope: skipping permutation and DNS resolution")
    if resolved == 0 and not eng.runner.dry_run:
        # The resolvers kept nothing, so there is no address to scan. Going on ended in
        # naabu's "no valid ipv4 or ipv6 targets were found" and in dnsx and httpx being
        # reported for writing nothing — three tool problems for a misspelt domain
        # (11 Dec, in a lab).
        names = ", ".join(subs[:5]) + (", …" if len(subs) > 5 else "")
        return f"no name in scope resolves ({names}): check the spelling, and that DNS works from here"
    try:
        spec = _ports_spec(eng)
        nb_cmd = _naabu_command(eng, spec)
    except ValueError as e:
        return str(e)        # the stage fails with the reason instead of guessing
    # naabu port scan on in-scope hosts: names that resolve (or all known names if
    # none did) plus the addresses the engagement itself is scoped to. A name served
    # through a CDN stays out (_CDN); an address stays in — it was named.
    hosts = sorted(set(eng.store.values("resolved") or subs) | set(_scope_addresses(eng)))
    fronted, behind, edge = _cdn_fronted(eng)
    scanned = [h for h in hosts if h not in behind]
    hosts_file = eng.out("_hosts.txt")
    hosts_file.write_text("\n".join(scanned))
    if eng.active_ok():
        if behind:
            log(_say_cdn(fronted, behind, f"ports {spec}" if spec else "their 80 and 443"))
        if scanned:
            nb = eng.out("naabu.out")
            if spec:
                log(f"naabu: scanning ports {spec} (scope.yaml) instead of its top 1000")
            res, msg = _run_tool(eng, "naabu", nb_cmd,
                                 {"infile": str(hosts_file), "outfile": str(nb)})
            if msg: log(msg)
            else:
                k, dr = eng.ingest("naabu", nb); log(f"naabu: +{k} open ports")
        else:
            log("naabu: nothing to port-scan: every host in scope is served through a CDN")
        # nmap service detection only on hosts with open ports
        _nmap_from_naabu(eng, log, edge)
    else:
        log("naabu/nmap: skipped (stealth profile)")
    # httpx web probe: every host:port naabu found open — not one on a CDN's address,
    # which was found by an earlier run. Without a port list in scope.yaml the bare
    # hosts go in as well (their 80/443). With one, naabu has looked at exactly those
    # ports — except where the profile skips naabu, or where a name is served through
    # a CDN and was left out of the scan: those are asked for on the named ports, which
    # is where the app is expected.
    probe = {r["value"] for r in eng.store.rows("port")
             if (r["data"].get("ip") or r["value"].split(":")[0]) not in edge}
    if not spec:
        probe |= set(hosts)
    else:
        for host in sorted(set(hosts) if not eng.active_ok() else behind):
            netloc = f"[{host}]" if ":" in host else host       # IPv6 literal
            probe.update(f"{netloc}:{p}" for p in _each_port(spec))
    if not probe and not eng.runner.dry_run:
        # none of the named ports answered, or stealth without a port list (it scans
        # for none): there is nothing to ask, and httpx would only be reported for
        # writing nothing. A dry run still shows the command.
        log("httpx: nothing to probe: no open port is known on any host")
        return "no live web hosts: no open port is known on any host in scope"
    probe_in = eng.out("_httpx_in.txt")
    probe_in.write_text("\n".join(sorted(probe)))
    hx = eng.out("httpx.out")
    res, msg = _run_tool(eng, "httpx", _cmd(eng, "httpx"),
                         {"infile": str(probe_in), "outfile": str(hx)})
    if msg:
        log(msg)
    else:
        k, dr = eng.ingest("httpx", hx); log(f"httpx: +{k} live web hosts ({dr} dropped)")
        _follow_redirects(eng, log)
    if not _live(eng):
        return "no live web hosts, so the target was never reached (see the warnings above)"


# ---------------- redirects ----------------
# How often a redirect may lead to another one before the stage stops following: a
# loop of redirects is a loop, whatever the scope says.
_REDIRECT_ROUNDS = 3


def _origin(url: str) -> str:
    """scheme://host[:port] of a URL, without the default port."""
    p = urlparse(url)
    return _strip_default_port(f"{p.scheme}://{p.netloc}")


def _follow_redirects(eng, log) -> None:
    """A redirect is followed where the scope allows the address it points at, and
    only there. httpx no longer follows any itself (tools.yaml): it followed every
    one silently, to the https of a site already probed on http — two live hosts
    for one — and to hosts the scope did not cover.
    The address is asked once more and becomes a live host of its own: a front end
    on one name and its API on another is how an application is usually built, and
    until now the API host was never recorded, so no stage ever looked at it.
    An address the scope does not cover is not asked for, and is said: it belongs
    in scope.yaml if the programme allows it.
    An origin that is live already is not asked for again: a redirect to it only
    says what it is. One that redirects inside itself is followed, so the origin is
    recorded as live with the page it lands on."""
    live = {_origin(u) for u in eng.store.values("live")}
    followed, said = set(), set()      # each address is asked once, each refusal said once
    for round_ in range(_REDIRECT_ROUNDS):
        targets = []
        for r in eng.store.rows("redirect"):
            to = r["data"].get("location") or ""
            if not to.startswith(("http://", "https://")) or to in followed:
                continue
            where = _origin(to)
            if not eng.scope.allows(to):
                if where not in said:
                    said.add(where)
                    log(f"httpx: {r['value']} redirects to {where}, which the scope does not cover: "
                        f"not followed. Add it to scope.yaml if the programme allows it")
            elif where == _origin(r["value"]) or where not in live:
                followed.add(to)
                targets.append(to)
        if not targets:
            break
        log(f"httpx: following {len(targets)} redirect(s) the scope allows")
        infile = eng.out(f"_httpx_redirects_{round_ + 1}.txt")
        infile.write_text("\n".join(targets))
        hx = eng.out(f"httpx_redirects_{round_ + 1}.out")
        res, msg = _run_tool(eng, "httpx", _cmd(eng, "httpx"),
                             {"infile": str(infile), "outfile": str(hx), "target": targets[0]})
        if msg:
            log(msg)
            break
        k, _ = eng.ingest("httpx", hx)
        live |= {_origin(u) for u in eng.store.values("live")}
        log(f"httpx: +{k} live web host(s) behind redirects")


def _nmap_from_naabu(eng, log, edge=frozenset()):
    """nmap service detection on the hosts naabu found ports open on. An address in
    `edge` is a CDN's (_cdn_fronted) and is left out, also when the port row is from
    an earlier run."""
    ports = eng.store.rows("port")
    byhost, left = {}, 0
    for r in ports:
        h = r["data"].get("ip") or r["value"].split(":")[0]
        if h in edge:
            left += 1
            continue
        byhost.setdefault(h, []).append(str(r["data"].get("port")))
    scanned = found = 0
    for host, plist in list(byhost.items())[:50]:  # bound host count
        if not eng.scope.allows(host):
            continue
        out = eng.out(f"nmap_{host.replace(':','_')}.xml")
        tmpl = _cmd(eng, "nmap").replace("{target}", f"-p {','.join(plist)} {host}")
        res, msg = _run_tool(eng, "nmap", tmpl, {"outfile": str(out)}, timeout=1200)
        if msg:
            continue            # skipped or missing: the file on disk is from an earlier run
        scanned += 1
        if out.exists():
            found += eng.ingest("nmap", out, scope_filter=False)[0]
    if left:
        log(f"nmap: {left} port(s) left out: they are open on a CDN's address")
    log(f"nmap: scanned {scanned} host(s) with open ports, found {found} service(s)")


# ---------------- crawl ----------------
JS_PASSES = ("jsluice", "jsluice-strings", "jsluice-methods", "jsluice-secrets", "xnLinkFinder")
_JS_NOUN = {"jsluice": "urls", "jsluice-strings": "endpoints",
            "jsluice-methods": "endpoints with their method", "jsluice-secrets": "secrets",
            "xnLinkFinder": "endpoints"}


def _script_name(url: str) -> str:
    """A file name for a script URL — its host and path, made safe for a file name —
    so that a tester finds a host's `main.js` under that name in recon/js/."""
    p = urlparse(url)
    name = re.sub(r"[^A-Za-z0-9._-]", "_", f"{p.netloc}_{p.path.strip('/')}".replace("/", "__"))
    if len(name) > 120:            # hashed bundle names: the start, then a digest of the URL
        name = f"{name[:100]}-{hashlib.sha1(url.encode()).hexdigest()[:8]}{os.path.splitext(name)[1]}"
    return name


def _fetch_scripts(eng, log, urls: list[str]) -> dict[str, Path]:
    """The script files in `recon/js/`, fetching those that are not there yet: one
    GET per file at the profile's rate, in scope or not at all.
    The jsluice passes read these local copies, so a file is downloaded once however
    many passes run, a pass can be run again without touching the target, and the
    scripts stay on disk for the tester. (Before, every pass fetched every file
    itself, with no rate limit.) A file is fetched once per engagement: delete
    `recon/js/` to fetch it afresh.
    "In scope" is decided here as well as by whoever built the list: this one
    promised it and did not (13 Dec). So is the port: `https://host:80/…` is in
    scope and is still not asked for."""
    folder = eng.dir / "recon" / "js"
    folder.mkdir(parents=True, exist_ok=True)
    distinct = set(urls)
    urls = eng.scope.in_scope(urls)
    if len(distinct) > len(urls):
        log(f"scripts: {len(distinct) - len(urls)} address(es) outside the scope are not asked for")
    wrong = [u for u in urls if wrong_scheme(u)]
    if wrong:
        log(f"scripts: {len(wrong)} address(es) whose port does not match their scheme "
            f"(https://…:80, http://…:443) are not asked for")
        urls = [u for u in urls if u not in wrong]
    files = {u: folder / _script_name(u) for u in urls}
    todo = [u for u in urls if not files[u].exists()]
    if todo and eng.runner.dry_run:
        log(f"scripts: (dry-run) would fetch {len(todo)} script file(s); "
            f"{len(files) - len(todo)} already on disk")
        return files          # where they would be: the passes still get rendered
    failed = misses = 0
    if todo:
        down = _target_down(eng, todo[0])
        if down:
            raise TargetDown(down)
        log(f"scripts: fetching {len(todo)} script file(s) ({len(files) - len(todo)} already on disk)")
        for u in todo:
            time.sleep(1 / eng.rate)
            try:
                body, _ = web.get(eng, u)
            except urllib.error.HTTPError as e:
                failed += 1
                log(f"  [yellow]scripts: {_plain(u)} answers {e.code}[/yellow]")
                continue
            except (OSError, http.client.HTTPException) as e:
                failed += 1
                if isinstance(e, urllib.error.URLError) and isinstance(e.reason, ssl.SSLError):
                    # the port answers — not in the scheme the address was written with
                    log(f"  [yellow]scripts: {_plain(u)} is not answered over {urlparse(u).scheme}[/yellow]")
                    continue
                misses += 1
                if misses >= 3:
                    # three in a row could not be fetched. Is it the host, or these
                    # addresses? The host is asked itself, as before every tool that
                    # sends traffic. On 13 Dec three archived addresses with the wrong
                    # port for their scheme ended a crawl as "no longer accepts
                    # connections": an address that cannot be fetched is not that.
                    down = _target_down(eng, u)
                    if down:
                        raise TargetDown(down)
                    log(f"  [yellow]scripts: {misses} address(es) in a row could not be fetched, but "
                        f"{_plain(urlparse(u).netloc)} still accepts connections: going on[/yellow]")
                    misses = 0
                    continue
                log(f"  [yellow]scripts: {_plain(u)} could not be fetched ({_plain(e)})[/yellow]")
                continue
            misses = 0
            if body:
                files[u].write_bytes(body)
    have = {u: f for u, f in files.items() if f.exists()}
    log(f"scripts: {len(have)} on disk" + (f", {failed} not fetched" if failed else ""))
    return have


# ---------------- what the crawler is started from ----------------
# Known endpoints the crawler is started from, per live host, once each has been asked
# for once (_pages). Each is a page load in a browser, and about 20 s on a page whose
# actions fail: on 16 Dec, 90 of them ran the crawl to its 1,800 s ceiling.
_CRAWL_SEEDS_MAX = 40
_PAGE_BYTES = 1 << 20             # enough of a page to tell it from another
_PAGE_TYPES = {"text/html", "application/xhtml+xml"}     # what a browser has a page to crawl in


def _page_mark(eng, url: str) -> tuple[str, str, bool]:
    """What `url` answered, as one comparable value — the digest of its first megabyte —
    what it was served as, and whether it is a directory listing. One GET, at the
    engagement's rate."""
    time.sleep(1 / eng.rate)
    body, _, served = web.fetch(eng, url, limit=_PAGE_BYTES, timeout=15)
    return (hashlib.sha256(body).hexdigest(), served,
            served in _PAGE_TYPES and _is_listing(body.decode("utf-8", errors="replace")))


def _cap_per_host(urls: list[str]) -> tuple[list[str], int]:
    """The first _CRAWL_SEEDS_MAX per live host, and how many were over it."""
    kept, per_host, over = [], collections.Counter(), 0
    for u in sorted(urls):
        origin = f"{urlparse(u).scheme}://{urlparse(u).netloc}"
        if per_host[origin] < _CRAWL_SEEDS_MAX:
            per_host[origin] += 1
            kept.append(u)
        else:
            over += 1
    return kept, over


def _pages(eng, log, seeds: list[str]) -> list[str]:
    """The known endpoints that are pages, for the crawler to start from. Each is asked
    for once. A page is served as HTML; a JSON API or a text file is not a page, and a
    browser finds nothing to crawl in it. Nor is a directory listing: the crawler only
    clicks the files in it, each a wait to its timeout (on Juice Shop, 186 s for polling
    addresses), and the discover stage reads a listing without touching its files.
    And a page that answers what its host's front page answers is not a page of its own:
    a single-page app answers every path with its index, and shows its home page for it.
    On 16 Dec, on Juice Shop, 90 known endpoints were given to the crawler as they
    stood — the app's routes spelled as paths, its API, files off a listing: to its
    1,800 s ceiling, and beyond what the front page alone gives in 5 s they led to 152
    polling addresses, the same eight script files per page, and two names off a listing.
    One that answers what another of them answers gives the same, and one that is no
    longer served is not there.
    Nothing is told apart on a host whose front page is not served: this request cannot
    see what the browser would. At most _CRAWL_SEEDS_MAX are given per live host."""
    if not seeds:
        return []
    if eng.runner.dry_run:
        kept, over = _cap_per_host(seeds)
        log(f"crawl: (dry-run) {len(kept)} known endpoint(s) would be asked for once each, to tell "
            f"pages from the front page in disguise, and given to the crawler"
            + (f"; {over} are over {_CRAWL_SEEDS_MAX} per host and are not" if over else ""))
        return kept
    front, why, seen = {}, {}, {}     # live host → what its front page answers (None: not told
    pages, untold = [], []            # apart) and why not; what a page answered → the first of it
    same = alike = gone = plain = listings = 0
    started = time.monotonic()
    for u in sorted(seeds):
        p = urlparse(u)
        origin = f"{p.scheme}://{p.netloc}"
        if origin not in front:
            try:
                down = _target_down(eng, origin)        # one connection, as before anything that sends
                if down:
                    raise TargetDown(down)
                front[origin], why[origin] = _page_mark(eng, origin)[0], None
            except urllib.error.HTTPError as e:
                front[origin], why[origin] = None, f"answers {e.code}"
            except (OSError, http.client.HTTPException, web.OutOfScope):
                front[origin], why[origin] = None, "is not answered"
        try:
            mark, served, listing = _page_mark(eng, u)
        except (urllib.error.HTTPError, web.OutOfScope):
            gone += 1                # not there, not for this client, or not in the scope
        except (OSError, http.client.HTTPException):
            down = _target_down(eng, u)
            if down:
                raise TargetDown(down)
            gone += 1
        else:
            if served not in _PAGE_TYPES:
                plain += 1            # JSON, text, a file: nothing for a browser to crawl
            elif listing:
                listings += 1         # the discover stage reads a listing without clicking its files
            elif front[origin] is None:
                untold.append(u)
            elif mark == front[origin]:
                same += 1
            elif mark in seen:
                alike += 1
            else:
                seen[mark] = u
                pages.append(u)
    kept, over = _cap_per_host(pages + untold)
    said = [f"crawl: {len(seeds)} known endpoint(s) asked for once ({time.monotonic() - started:.1f}s): "]
    said.append(", ".join(part for n, part in (
        (same, f"{same} answer what the front page answers and are not pages of their own"),
        (alike, f"{alike} answer what another of them answers"),
        (gone, f"{gone} not served any more"),
        (plain, f"{plain} answer something that is not a page (JSON, text, a file)"),
        (listings, f"{listings} {'is a directory listing' if listings == 1 else 'are directory listings'}, "
                   f"which the discover stage reads without clicking their files"),
        (len(pages), f"{len(pages)} page(s) of their own")) if n) or f"{len(seeds)} page(s) of their own")
    for origin in sorted(o for o in front if front[o] is None and any(u.startswith(o + "/") for u in untold))[:3]:
        said.append(f"; {urlparse(origin).netloc}'s front page {why[origin]}, so its "
                    f"{sum(1 for u in untold if u.startswith(origin + '/'))} are given untold apart")
    said.append(f" → {len(kept)} given to the crawler as starting pages")
    if over:
        said.append(f", {over} more than {_CRAWL_SEEDS_MAX} per host are not")
    log("".join(said))
    return kept


def _no_crawl(eng) -> str | None:
    """What says why the crawler is not started in this run, or None when it is: the
    profile sends traffic, the run was not narrowed away from it, tools.yaml does not
    disable it, and it is installed. ("" when --tool left it out: that is said once at
    the top.) Nothing is asked of the target for a crawl that will not happen."""
    if not eng.active_ok():
        return "katana: skipped (stealth profile)"
    if not _wanted(eng, "katana"):
        return ""
    if eng.tools["katana"].get("disabled"):
        return f"katana: skipped ({eng.tools['katana']['disabled']})"
    if not eng.runner.have(eng.tools["katana"]["bin"]):
        return f"skip katana: {eng.tools['katana']['bin']} not found"
    return None


# How long the crawler is given for one page (profiles.yaml: katana_time). For all of
# them together it has the tool's ceiling, as any tool has.
_CRAWL_PAGE_SECONDS = 60


def _crawl_page(eng, tmpl, page: str, infile: Path, out: Path, budget: int) -> dict:
    """One run of the crawler from `page` alone, under `budget` seconds. As _run_tool,
    for a step whose time running out is by design: a run that used its time is not a
    failure. A run that failed in any other way is reported like any tool's."""
    down = _target_down(eng, page)
    if down:
        raise TargetDown(down)
    _LOG(f"▶ katana [{_plain(page)}] ({budget}s) …")
    res = eng.runner.run("katana", tmpl, eng.subs({"infile": str(infile), "outfile": str(out)}),
                         timeout=budget)
    secs = res.get("secs")
    if res.get("error") == "timeout":
        _LOG(f"  [yellow]katana {_plain(page)}: used its {budget}s; what it found by then is kept[/yellow]")
    elif res.get("error"):
        _warn("katana", f"{_plain(page)}: {res['error']} after {secs}s")
    elif res.get("rc", 0) != 0:
        failed = _failures(res.get("stderr_tail") or "")
        detail = _tail(chr(10).join(failed)) or _tail(res.get("stdout_tail") or "") or "no error output"
        _warn("katana", f"exit code {res['rc']} on {_plain(page)} after {secs}s → {detail}")
    else:
        _LOG(f"  [green]✓[/green] katana [{_plain(page)}] ({secs}s)")
    return res


def _crawl(eng, log, live: list[str], pages: list[str]):
    """The crawler, started once per page — each live host's front page first, then the
    known pages — each under `katana_time` seconds, all of them under the tool's
    ceiling. One run for every page together is what ran to the 1,800 s ceiling: from
    the front page alone the crawler was done in 6 s; with a second page the two click
    phases ran on for minutes — on Juice Shop, 186 s for polling addresses (16 Dec) —
    and on its own that page took as long. A page that uses its time keeps what it
    found, and that is said: it is the design, not a tool problem. Pages that do not
    fit under the ceiling are named, and are not crawled in this run."""
    tmpl = _cmd(eng, "katana").replace("-d 4", f"-d {eng.profile.get('katana_depth', 4)}")
    each = int(eng.profile.get("katana_time", _CRAWL_PAGE_SECONDS))
    total = int(eng.profile.get("caps", {}).get("katana", 1800))
    queue = list(live) + list(pages)
    if eng.runner.dry_run:
        infile = eng.out("_crawl_001.txt")
        infile.write_text(queue[0] + "\n")
        _run_tool(eng, "katana", tmpl, {"infile": str(infile), "outfile": str(eng.out("katana_001.out"))})
        log(f"crawl: (dry-run) the crawler is started once per page: {len(queue)} page(s), {each} s each")
        return
    found = dropped = spent = used = crawled = 0
    for n, page in enumerate(queue, start=1):
        if total - spent < 5:
            log(f"crawl: {len(queue) - n + 1} page(s) are not crawled in this run: the crawler's ceiling "
                f"of {total} s is used")
            break
        budget = max(5, min(each, total - spent))
        infile, out = eng.out(f"_crawl_{n:03d}.txt"), eng.out(f"katana_{n:03d}.out")
        infile.write_text(page + "\n")
        res = _crawl_page(eng, tmpl, page, infile, out, budget)
        spent += res.get("secs") or 0
        used += res.get("error") == "timeout"
        crawled += 1
        k, dr = eng.ingest("katana", out)
        found += k
        dropped += dr
    log(f"katana: +{found} urls from {crawled} page(s) ({dropped} dropped)"
        + (f"; {used} used the time it was given and kept what was found by then" if used else ""))


def crawl(eng, log):
    live = _live(eng, log)
    if not live:
        log("crawl: no live hosts (run active first)")
        return "no live hosts to crawl (run the active stage first)"
    seeds = crawl_seeds(eng, live)
    silent = _no_crawl(eng)
    if silent is None:
        seeds = _pages(eng, log, seeds)
        _crawl(eng, log, live, seeds)
    elif silent:
        log(silent)
    # JavaScript analysis over the script files collected, one per distinct path
    # (archives hold dozens of cache-buster variants of the same file). The files
    # are fetched once and every pass reads its local copy (_fetch_scripts);
    # jsluice-strings is the pass that finds an SPA's bare API paths and
    # jsluice-methods the one that pairs a path with the call that carries it.
    passes = [t for t in JS_PASSES if _wanted(eng, t)]
    if not passes:
        return
    # every script the store knows of — and only those the scope allows: the store
    # holds what was in scope when it was filed (13 Dec: 171 addresses of four hosts
    # an engagement narrowed to a fifth went for download from here)
    urls = eng.store.values("url") + eng.store.values("live")
    allowed = eng.scope.in_scope(urls)
    if len(allowed) < len(set(urls)):
        log(f"js analysis: {len(set(urls)) - len(allowed)} address(es) outside the scope are left out")
    wrong = [u for u in allowed if wrong_scheme(u)]
    if wrong:
        log(f"js analysis: {len(wrong)} address(es) whose port does not match their scheme are left out")
        allowed = [u for u in allowed if u not in wrong]
    scripts = sorted({u.split("?")[0] for u in allowed if u.split("?")[0].endswith(".js")})
    if not scripts:
        log("js analysis: no .js urls found yet")
        return
    files = _fetch_scripts(eng, log, scripts)
    if not files:
        return
    manifest = eng.out("js", "_manifest.tsv")          # url <TAB> local file
    manifest.write_text("".join(f"{u}\t{p}\n" for u, p in sorted(files.items())))
    for tool in passes:
        if tool == "xnLinkFinder":     # it fetches every file itself: it gets the list
            infile = eng.out("_js.txt")
            infile.write_text("\n".join(sorted(files)))
        else:
            infile = manifest
        out = eng.out(f"{tool}.out")
        res, msg = _run_tool(eng, tool, _cmd(eng, tool),
                             {"infile": str(infile), "outfile": str(out),
                              "params": str(eng.out(f"{tool}.params.txt"))})
        if msg: log(msg); continue
        k, dr = eng.ingest(tool, out)
        log(f"{tool}: +{k} {_JS_NOUN[tool]} from JS ({dr} out-of-scope dropped)")


# ---------------- directory listings ----------------
# What a directory listing looks like across the servers that make them: Apache's
# "Index of /ftp", Python's "Directory listing for /ftp", Tomcat's "Directory
# Listing For /", serve-index's "listing directory /ftp" (Juice Shop). A page
# without such a title still counts when it has the shape every listing has: it
# links to several directories by relative name, and it offers a way up.
_LISTING_TITLE = re.compile(r"<title>\s*(?:index of\s*/|directory listing|listing directory)", re.I)
_TITLE = re.compile(r"<title>\s*(.*?)\s*</title>", re.I | re.S)
_ANCHOR = re.compile(r"<a\s([^>]*)>", re.I)
_HREF = re.compile(r'\bhref\s*=\s*"([^"]*)"', re.I)
_LISTING_MAX = 200            # requests per run, over every host together


def _links(body: str) -> list[tuple[str, bool]]:
    """(href, leads to a directory) for every anchor of a page. A listing marks a
    directory with a trailing slash (Apache, Python's server) or with its icon
    class (serve-index: href="ftp/quarantine", class="icon icon-directory")."""
    out = []
    for attrs in _ANCHOR.findall(body):
        m = _HREF.search(attrs)
        if m:
            href = html.unescape(m.group(1))
            out.append((href, href.endswith("/") or bool(re.search(r'class="[^"]*\bdirectory\b', attrs))))
    return out


def _is_listing(body: str) -> bool:
    if _LISTING_TITLE.search(body):
        return True
    links = _links(body)
    dirs = {h for h, is_dir in links if is_dir and not h.startswith(("/", "http:", "https:", "//"))}
    up = any(_way_up(h) for h, _ in links)
    return len(dirs) >= 3 and up


def _way_up(href: str) -> bool:
    """A link that only goes up or stays: ".", "..", "./.." (serve-index's breadcrumb)."""
    return bool(href) and not href.rstrip("/").rsplit("/", 1)[-1].strip(".")


def _listing_entries(body: str, base: str, limit: int = 15) -> list[str]:
    """What a listing at `base` links to, by name; directories with a trailing
    slash. Not entries: a link to the listing itself (serve-index's breadcrumb names
    the directory it is in: <a href="ftp">ftp</a> on /ftp) and a way up or across
    to a parent, whichever of ".", ".." or "./.." it is spelled as."""
    names = []
    for href, is_dir in _links(body):
        href = href.split("#", 1)[0]
        if (not href or href[0] in "?#/" or _way_up(href)
                or href.startswith(("http:", "https:", "//", "mailto:"))):
            continue
        if urljoin(base, href).rstrip("/") == base.rstrip("/"):
            continue
        name = unquote(href.rstrip("/").rsplit("/", 1)[-1])
        if name and name not in names:
            names.append(name + ("/" if is_dir else ""))
    return names[:limit]


def _listing_candidates(eng, live) -> list[str]:
    """Paths known for the live hosts that could be a directory: no file extension,
    no query string, no junk. What a fuzzer found comes first — a listing sits on a
    path that exists — then the shorter paths. On Juice Shop that is about 100
    paths, /ftp among them."""
    origins = {f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in live}
    fuzzed = {r["value"].rstrip("/") for r in eng.store.rows("url")
              if {"ffuf", "feroxbuster"} & set(r["tools"])}
    found = set()
    for u in eng.store.values("url"):
        p = urlparse(u)
        path = p.path
        if f"{p.scheme}://{p.netloc}" not in origins or path in ("", "/") or os.path.splitext(path)[1]:
            continue
        if (JUNK.search(u) or CONTROL.search(u) or TRANSPORT.search(path)
                or not plausible_endpoint_path(path)):
            continue
        found.add(f"{p.scheme}://{p.netloc}{path.rstrip('/')}")
    return sorted(found, key=lambda u: (u not in fuzzed, len(urlparse(u).path), u))


def _listings(eng, log):
    """Ask every directory-like path known on the live hosts whether it lists
    itself: one GET per path at the profile's rate, nothing read but the first
    64 KB of the page, nothing saved but its title and entry names. A directory a
    listing shows is asked as well.
    A fuzzer cannot do this. It proves that a path answers, and on Juice Shop /ftp
    answered like two dozen other paths while being the one that shows its files."""
    live = _live(eng, log)
    queue = collections.deque(_listing_candidates(eng, live))
    if not queue:
        log("listings: no directory-like paths known yet")
        return
    if eng.runner.dry_run:
        log(f"listings: (dry-run) would ask {min(len(queue), _LISTING_MAX)} path(s)")
        return
    down = _target_down(eng, live[0])
    if down:
        raise TargetDown(down)
    found = checked = misses = 0
    seen = set()
    while queue and checked < _LISTING_MAX:
        url = queue.popleft()
        if url.rstrip("/") in seen:
            continue
        seen.add(url.rstrip("/"))
        checked += 1
        time.sleep(1 / eng.rate)
        try:
            body, final = web.get(eng, url, limit=65536)
        except urllib.error.HTTPError:
            misses = 0
            continue                    # it answers, with an error: not a listing
        except (OSError, http.client.HTTPException):
            misses += 1
            if misses >= 3:
                raise TargetDown(urlparse(url).netloc)     # nothing answers any more
            continue
        misses = 0
        text = body.decode("utf-8", errors="replace")
        if not _is_listing(text):
            continue
        entries = _listing_entries(text, final)
        title = _TITLE.search(text)
        eng.store.add("listing", final, "listing",
                      {"status": 200, "title": title.group(1) if title else None, "entries": entries})
        found += 1
        log(f"  [green]✓[/green] directory listing: {_plain(final)}"
            + (f" ({', '.join(entries[:6])})" if entries else ""))
        here = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        for href, is_dir in _links(text):         # the directories it shows are asked too
            child = urljoin(final, href)
            if (is_dir and not href.startswith((".", "/", "http:", "//"))
                    and child.rstrip("/") not in seen
                    and f"{urlparse(child).scheme}://{urlparse(child).netloc}" == here
                    and eng.scope.allows(child)):
                queue.append(child)
    log(f"listings: {found} directory listing(s) among {checked} path(s) asked")


# ---------------- discover ----------------
def _served(status) -> bool | None:
    """Whether a status means the page was served (2xx, 3xx); None without a status."""
    return None if not isinstance(status, int) else 200 <= status < 400


def _refused(eng, tool: str, host: str, httpx_status) -> str | None:
    """Why the fuzzer is not run on this host, or None.
    First, one request to the front page with the fuzzer's own client (tools.yaml:
    refusal_check). On 13 Dec a CDN refused ffuf on sight — 403 on every path — and
    ffuf's own calibration filtered the lot: "+0 paths found", after 279–324 s, on
    four of five hosts, where httpx had 200 on each. A fuzzer that is answered on
    the front page as httpx was not, is a fuzzer being refused: every path would read
    the same, and the run is not made. Only a recorded answer counts: without one the
    real run is made and reports for itself."""
    check = eng.tools[tool].get("refusal_check")
    if not check or eng.runner.dry_run:
        return None
    from .parsers import fuzzer_front_status
    probe = eng.out(f"_{tool}_front.txt")
    probe.write_text("\n" if tool == "ffuf" else f"arsenal-front-page-{os.getpid()}\n")
    out = eng.out(f"{tool}_front.json")
    out.unlink(missing_ok=True)      # feroxbuster appends to a file that is there: an earlier answer is not this one
    res, msg = _run_tool(eng, tool, check,
                         {"target": host, "probe": str(probe), "outfile": str(out)},
                         timeout=120, step="front page")
    if msg:
        return msg                                   # skipped: not installed, disabled, not selected
    status = fuzzer_front_status(tool, out)
    if status is None or _served(status) or _served(httpx_status) is False:
        return None
    return (f"{tool}: not run on {host}: the target answers its request for the front page with "
            f"{status}, where httpx was answered {httpx_status}. Every path would read the same, "
            f"and {tool}'s own calibration would report it as 0 paths found")


def _discover_host(eng, host, httpx_status, parameterised, log, ran, cancel):
    """The tools of the discover stage for one live host. Runs in a scheduler
    task; `cancel` is set when another host's task ends the stage (target down)."""
    safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
    # content discovery: ffuf + feroxbuster (overlap on purpose, so both always run)
    for tool in ("ffuf", "feroxbuster"):
        if cancel.is_set():
            return
        refused = _refused(eng, tool, host, httpx_status.get(host))
        if refused:
            log(refused)
            continue
        out = eng.out(f"{tool}_{safe}.json")
        tmpl = _cmd(eng, tool)
        if tool == "feroxbuster":     # recursion depth is a profile setting
            tmpl = tmpl.replace("--depth 4", f"--depth {eng.profile.get('fuzz_depth', 4)}")
        res, msg = _run_tool(eng, tool, tmpl,
                             {"target": host, "outfile": str(out)}, timeout=1200)
        if not ran(msg): continue
        k, dr = eng.ingest(tool, out)
        log(f"{tool}: +{k} paths found on {host} ({dr} out-of-scope dropped)")
    # params: the front page, then the parameterised endpoints known for this host.
    # On both real targets the front page alone gave nothing — a 500 on one; on a
    # single-page app the index takes no parameters by construction — while arjun
    # finds the parameter on the SPA's API (/rest/products/search → q).
    found = asked = 0
    targets = [host] + [u for u in parameterised if u.startswith(f"{host}/")][:25]  # bound
    for i, target in enumerate(targets):
        if cancel.is_set():
            return
        out = eng.out(f"arjun_{safe}.json" if not i else f"arjun_{safe}_{i}.json")
        res, msg = _run_tool(eng, "arjun", _cmd(eng, "arjun"),
                             {"target": target, "outfile": str(out)}, 900)
        if not ran(msg):
            break       # skipped for one target is skipped for all; a file on disk is from an earlier run
        asked += 1
        found += eng.ingest("arjun", out, scope_filter=False)[0]
    if asked:
        log(f"arjun: {found} parameter(s) on {asked} URL(s)")
    if cancel.is_set():
        return
    # waf
    res, msg = _run_tool(eng, "wafw00f", _cmd(eng, "wafw00f"),
                         {"target": host, "outfile": str(eng.out(f"waf_{safe}.json"))}, 300)
    if ran(msg):
        eng.ingest("wafw00f", eng.out(f"waf_{safe}.json"), scope_filter=False)


def discover(eng, log):
    live = _live(eng, log)
    if not live:
        log("discover: no live hosts")
        return "no live hosts to discover content on (run the active stage first)"
    if not eng.active_ok():
        log("discover: skipped entirely (stealth profile)"); return
    from .candidates import candidates
    httpx_status = {r["value"]: r["data"].get("status") for r in eng.store.rows("live")}
    parameterised = candidates(eng).get("params", [])
    said = set()
    said_lock = threading.Lock()

    def ran(msg) -> bool:
        """False when the tool was skipped, saying why once per run: the reason is
        the same for every host (not installed, disabled, or left out by --tool)."""
        if not msg:
            return True
        with said_lock:
            if msg in said:
                return False
            said.add(msg)
        log(msg)
        return True

    hosts = live[:30]
    requested = getattr(eng, "workers", None)
    if requested is None:
        requested = eng.profile.get("workers", 1)
    try:
        workers = max(1, int(requested))
    except (TypeError, ValueError):
        workers = 1
    # One task per host, no more workers than the ceiling allows whole requests a
    # second, and each worker gets its own share — the ceiling is shared, not
    # multiplied by the number of workers.
    workers = min(workers, len(hosts), max(1, int(eng.rate))) or 1
    lease = max(1, int(eng.rate) // workers)
    cancel = threading.Event()
    if workers > 1:
        log(f"discover: {len(hosts)} host(s), {workers} worker(s), {lease}/s each")
    tasks = []
    for i, host in enumerate(hosts):
        safe = host.replace("://", "_").replace("/", "_").replace(":", "_")

        def work(h=host, run_cancel=cancel, rate=lease):
            eng.set_thread_rate(rate)
            try:
                _discover_host(eng, h, httpx_status, parameterised, log, ran, run_cancel)
            finally:
                eng.reset_thread_rate()

        tasks.append(Task(f"discover:{i:02d}:{safe}", work, host=host,
                          kind="discover_host", target=host))
    Scheduler(workers=workers,
              store=None if eng.runner.dry_run else eng.store,
              stage="discover", cancel=cancel).run(tasks)
    # TLS audit over all live hosts in one tlsx pass
    live_file = eng.out("_live.txt")
    live_file.write_text("\n".join(live))
    tx = eng.out("tlsx.out")
    res, msg = _run_tool(eng, "tlsx", _cmd(eng, "tlsx"),
                         {"infile": str(live_file), "outfile": str(tx)}, 900)
    if msg:
        log(msg)
    else:
        k, _ = eng.ingest("tlsx", tx, scope_filter=False)
        log(f"tlsx: +{k} TLS records")
    if _wanted(eng, "listing"):
        _listings(eng, log)
    log(f"discover: processed {min(len(live),30)} host(s)")


# ---------------- scan ----------------
def scan(eng, log):
    live = _live(eng, log)
    if not live:
        log("scan: no live hosts")
        return "no live hosts to scan (run the active stage first)"
    if not eng.active_ok():
        log("scan: skipped (stealth profile)"); return
    live_file = eng.out("_live.txt")
    live_file.write_text("\n".join(live))
    try:
        nargs = nuclei_args(eng)
    except ValueError as e:
        return str(e)        # the stage fails with the reason instead of running a half set
    own = nuclei_own_exclusions(eng)
    if own:
        log(f"nuclei: not run on this engagement, by scope.yaml: {', '.join(own)}")
    _say_leaving(eng, log)
    nz = eng.out("nuclei.out")
    res, msg = _run_tool(eng, "nuclei", _cmd(eng, "nuclei"),
                         {"infile": str(live_file), "outfile": str(nz), "nuclei_args": nargs},
                         timeout=5400)
    if msg:
        log(msg)
    else:
        from . import parsers
        # a dry run leaves the store alone entirely: what is in recon/ is an earlier
        # run's, and neither is it filed nor are old rows brought up to date
        dry = bool(eng.runner.dry_run)
        fresh = [] if dry else list(parsers.parse("nuclei", nz))
        old = 0 if dry else _bring_old_rows_up_to_date(eng, fresh)
        if old:
            log(f"nuclei: {old} row(s) from an earlier version of arsenal brought up to date "
                f"(until v1.5 every nuclei finding was stored as a vulnerability)")
        k, out_of_scope = eng.ingest("nuclei", nz)
        quiet = 0 if dry else parsers.redact_extracted(eng)
        if quiet:
            log(f"nuclei: {quiet} row(s) stored by an earlier version of arsenal no longer hold what "
                f"they extracted (the values are in recon/nuclei.out)")
        # what was stored, by kind: a finding from outside the scope is not among them
        kinds = collections.Counter(kind for kind, _, data in fresh
                                    if not data.get("matched") or eng.scope.allows(data["matched"]))
        # what nuclei counted: with `-silent`, its progress line is the only word on
        # requests that failed — a target that is rate-limiting or dropping the scanner.
        # It is nuclei's own count, and more than the target receives: on 13 Dec it read
        # 36 a second under a ceiling of 30, and a local server with the same templates
        # and answers that take 250 ms received 26. The share that failed is what it is
        # good for, so the line says whose count it is: divided by the time, it is not
        # the rate.
        errors = int((res.get("stats") or {}).get("errors") or 0)
        note = (f" — {errors} error(s) on {res['stats']['requests']} request(s) by nuclei's count"
                if errors else "")
        dropped = f" ({out_of_scope} outside the scope dropped)" if out_of_scope else ""
        log(f"nuclei: +{k} finding(s) on {len(live)} host(s): "
            + (", ".join(f"{n} {kind}" for kind, n in sorted(kinds.items())) or "nothing")
            + dropped + note + f" [{nuclei_set_label(eng)}]")
        if k and _failed_requests(res.get("stats")):
            # with nothing found, _run_tool has already said why that means little
            _warn("nuclei", f"{_failed_requests(res['stats'])}: the scan is incomplete. Look at the "
                            f"target (rate limiting? a WAF?), then re-run with --force")
    # dalfox on every parameterised endpoint. The xss hint bucket alone holds only
    # URLs whose parameter *names* look XSS-prone: on testasp.vulnweb.com that was
    # empty while seven parameterised endpoints were known.
    from .candidates import candidates
    cands = candidates(eng)
    cand = sorted(set(cands.get("params", [])) | set(cands.get("xss", [])))
    if cand:
        cf = eng.out("_dalfox_targets.txt"); cf.write_text("\n".join(cand))
        dz = eng.out("dalfox.out")
        res, msg = _run_tool(eng, "dalfox", _cmd(eng, "dalfox"),
                             {"infile": str(cf), "outfile": str(dz)}, timeout=1800)
        if msg:
            log(msg)
        else:
            k, _ = eng.ingest("dalfox", dz); log(f"dalfox: +{k} XSS findings on {len(cand)} endpoint(s)")
    else:
        log("dalfox: no parameterised endpoints to test")


def _say_leaving(eng, log):
    """Name the templates of the set that are not run because they send a request to
    another host, and where their list is; say when there was nothing to read."""
    if not _nuclei_templates_root():
        _warn("nuclei", "no templates directory was found, so none could be checked for the "
                        "requests it sends to another host")
        return
    leaving = nuclei_leaving(eng, *nuclei_selection(eng))
    if not leaving:
        return
    hosts = sorted({h for hs in leaving.values() for h in hs})
    if not eng.runner.dry_run:
        eng.out("nuclei_left_out.txt").write_text(
            "".join(f"{t}\t{', '.join(hs)}\n" for t, hs in sorted(leaving.items())), encoding="utf-8")
    log(f"nuclei: {len(leaving)} template(s) of the set are not run: they send a request to "
        f"another host ({', '.join(hosts[:5])}{', …' if len(hosts) > 5 else ''}). "
        + ("The list: recon/nuclei_left_out.txt" if not eng.runner.dry_run else "(dry-run)"))


def _nuclei_today(value: str, data: dict):
    """(kind, value) the parser gives today to a finding an earlier version stored:
    until v1.5 every nuclei finding was a `vuln`, named with the host as nuclei
    prints it — without the port the application lives on."""
    label, _, host = value.rpartition(" @ ")
    p = urlparse(str(data.get("matched") or ""))
    if p.scheme in ("http", "https") and p.netloc:
        host = f"{p.scheme}://{p.netloc}"
    severity = (data.get("severity") or "unknown").lower()
    kind = "vuln" if severity in _NUCLEI_VULN else ("tech" if "tech" in (data.get("tags") or []) else "info")
    return kind, f"{label} @ {host}"


def _bring_old_rows_up_to_date(eng, fresh) -> int:
    """An engagement scanned before v1.5 holds nuclei's `info` findings as `vuln`
    rows. A re-run would add them again as `info` and `tech`, and the report would
    list one finding under two headings. The old rows are moved to what the parser
    gives today. Nothing is dropped that today's run does not say better: a row
    stays when the profile's template set no longer looks for it."""
    found = {(kind, value) for kind, value, _ in fresh}
    ran = {(d.get("template"), value.rpartition(" @ ")[2]) for _, value, d in fresh}

    def decide(value, data):
        if "class" in data:                 # the parser of this version stored it
            return None
        today = _nuclei_today(value, data)
        host = today[1].rpartition(" @ ")[2]
        if today not in found and (data.get("template"), host) in ran:
            # the template matched on that host again, with one row per matcher: the
            # row that stood for all of them ("HTTP Missing Security Headers") says less
            return "drop"
        return today

    return eng.store.rewrite("vuln", "nuclei", decide)


# ---------------- nuclei's template set ----------------
_NUCLEI_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")
_NUCLEI_ROOTS = (Path.home() / "nuclei-templates", Path.home() / ".local" / "nuclei-templates")


def _nuclei_templates_root() -> Path | None:
    roots = [Path(os.environ["NUCLEI_TEMPLATES_DIRECTORY"])] if os.environ.get(
        "NUCLEI_TEMPLATES_DIRECTORY") else []
    return next((r for r in roots + list(_NUCLEI_ROOTS) if r.is_dir()), None)


def nuclei_own_exclusions(eng) -> list[str]:
    """What the engagement takes out by itself (scope.yaml: nuclei.exclude), as names
    of template folders or files: what no profile may run on this target — the
    default-login templates on one where no login is to be tried.
    Until 16 Dec that took a copy of the templates and two environment variables, and
    without both of them the scan ran them."""
    own = eng.scope_cfg.get("nuclei") or {}
    if not isinstance(own, dict):
        raise ValueError("scope.yaml `nuclei` must look like `nuclei: {exclude: [http/default-logins]}`; "
                         f"got {own!r}")
    wanted = own.get("exclude") or []
    if not isinstance(wanted, (list, tuple, str)):
        raise ValueError("scope.yaml `nuclei.exclude` must be a list of template folders or files; "
                         f"got {wanted!r}")
    return [str(t).strip().strip("/") for t in ([wanted] if isinstance(wanted, str) else wanted)]


def nuclei_selection(eng) -> tuple[list[str], list[str]]:
    """The template folders the profile gives nuclei and the ones taken out — the
    profile's (profiles.yaml: nuclei.templates / nuclei.exclude) and the engagement's
    (scope.yaml: nuclei.exclude) — validated: they become part of a command line, and a
    folder that does not exist would leave nothing to run.
    The engagement's are checked because nuclei does not check them: an exclusion that
    matches nothing is ignored (16 Dec, in listing mode: a folder that is not there, and
    5,973 of 5,973 templates still listed), so a misspelt one would have run what it
    was written to stop."""
    cfg = eng.profile.get("nuclei") or {}
    templates = [str(t).strip().strip("/") for t in (cfg.get("templates") or [])]
    profile_exclude = [str(t).strip().strip("/") for t in (cfg.get("exclude") or [])]
    own_exclude = nuclei_own_exclusions(eng)
    exclude = list(dict.fromkeys(profile_exclude + own_exclude))
    root = _nuclei_templates_root()
    for where, names in (("profiles.yaml `nuclei`", templates + profile_exclude),
                         ("scope.yaml `nuclei.exclude`", own_exclude)):
        for name in names:
            # a folder (or file) under the templates directory, and nothing that walks out of it
            if (not _NUCLEI_NAME.fullmatch(name)
                    or any(seg in ("", ".", "..") for seg in name.split("/"))):
                raise ValueError(f"{where}: {name!r} is not a template folder or file "
                                 "(letters, digits, / . _ -)")
            if root and not (root / name).exists():
                raise ValueError(f"{where}: {name!r} is not under {root} "
                                 "(run `nuclei -ut` to fetch the templates)")
    return templates, exclude


def nuclei_args(eng) -> str:
    """nuclei's template selection as command-line arguments. A profile without a
    `nuclei:` section gets nuclei's automatic mode, which decides by what it detects
    on the target: on a deliberately vulnerable application that ran 3 of 11,734
    templates in 53 s and named the product and nothing else.
    The templates that send a request to another host are left out (nuclei_leaving)."""
    templates, exclude = nuclei_selection(eng)
    args = ["-as"] if not templates else ["-t", ",".join(templates)]
    left_out = sorted(nuclei_leaving(eng, templates, exclude))
    if exclude or left_out:
        args += ["-et", ",".join(exclude + left_out)]
    return " ".join(args)


def nuclei_set_label(eng) -> str:
    """What the scan runs, for the log: "http/exposures + http/technologies"."""
    templates, exclude = nuclei_selection(eng)
    if not templates:
        return "automatic mode" + (f", minus {', '.join(exclude)}" if exclude else "")
    return " + ".join(templates) + (f", minus {', '.join(exclude)}" if exclude else "")


# ---------------- templates that send a request to another host ----------------
# A template is pointed at the target, and a few hundred of the shipped ones ask
# somebody else. Two ways:
#   @Host: https://slack.com:443          on a raw request — and the request goes
#                                        there, with a token found on the target
#                                        (exposures/tokens/*: Slack, GitHub, Stripe…)
#   path:                                an absolute URL: a WHOIS lookup, a tenant
#     - https://www.rdap.net/domain/…     lookup at Microsoft (13 Dec: one request to
#                                        login.microsoftonline.com, and the finding
#                                        was stored under that host)
# The scope guard sees the hosts it hands to nuclei and nothing a template does
# with them, so these are found here, from the templates themselves, every run.
_AT_HOST = re.compile(r"^[ \t]*@Host:[ \t]*(\S+)", re.M)
_PATH_KEY = re.compile(r"^([ \t]*(?:-[ \t]+)?)(?:path):[ \t]*(.*)$", re.I)
_ABSOLUTE_URL = re.compile(r"[\"']?(https?://[A-Za-z0-9.\-]+)")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)


def _literal_host(value: str) -> str | None:
    """The host of an absolute URL that is written out — not {{BaseURL}}, which
    starts with a brace; None when the entry is anything else."""
    m = _ABSOLUTE_URL.match(value.lstrip())
    if not m:
        return None
    host = m.group(1).split("://", 1)[1]
    return None if host.startswith("{{") else host.lower()


def _other_hosts(text: str) -> list[str]:
    """The hosts this template's requests go to other than the target's: sorted, once
    each. `{{Hostname}}`, `{{Host}}:9780` and `http://{{Host}}:8081` are the target's
    own name and port, and so are not on the list.
    The `path:` entries are read line by line, with their indentation: a list item
    under a `path:` key, to the first line that is back at the key's own depth. A
    reference (`reference: - https://…`) is not under one."""
    hosts = set()
    for m in _AT_HOST.finditer(text):
        rest = re.sub(r"\{\{[^}]*\}\}", "", m.group(1))         # the target's own name, as a variable
        rest = _SCHEME.sub("", rest).split("/")[0].split("?")[0]
        rest = rest.split(":")[0].strip("[]").rstrip(".")
        if rest:
            hosts.add(rest.lower())
    in_paths, indent = False, 0
    for line in text.splitlines():
        key = _PATH_KEY.match(line)
        if key:                                   # the key that opens a block, or the next one
            in_paths, indent = True, len(key.group(1))
            host = _literal_host(key.group(2).lstrip("["))
            if host:
                hosts.add(host)
            continue
        if not in_paths:
            continue
        body = line.lstrip()
        if not body or body.startswith("#"):
            continue
        if len(line) - len(body) <= indent:       # the block is over: this line is the next key
            in_paths = False
            continue
        host = _literal_host(re.sub(r"^-[ \t]*", "", body))
        if host:
            hosts.add(host)
    return sorted(hosts)


def nuclei_leaving(eng, templates: list[str], exclude: list[str]) -> dict[str, list[str]]:
    """{template: [other hosts]} for the templates of the profile's selection that
    send a request to a host other than the target's. In automatic mode, where
    nuclei picks from everything it detects, all of http/ is read.
    Empty when the templates directory cannot be found — and the stage says so
    (scan). A template that cannot be named on a command line fails the stage
    instead of running: its file name is not of the shape nuclei_selection accepts.
    Read once per engagement: the same templates are named by the command, by the
    log and by `arsenal doctor`."""
    root = _nuclei_templates_root()
    if not root:
        return {}
    templates = templates or (["http"] if (root / "http").is_dir() else [])
    key = (tuple(templates), tuple(exclude), str(root))
    if getattr(eng, "_leaving", None) and eng._leaving[0] == key:
        return eng._leaving[1]
    leaving = {}
    for name in templates:
        base = root / name
        files = []
        if base.is_file():
            files = [base]
        elif base.is_dir():
            files = sorted(p for p in base.rglob("*") if p.suffix in (".yaml", ".yml"))
        for p in files:
            rel = p.relative_to(root).as_posix()
            if any(rel == x or rel.startswith(x + "/") for x in exclude):
                continue                # left out already: not counted twice
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            hosts = _other_hosts(text)
            if hosts:
                if not _NUCLEI_NAME.fullmatch(rel):
                    raise ValueError(f"template {rel!r} sends a request to another host, and its file "
                                     f"name cannot be given to nuclei")
                leaving[rel] = hosts
    eng._leaving = (key, leaving)
    return leaving


# ---------------- narrowing a run to some tools ----------------
def only_tools(eng, tools: list[str], stage: str | None = None) -> list[str]:
    """Narrow this run to `tools` and return the stages that own them. Every other
    tool in tools.yaml is disabled for this run alone — an engagement object lives
    for one command — and a step a stage does itself stops at _wanted.
    `arsenal run <name> --stage discover --tool ffuf` is how a stage is finished
    by hand after a tool or its target failed midway, without re-running the tools
    that did finish."""
    unknown = [t for t in tools if t not in TOOL_STAGE]
    if unknown:
        raise ValueError("unknown tool(s): " + ", ".join(unknown)
                         + f" (tools and steps: {', '.join(TOOL_STAGE)})")
    for tool in tools:
        if stage and TOOL_STAGE[tool] != stage:
            raise ValueError(f"{tool} belongs to the {TOOL_STAGE[tool]} stage, not to {stage}")
    stages = []
    for stage_of_tool in STAGES:                 # pipeline order, whatever order they were named in
        if any(TOOL_STAGE[t] == stage_of_tool for t in tools):
            stages.append(stage_of_tool)
    eng.selected = set(tools)
    # What an earlier --tool on this engagement switched off is switched back on
    # first, so the selection can be narrowed again; a tool's own `disabled` reason
    # in tools.yaml is never touched.
    for name in getattr(eng, "_narrowed", []):
        eng.tools[name].pop("disabled", None)
    eng._narrowed = []
    for name, spec in eng.tools.items():
        if name not in eng.selected and "disabled" not in spec:
            spec["disabled"] = f"not selected (--tool {' '.join(tools)})"
            eng._narrowed.append(name)
    return stages


def _wanted(eng, step: str) -> bool:
    """False when the run was narrowed with --tool and `step` was not named."""
    return getattr(eng, "selected", None) is None or step in eng.selected


def _surface(eng, log):
    return surface.run(eng, log, _warn, lambda name: _wanted(eng, name))


RUNNERS = {"passive": passive, "surface": _surface, "active": active, "crawl": crawl,
           "discover": discover, "scan": scan}


_NOT_SELECTED = "skipped (not selected (--tool "


def _without_selection_noise(log):
    """`--tool` says once, at the top, what is not run. Until v1.5 a run of one tool
    then said so again for every other tool of its stage: seven lines around `gau`."""
    def line(msg):
        if _NOT_SELECTED not in msg:
            log(msg)
    return line


def _is_the_whole_stage(eng, stage: str, selected) -> bool:
    """Whether a run with a selection is the stage: the selection switched off no
    tool of it (only_tools keeps that list). A tool tools.yaml disables was never
    going to run, so it does not keep the stage open."""
    if selected is None:
        return True
    stage_tools = set(STAGE_TOOLS[stage])
    if set(getattr(eng, "_narrowed", [])) & stage_tools:
        return False
    # Built-in steps are not in tools.yaml, so --tool narrows them through
    # eng.selected only. Without this, running one of surface's steps would mark
    # the whole stage done and a full run would skip the rest.
    return not (stage_tools & BUILT_IN) - set(selected)


def run_stage(eng, stage: str, log, force: bool = False) -> bool:
    """Run one stage. Returns True when it ended in a usable state (done, or
    intentionally skipped), False when it finished empty or with nothing to do."""
    global _LOG
    _LOG = log
    was_done = eng.store.stage_status(stage) == "done"
    if was_done and not force:
        log(f"[{stage}] already done — use --force to re-run"); return True
    if eng.store.stage_status(stage) == "running":
        log(f"[{stage}] the last run did not finish (stopped or killed); running it again")
    selected = getattr(eng, "selected", None)
    # A dry run writes nothing to the engagement: no stage is marked running, done
    # or failed, and the profile is not recorded. Until 13 Dec it marked the stage
    # `done` like any other, and the real run that followed skipped it — the
    # stealth engagement's passive stage on honda.com.
    dry = bool(eng.runner.dry_run)
    # A stage run with --tool is not the stage. Marked `done`, the next full run would
    # skip it, and with it every tool that did not run (found on 11 Dec, while this
    # was being documented). It is left as it was, and says so.
    whole = was_done or _is_the_whole_stage(eng, stage, selected)
    if whole and not dry:
        eng.store.mark_stage(stage, "running")
    if not dry:
        eng.store.set_meta("profile", eng.profile_name)   # what the report should state
    log(f"=== stage: {stage} ({eng.profile_name}) ===")
    stage_log = log
    if selected is not None:
        log(f"only {', '.join(sorted(selected))}: the other tools of this stage are not run")
        stage_log = _without_selection_noise(log)
    try:
        reason = RUNNERS[stage](eng, stage_log)
        if reason:
            # Finished without an exception but with nothing to show for it. Marking it
            # `done` would make resume skip it forever, so it stays failed until --force.
            if not dry:
                eng.store.mark_stage(stage, "failed")
            log(f"[red]\\[{stage}] FAILED:[/red] {_plain(reason)}")
            return False
        if dry:
            log(f"\\[{stage}] dry run: nothing was run and nothing was stored")
        elif whole:
            eng.store.mark_stage(stage, "done")
        else:
            log(f"\\[{stage}] not marked done: only {', '.join(sorted(selected))} of its tools ran. "
                f"A full run runs the rest of the stage.")
    except TargetDown as e:
        # Nothing more is sent to a target that has stopped answering. The stage stays
        # `failed`, so the next run does not skip it and --force runs it again once
        # somebody has looked at the target.
        if not dry:
            eng.store.mark_stage(stage, "failed")
        log(f"[red]\\[{stage}] STOPPED:[/red] {_plain(e)} no longer accepts connections. "
            f"Nothing more was sent to it. Look at the target before re-running this "
            f"stage with --force.")
        return False
    except Exception as e:  # noqa: BLE001
        if not dry:
            eng.store.mark_stage(stage, "failed")
        log(f"[{stage}] ERROR: {e}")
        raise
    return True
