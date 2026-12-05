"""The recon/enumeration pipeline. Each stage runs its tools, filters by scope,
and merges results into the asset store with per-tool provenance."""
from __future__ import annotations
import os
import re
import signal
import socket
import subprocess
import time
from pathlib import Path

from .scope import Scope

STAGES = ["passive", "active", "crawl", "discover", "scan"]

# Tools per stage. Overlapping tools are intentional: results are merged+deduped.
STAGE_TOOLS = {
    "passive":  ["asnmap", "subfinder", "amass", "gau", "waymore", "urlfinder", "trufflehog"],
    "active":   ["alterx", "puredns", "dnsx", "naabu", "nmap", "httpx"],
    "crawl":    ["katana", "jsluice", "jsluice-strings", "xnLinkFinder"],
    "discover": ["ffuf", "feroxbuster", "arjun", "wafw00f", "tlsx", "graphw00f", "wpscan"],
    "scan":     ["nuclei", "dalfox"],
}


# Console logger + per-run warning list. run_stage() points _LOG at the CLI logger.
_LOG = print
WARNINGS: list[str] = []


def reset_warnings():
    WARNINGS.clear()


def _tail(text: str, n: int = 3) -> str:
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    return " | ".join(lines[-n:])[:300]


def _warn(tool: str, msg: str):
    WARNINGS.append(f"{tool}: {msg}")
    _LOG(f"  [yellow]⚠ {tool}: {msg}[/yellow]")


def _run_tool(eng, tool: str, template: str, extra: dict, timeout=1800, step=None):
    """Run one tool, print progress, and flag failures instead of hiding them.
    `step` labels one command of a tool that needs several (amass: enum, subs)."""
    spec = eng.tools[tool]
    if spec.get("disabled"):
        return None, f"{tool}: skipped ({spec['disabled']})"
    if not eng.runner.have(spec["bin"]):
        return None, f"skip {tool}: {spec['bin']} not found"
    target = extra.get("target")
    label = f"{tool} [{step}]" if step else tool
    _LOG(f"▶ {label}{(' → ' + target) if target else ''} …")
    res = eng.runner.run(tool, template, eng.subs(extra), timeout=timeout)
    if res.get("dry_run"):
        _LOG(f"  [dim](dry-run) {res['cmd']}[/dim]")
        return res, None
    secs = res.get("secs")
    outfile = extra.get("outfile")
    out_empty = bool(outfile) and (not Path(outfile).exists() or Path(outfile).stat().st_size == 0)
    err_tail = _tail(res.get("stderr_tail") or "")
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
    elif out_empty and err_tail:
        # exit 0 but nothing written and something on stderr: likely a silent failure
        _warn(tool, f"no output after {secs}s; stderr → {err_tail}")
    elif out_empty and spec.get("expect_output"):
        # a tool that always writes output (tools.yaml: expect_output) went quiet with
        # exit 0 and no stderr — otherwise indistinguishable from a clean run
        _warn(tool, f"exit 0 but wrote no output after {secs}s")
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


def passive(eng, log):
    root = (eng.scope_cfg.get("domain") or "").strip()
    if _private_address(root):
        log(f"passive: skipped ({root} is a private address: public sources hold nothing for it)")
        return
    for tool in ("asnmap", "subfinder"):
        out = eng.out(f"{tool}.out")
        res, msg = _run_tool(eng, tool, _cmd(eng, tool), {"outfile": str(out)})
        if msg: log(msg); continue
        k, dr = eng.ingest(tool, out)
        log(f"{tool}: +{k} assets ({dr} out-of-scope dropped)")
    out = eng.out("amass.out")
    msg = _amass(eng, out)
    if msg:
        log(msg)
    else:
        k, dr = eng.ingest("amass", out)
        log(f"amass: +{k} assets ({dr} out-of-scope dropped)")
    # historical URLs (overlapping on purpose)
    for tool in ("gau", "waymore", "urlfinder"):
        out = eng.out(f"{tool}.out")
        res, msg = _run_tool(eng, tool, _cmd(eng, tool), {"outfile": str(out)})
        if msg: log(msg); continue
        k, dr = eng.ingest(tool, out)
        log(f"{tool}: +{k} urls ({dr} dropped)")
    # github org secrets (only if configured)
    org = (eng.scope_cfg.get("github_org"))
    if org:
        out = eng.out("trufflehog.out")
        res, msg = _run_tool(eng, "trufflehog", _cmd(eng, "trufflehog"),
                             {"target": org, "outfile": str(out)}, timeout=3600)
        if msg: log(msg)
        else:
            k, _ = eng.ingest("trufflehog", out, scope_filter=False)
            log(f"trufflehog: +{k} secrets")
    else:
        log("trufflehog: skipped (no github_org in scope.yaml)")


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


def _resolve_names(eng, log, subs):
    """Permute and resolve the names in scope: alterx → puredns, then dnsx."""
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


def _scope_addresses(eng) -> list[str]:
    """Addresses the engagement itself is scoped to (scope.yaml `domain` set to an
    IP). They are stored as 'ip' assets found by "scope", so they are found again
    when a stage is resumed."""
    return sorted(eng.store.values("ip", tool="scope"))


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


def active(eng, log):
    subs = _subdomain_targets(eng)
    if subs:
        _resolve_names(eng, log, subs)
    else:
        log("no names in scope: skipping permutation and DNS resolution")
    try:
        spec = _ports_spec(eng)
        nb_cmd = _naabu_command(eng, spec)
    except ValueError as e:
        return str(e)        # the stage fails with the reason instead of guessing
    # naabu port scan on in-scope hosts: names that resolve (or all known names if
    # none did) plus the addresses the engagement itself is scoped to
    hosts = sorted(set(eng.store.values("resolved") or subs) | set(_scope_addresses(eng)))
    hosts_file = eng.out("_hosts.txt")
    hosts_file.write_text("\n".join(hosts))
    if eng.active_ok():
        nb = eng.out("naabu.out")
        if spec:
            log(f"naabu: scanning ports {spec} (scope.yaml) instead of its top 1000")
        res, msg = _run_tool(eng, "naabu", nb_cmd,
                             {"infile": str(hosts_file), "outfile": str(nb)})
        if msg: log(msg)
        else:
            k, dr = eng.ingest("naabu", nb); log(f"naabu: +{k} open ports")
        # nmap service detection only on hosts with open ports
        _nmap_from_naabu(eng, log)
    else:
        log("naabu/nmap: skipped (stealth profile)")
    # httpx web probe: every host:port naabu found open. Without a port list in
    # scope.yaml the bare hosts go in as well (their 80/443). With one, naabu has
    # looked at exactly those ports — unless the profile skips naabu, and then the
    # named ports are where the app is expected.
    probe = {r["value"] for r in eng.store.rows("port")}
    if not spec:
        probe |= set(hosts)
    elif not eng.active_ok():
        for host in hosts:
            netloc = f"[{host}]" if ":" in host else host       # IPv6 literal
            probe.update(f"{netloc}:{p}" for p in _each_port(spec))
    probe_in = eng.out("_httpx_in.txt")
    probe_in.write_text("\n".join(sorted(probe)))
    hx = eng.out("httpx.out")
    res, msg = _run_tool(eng, "httpx", _cmd(eng, "httpx"),
                         {"infile": str(probe_in), "outfile": str(hx)})
    if msg: log(msg)
    else:
        k, dr = eng.ingest("httpx", hx); log(f"httpx: +{k} live web hosts ({dr} dropped)")
    if not eng.store.values("live"):
        return "no live web hosts, so the target was never reached (see the warnings above)"


def _nmap_from_naabu(eng, log):
    ports = eng.store.rows("port")
    byhost = {}
    for r in ports:
        h = r["data"].get("ip") or r["value"].split(":")[0]
        byhost.setdefault(h, []).append(str(r["data"].get("port")))
    scanned = found = 0
    for host, plist in list(byhost.items())[:50]:  # bound host count
        if not eng.scope.allows(host):
            continue
        out = eng.out(f"nmap_{host.replace(':','_')}.xml")
        tmpl = _cmd(eng, "nmap").replace("{target}", f"-p {','.join(plist)} {host}")
        _run_tool(eng, "nmap", tmpl, {"outfile": str(out)}, timeout=1200)
        scanned += 1
        if out.exists():
            found += eng.ingest("nmap", out, scope_filter=False)[0]
    log(f"nmap: scanned {scanned} host(s) with open ports, found {found} service(s)")


# ---------------- crawl ----------------
def crawl(eng, log):
    live = eng.store.values("live")
    if not live:
        log("crawl: no live hosts (run active first)")
        return "no live hosts to crawl (run the active stage first)"
    from .candidates import crawl_seeds
    seeds = crawl_seeds(eng, live)
    live_file = eng.out("_live.txt")
    live_file.write_text("\n".join(live + seeds))
    if eng.active_ok():
        kt = eng.out("katana.out")
        tmpl = _cmd(eng, "katana").replace("-d 4", f"-d {eng.profile.get('katana_depth',4)}")
        log(f"katana: crawling from {len(live)} live host(s) + {len(seeds)} known endpoint(s)")
        res, msg = _run_tool(eng, "katana", tmpl, {"infile": str(live_file), "outfile": str(kt)})
        if msg: log(msg)
        else:
            k, dr = eng.ingest("katana", kt); log(f"katana: +{k} urls ({dr} dropped)")
    else:
        log("katana: skipped (stealth)")
    # JS analysis over collected JS files: one per distinct path (archives hold dozens
    # of cache-buster variants of the same file). jsluice-strings is the pass that
    # finds an SPA's bare API paths; `params` names xnLinkFinder's second output file
    urls = eng.store.values("url") + eng.store.values("live")
    js = sorted({u.split("?")[0] for u in urls if u.split("?")[0].endswith(".js")})
    if js:
        js_file = eng.out("_js.txt"); js_file.write_text("\n".join(js))
        for tool in ("jsluice", "jsluice-strings", "xnLinkFinder"):
            out = eng.out(f"{tool}.out")
            res, msg = _run_tool(eng, tool, _cmd(eng, tool),
                                 {"infile": str(js_file), "outfile": str(out),
                                  "params": str(eng.out(f"{tool}.params.txt"))})
            if msg: log(msg); continue
            k, dr = eng.ingest(tool, out); log(f"{tool}: +{k} endpoints from JS")
    else:
        log("js analysis: no .js urls found yet")


# ---------------- discover ----------------
def discover(eng, log):
    live = eng.store.values("live")
    if not live:
        log("discover: no live hosts")
        return "no live hosts to discover content on (run the active stage first)"
    if not eng.active_ok():
        log("discover: skipped entirely (stealth profile)"); return
    from .candidates import candidates
    tech_by_host = {r["value"]: [t.lower() for t in (r["data"].get("tech") or [])]
                    for r in eng.store.rows("live")}
    parameterised = candidates(eng).get("params", [])
    for host in live[:30]:  # bound
        safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
        # content discovery: ffuf + feroxbuster (overlap on purpose, so both always run)
        for tool in ("ffuf", "feroxbuster"):
            out = eng.out(f"{tool}_{safe}.json")
            tmpl = _cmd(eng, tool)
            if tool == "feroxbuster":     # recursion depth is a profile setting
                tmpl = tmpl.replace("--depth 4", f"--depth {eng.profile.get('fuzz_depth', 4)}")
            res, msg = _run_tool(eng, tool, tmpl,
                                 {"target": host, "outfile": str(out)}, timeout=1200)
            if msg: log(msg); continue
            k, dr = eng.ingest(tool, out)
            log(f"{tool}: +{k} paths found on {host} ({dr} out-of-scope dropped)")
        # params: the front page, then the parameterised endpoints known for this host.
        # On both real targets the front page alone gave nothing — a 500 on one; on a
        # single-page app the index takes no parameters by construction — while arjun
        # finds the parameter on the SPA's API (/rest/products/search → q).
        found = 0
        targets = [host] + [u for u in parameterised if u.startswith(f"{host}/")][:25]  # bound
        for i, target in enumerate(targets):
            out = eng.out(f"arjun_{safe}.json" if not i else f"arjun_{safe}_{i}.json")
            _run_tool(eng, "arjun", _cmd(eng, "arjun"), {"target": target, "outfile": str(out)}, 900)
            found += eng.ingest("arjun", out, scope_filter=False)[0]
        log(f"arjun: {found} parameter(s) on {len(targets)} URL(s)")
        # waf + tls
        _run_tool(eng, "wafw00f", _cmd(eng, "wafw00f"),
                  {"target": host, "outfile": str(eng.out(f"waf_{safe}.json"))}, 300)
        eng.ingest("wafw00f", eng.out(f"waf_{safe}.json"), scope_filter=False)
        # tech-routed tools
        tech = tech_by_host.get(host, [])
        if any("wordpress" in t for t in tech):
            _run_tool(eng, "wpscan", _cmd(eng, "wpscan"),
                      {"target": host, "outfile": str(eng.out(f"wpscan_{safe}.json"))}, 900)
            log(f"wpscan: ran on {host} (WordPress detected)")
        if any("graphql" in t for t in tech) or host.rstrip("/").endswith("graphql"):
            _run_tool(eng, "graphw00f", _cmd(eng, "graphw00f"),
                      {"target": host, "outfile": str(eng.out(f"gql_{safe}.json"))}, 300)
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
    log(f"discover: processed {min(len(live),30)} host(s)")


# ---------------- scan ----------------
def scan(eng, log):
    live = eng.store.values("live")
    if not live:
        log("scan: no live hosts")
        return "no live hosts to scan (run the active stage first)"
    if not eng.active_ok():
        log("scan: skipped (stealth profile)"); return
    live_file = eng.out("_live.txt")
    live_file.write_text("\n".join(live))
    nz = eng.out("nuclei.out")
    res, msg = _run_tool(eng, "nuclei", _cmd(eng, "nuclei"),
                         {"infile": str(live_file), "outfile": str(nz)}, timeout=5400)
    if msg: log(msg)
    else:
        k, dr = eng.ingest("nuclei", nz); log(f"nuclei: +{k} findings")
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
        if not msg:
            k, _ = eng.ingest("dalfox", dz); log(f"dalfox: +{k} XSS findings on {len(cand)} endpoint(s)")
    else:
        log("dalfox: no parameterised endpoints to test")


RUNNERS = {"passive": passive, "active": active, "crawl": crawl,
           "discover": discover, "scan": scan}


def run_stage(eng, stage: str, log, force: bool = False) -> bool:
    """Run one stage. Returns True when it ended in a usable state (done, or
    intentionally skipped), False when it finished empty or with nothing to do."""
    global _LOG
    _LOG = log
    if eng.store.stage_status(stage) == "done" and not force:
        log(f"[{stage}] already done — use --force to re-run"); return True
    if eng.store.stage_status(stage) == "running":
        log(f"[{stage}] the last run did not finish (stopped or killed); running it again")
    eng.store.mark_stage(stage, "running")
    eng.store.set_meta("profile", eng.profile_name)   # what the report should state
    log(f"=== stage: {stage} ({eng.profile_name}) ===")
    try:
        reason = RUNNERS[stage](eng, log)
        if reason:
            # Finished without an exception but with nothing to show for it. Marking it
            # `done` would make resume skip it forever, so it stays failed until --force.
            eng.store.mark_stage(stage, "failed")
            log(f"[red][{stage}] FAILED:[/red] {reason}")
            return False
        eng.store.mark_stage(stage, "done")
    except Exception as e:  # noqa: BLE001
        eng.store.mark_stage(stage, "failed")
        log(f"[{stage}] ERROR: {e}")
        raise
    return True
