"""The recon/enumeration pipeline. Each stage runs its tools, filters by scope,
and merges results into the asset store with per-tool provenance."""
from __future__ import annotations
from pathlib import Path

STAGES = ["passive", "active", "crawl", "discover", "scan"]

# Tools per stage. Overlapping tools are intentional: results are merged+deduped.
STAGE_TOOLS = {
    "passive":  ["asnmap", "subfinder", "amass", "gau", "waymore", "urlfinder", "trufflehog"],
    "active":   ["alterx", "puredns", "dnsx", "naabu", "nmap", "httpx"],
    "crawl":    ["katana", "jsluice", "xnLinkFinder"],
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


def _run_tool(eng, tool: str, template: str, extra: dict, timeout=1800):
    """Run one tool, print progress, and flag failures instead of hiding them."""
    spec = eng.tools[tool]
    if spec.get("disabled"):
        return None, f"{tool}: skipped ({spec['disabled']})"
    if not eng.runner.have(spec["bin"]):
        return None, f"skip {tool}: {spec['bin']} not found"
    target = extra.get("target")
    _LOG(f"▶ {tool}{(' → ' + target) if target else ''} …")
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
        _LOG(f"  [green]✓[/green] {tool} ({secs}s, exit code {res['rc']} = findings)")
    elif out_empty and err_tail:
        # exit 0 but nothing written and something on stderr: likely a silent failure
        _warn(tool, f"no output after {secs}s; stderr → {err_tail}")
    elif out_empty and spec.get("expect_output"):
        # a tool that always writes output (tools.yaml: expect_output) went quiet with
        # exit 0 and no stderr — otherwise indistinguishable from a clean run
        _warn(tool, f"exit 0 but wrote no output after {secs}s")
    else:
        _LOG(f"  [green]✓[/green] {tool} ({secs}s)")
    return res, None


def _cmd(eng, tool: str) -> str:
    return eng.tools[tool]["commands"][0]


# ---------------- passive ----------------
def passive(eng, log):
    d = eng.scope_cfg.get("domain")
    for tool in ("asnmap", "subfinder", "amass"):
        out = eng.out(f"{tool}.out")
        res, msg = _run_tool(eng, tool, _cmd(eng, tool), {"outfile": str(out)})
        if msg: log(msg); continue
        k, dr = eng.ingest(tool, out)
        log(f"{tool}: +{k} assets ({dr} out-of-scope dropped)")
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


def active(eng, log):
    subs = _subdomain_targets(eng)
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
    # naabu port scan on in-scope hosts
    hosts = eng.store.values("resolved") or subs
    hosts_file = eng.out("_hosts.txt")
    hosts_file.write_text("\n".join(hosts))
    if eng.active_ok():
        nb = eng.out("naabu.out")
        res, msg = _run_tool(eng, "naabu", _cmd(eng, "naabu"),
                             {"infile": str(hosts_file), "outfile": str(nb)})
        if msg: log(msg)
        else:
            k, dr = eng.ingest("naabu", nb); log(f"naabu: +{k} open ports")
        # nmap service detection only on hosts with open ports
        _nmap_from_naabu(eng, log)
    else:
        log("naabu/nmap: skipped (stealth profile)")
    # httpx web probe: bare hosts (80/443) + every host:port naabu found open
    probe = set(hosts) | {r["value"] for r in eng.store.rows("port")}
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
    # of cache-buster variants of the same file)
    urls = eng.store.values("url") + eng.store.values("live")
    js = sorted({u.split("?")[0] for u in urls if u.split("?")[0].endswith(".js")})
    if js:
        js_file = eng.out("_js.txt"); js_file.write_text("\n".join(js))
        for tool in ("jsluice", "xnLinkFinder"):
            out = eng.out(f"{tool}.out")
            res, msg = _run_tool(eng, tool, _cmd(eng, tool),
                                 {"infile": str(js_file), "outfile": str(out)})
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
    tech_by_host = {r["value"]: [t.lower() for t in (r["data"].get("tech") or [])]
                    for r in eng.store.rows("live")}
    for host in live[:30]:  # bound
        safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
        # content discovery: ffuf + feroxbuster (overlap on purpose, so both always run)
        for tool in ("ffuf", "feroxbuster"):
            out = eng.out(f"{tool}_{safe}.json")
            res, msg = _run_tool(eng, tool, _cmd(eng, tool),
                                 {"target": host, "outfile": str(out)}, timeout=1200)
            if msg: log(msg); continue
            k, dr = eng.ingest(tool, out)
            log(f"{tool}: +{k} paths found on {host} ({dr} out-of-scope dropped)")
        # params
        out = eng.out(f"arjun_{safe}.json")
        _run_tool(eng, "arjun", _cmd(eng, "arjun"), {"target": host, "outfile": str(out)}, 900)
        eng.ingest("arjun", out, scope_filter=False)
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
    eng.store.mark_stage(stage, "running")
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
