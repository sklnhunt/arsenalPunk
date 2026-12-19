"""arsenal command-line interface."""
from __future__ import annotations
import os
import sys
from pathlib import Path
import rich.markup
import typer
from rich.console import Console
from rich.table import Table

from . import approvals, capabilities, config, pipeline, versions
from .engagement import Engagement
from . import integrations, report as report_mod
from .candidates import write_candidates
from .scope import Scope

app = typer.Typer(add_completion=False, help="Scope-aware recon/enum orchestrator.")
con = Console()


def _log(msg: str):
    con.print(f"[dim]·[/dim] {msg}")


def _eng(name: str, profile: str = "standard", dry: bool = False) -> Engagement:
    try:
        return Engagement(name, profile=profile, dry_run=dry)
    except (FileNotFoundError, ValueError) as e:
        con.print(f"[red]{e}[/red]"); raise typer.Exit(1)


SCOPE_TEMPLATE = """\
# Engagement scope — EVERYTHING is checked against this before any tool runs.
domain: {domain}
github_org:            # optional, e.g. acme-inc (enables trufflehog)

in_scope:
  domains:{domains}
  cidrs: {cidrs}      # bare IPs are OUT of scope unless listed here (or resolved from in-scope domains)

out_of_scope:
  domains: []          # e.g. {out_example}, third-party SaaS
  cidrs: []

{ports}
rate_limit: 100        # hard ceiling (req/s); profiles may go lower, never higher
# wordlist:            # override the profile wordlist if you want
# resolvers:           # path to a trusted resolvers list

# nuclei:              # template folders or files this engagement never runs, whatever
#   exclude: [http/default-logins]   # the profile selects (shown by `arsenal status`)

ai:
  allowed: false       # set true ONLY when the client approves AI use

tracker: {tracker}     # path to your Excel tracker for `arsenal sync`
"""


@app.command()
def init(name: str, domain: str = typer.Option(..., "--domain", "-d"),
         cidr: list[str] = typer.Option(None, "--cidr"),
         ports: list[int] = typer.Option(None, "--ports"),
         tracker: str = typer.Option("", "--tracker")):
    """Create a new engagement folder and scope.yaml. --domain may be an address."""
    d = config.engagement_dir(name)
    if (d / "scope.yaml").exists():
        con.print(f"[yellow]engagement '{name}' already exists at {d}[/yellow]"); raise typer.Exit(1)
    d.mkdir(parents=True, exist_ok=True)
    if Scope.ip_of(domain):
        domains = f"\n    - {domain}    # an address: the target itself, it has no subdomains"
    else:
        domains = f'\n    - {domain}\n    - "*.{domain}"'
    cidrs = "[" + ", ".join(f'"{c}"' for c in (cidr or [])) + "]"
    if ports:
        ports_line = (f"ports: [{', '.join(str(p) for p in ports)}]"
                      "   # only these ports are scanned (otherwise naabu's top 1000)")
    else:
        ports_line = "# ports: [80, 443, 8080]  # when the app is not on 80/443, e.g. [3000] for a lab app"
    out_example = "10.0.0.6" if Scope.ip_of(domain) else f"status.{domain}"
    (d / "scope.yaml").write_text(SCOPE_TEMPLATE.format(
        domain=domain, domains=domains, cidrs=cidrs, ports=ports_line,
        out_example=out_example, tracker=tracker or '""'))
    con.print(f"[green]created[/green] {d}")
    con.print(f"edit [bold]{d/'scope.yaml'}[/bold], then run: arsenal run {name}")


@app.command()
def run(name: str, profile: str = typer.Option("standard", "--profile", "-p"),
        stage: str = typer.Option(None, "--stage", "-s", help="run one stage only"),
        tool: list[str] = typer.Option(None, "--tool",
                                       help="run only this tool (or step: listing) inside its stage; repeatable"),
        workers: int = typer.Option(None, "--workers", "-w",
                                    help="hosts content discovery handles at once (default: the profile's)"),
        force: bool = typer.Option(False, "--force"),
        dry: bool = typer.Option(False, "--dry-run")):
    """Run the full pipeline (or a single --stage, or one --tool inside its stage).

    A stage that is done is skipped, so a run can be resumed. --tool runs what was
    named on what the stage already knows — `--stage discover --tool ffuf` fuzzes
    without arjun, wafw00f or the rest — which is how a stage is finished by hand
    after a tool or its target failed midway. A stage run with --tool is left as it
    was: a full run runs the tools that did not. --dry-run prints the commands and
    writes nothing: no stage is marked, and no tool's output is filed."""
    eng = _eng(name, profile, dry)
    if workers is not None:
        if workers < 1:
            con.print("[red]--workers must be 1 or more[/red]")
            raise typer.Exit(1)
        eng.workers = workers
    stages = [stage] if stage else pipeline.STAGES
    for st in stages:
        if st not in pipeline.STAGES:
            con.print(f"[red]unknown stage {st}[/red] (have: {', '.join(pipeline.STAGES)})")
            raise typer.Exit(1)
    if tool:
        try:
            stages = pipeline.only_tools(eng, tool, stage)
        except ValueError as e:
            con.print(f"[red]{e}[/red]"); raise typer.Exit(1)
    # before anything runs: a tool of a version arsenal was not tested with
    for w in versions.warnings(eng.tools):
        con.print(f"[yellow]⚠ {w}[/yellow]")
    pipeline.reset_warnings()
    failed = [st for st in stages if not pipeline.run_stage(eng, st, _log, force=force or bool(tool))]
    n = write_candidates(eng)
    con.print(f"[green]candidate patterns[/green]: {n}  (full URL lists: candidates/*_all.txt)")
    report_mod.write_report(eng)
    con.print(f"[green]report[/green]: {eng.dir/'recon_report.md'}")
    if pipeline.WARNINGS:
        con.print(f"\n[yellow]⚠ {len(pipeline.WARNINGS)} tool problem(s) this run:[/yellow]")
        for w in pipeline.WARNINGS:
            # a tool's stderr has brackets of its own ("[INF] …"): not Rich's markup
            con.print(f"  [yellow]- {rich.markup.escape(w)}[/yellow]")
        con.print(f"  details: {eng.dir/'activity.log'} (stderr_tail on failed entries)")
    if failed:
        con.print(f"[red]✗ stage(s) ended with nothing usable:[/red] {', '.join(failed)} "
                  f"(fix the problems above, then re-run)")
    eng.close()
    if failed:
        # non-zero exit so scripts and scheduled runs can tell a real failure from a clean pass
        raise typer.Exit(1)


@app.command()
def status(name: str):
    """Show stage progress and asset counts."""
    eng = _eng(name)
    t = Table(title=f"{name}")
    t.add_column("stage"); t.add_column("status")
    for st in pipeline.STAGES:
        t.add_row(st, eng.store.stage_status(st) or "-")
    con.print(t)
    # what a run of this engagement will hold to: the settings that send or stop traffic
    s = Table(title="scope.yaml")
    s.add_column("setting"); s.add_column("value")
    s.add_row("domain", str(eng.scope_cfg.get("domain")))
    if eng.scope_cfg.get("ports"):
        s.add_row("ports", f"{eng.scope_cfg['ports']}   # naabu scans these instead of its top 1,000")
    s.add_row("rate_limit", f"{eng.rate} a second   # the profile's {eng.profile.get('rate')}, capped")
    try:
        own = pipeline.nuclei_own_exclusions(eng)
    except ValueError as e:
        s.add_row("nuclei never runs", f"[red]{e}[/red]")
    else:
        if own:
            s.add_row("nuclei never runs", ", ".join(own))
    con.print(s)
    c = eng.store.counts()
    ct = Table(title="assets")
    ct.add_column("kind"); ct.add_column("count", justify="right")
    for k, v in sorted(c.items()):
        ct.add_row(k, str(v))
    con.print(ct)
    eng.close()


@app.command()
def candidates(name: str):
    """Regenerate manual-testing candidate lists."""
    eng = _eng(name)
    n = write_candidates(eng)
    for bucket, cnt in n.items():
        con.print(f"  {bucket}: {cnt} pattern(s) → {eng.dir}/candidates/{bucket}.txt")
    eng.close()


@app.command()
def report(name: str):
    """Rebuild the recon report."""
    eng = _eng(name)
    p = report_mod.write_report(eng)
    con.print(f"[green]{p}[/green] (+ .html)")
    eng.close()


@app.command()
def sync(name: str):
    """Sync recon status into the Excel tracker (from scope.yaml `tracker`)."""
    eng = _eng(name)
    tp = eng.scope_cfg.get("tracker")
    if not tp:
        con.print("[yellow]no tracker path in scope.yaml[/yellow]"); raise typer.Exit(1)
    integrations.sync_tracker(eng, Path(tp).expanduser(), _log)
    eng.close()


@app.command()
def burp(name: str,
         proxy: str = typer.Option("http://127.0.0.1:8080", "--proxy",
                                   help="Burp's listener as reachable from WSL"),
         list_only: bool = typer.Option(False, "--list",
                                        help="Print the URLs the feed would send, and send nothing")):
    """Feed the application's URLs (live hosts, clean endpoints, candidates) through
    Burp. From WSL in NAT mode Burp on Windows is not on 127.0.0.1: pass the Windows
    host's address, and make Burp listen on it."""
    eng = _eng(name)
    integrations.burp_feed(eng, _log, proxy=proxy, list_only=list_only)
    eng.close()


@app.command()
def triage(name: str):
    """AI triage with Claude Code (requires ai.allowed: true)."""
    eng = _eng(name)
    integrations.triage(eng, _log)
    eng.close()


@app.command()
def doctor(profile: str = typer.Option("standard", "--profile")):
    """Check tools — present, and of the version they were validated with — plus
    wordlists, resolvers and the profile's nuclei templates."""
    from .runner import Runner
    tools = config.load_tools()
    con.print(f"base dir: [bold]{config.base_dir()}[/bold]")
    shown = {"ok": "[green]ok[/green]", "differs": "[yellow]DIFFERS[/yellow]",
             "unknown": "[yellow]version unknown[/yellow]",
             "unpinned": "[green]ok[/green] [dim](never validated)[/dim]",
             "missing": "[red]MISSING[/red]"}
    rows = versions.check(tools)
    t = Table(title="tools")
    for col in ("tool", "binary", "status", "version", "validated with"):
        t.add_column(col)
    for r in rows:
        t.add_row(r["tool"], r["bin"], shown[r["state"]], r["version"] or "", r["validated"] or "")
    con.print(t)
    missing = sum(r["state"] == "missing" for r in rows)
    differs = sum(r["state"] == "differs" for r in rows)
    if missing:
        con.print(f"\n[red]{missing} tool(s) missing[/red]")
    else:
        con.print("\n[green]all tools present[/green]")
    if differs:
        con.print(f"[yellow]{differs} tool(s) are not the version their template and parser were "
                  f"validated with. A newer tool is often fine; when a stage reports nothing or "
                  f"fails oddly, this is the first thing to look at.[/yellow]")
    # wordlist + resolvers
    profiles = config.load_profiles()
    wl = config.resolve_path(profiles[profile]["wordlist"])
    rs = config.resolve_path("wordlists/dns/resolvers-trusted.txt")
    con.print(f"wordlist ({profile}): {'[green]ok[/green]' if wl.exists() else '[red]MISSING[/red]'} {wl}")
    con.print(f"resolvers: {'[green]ok[/green]' if rs.exists() else '[red]MISSING[/red]'} {rs}")
    # external intelligence: never print a key value
    try:
        keys = config.load_keys()
    except Exception:           # noqa: BLE001 — a YAML error can quote a secret
        con.print(f"external keys: [red]could not read {config.keys_path()}[/red] "
                  f"(expected a mapping of provider names to keys)")
        keys = {}
    else:
        con.print(f"external keys: {config.keys_path()}")
        kp = config.keys_path()
        if kp.exists():
            try:
                mode = kp.stat().st_mode & 0o777
                if mode & 0o077:
                    con.print(f"  [yellow]readable by group/others ({oct(mode)}): chmod 600 {kp}[/yellow]")
            except OSError:
                pass

    def has(*parts):
        value = keys
        for part in parts:
            if not isinstance(value, dict):
                return False
            value = value.get(part)
        return bool(value)

    kt = Table(title="external intelligence")
    kt.add_column("source"); kt.add_column("status")
    for name, ok in (
            ("shodan", has("shodan")),
            ("google dorks", has("google", "api_key") and has("google", "cx")),
            ("github code", has("github"))):
        kt.add_row(name, "[green]ok[/green]" if ok else "[yellow]no key (skipped)[/yellow]")
    censys = keys.get("censys") if isinstance(keys, dict) else None
    censys_tier = (str(censys.get("tier") or "").strip().lower()
                   if isinstance(censys, dict) else "")
    tier_note = f", tier {censys_tier}" if censys_tier else ", tier unset"
    if isinstance(censys, str) and censys.strip():
        censys_state = "[yellow]PAT set; no organization_id (Censys skipped)[/yellow]"
    elif isinstance(censys, dict) and (censys.get("personal_access_token") or censys.get("token")):
        if censys.get("organization_id") or censys.get("org_id"):
            censys_state = f"[green]ok (PAT, organization_id set{tier_note})[/green]"
        else:
            censys_state = (f"[yellow]PAT set; no organization_id (Censys skipped)"
                            f"{tier_note}[/yellow]")
    elif (isinstance(censys, dict) and censys.get("api_id")
          and censys.get("api_secret")):
        censys_state = (f"[green]ok (legacy API ID/secret, PAT preferred"
                        f"{tier_note})[/green]")
    else:
        censys_state = "[yellow]no key (skipped)[/yellow]"
    kt.add_row("censys", censys_state)
    con.print(kt)
    con.print("  dorks: the query list is written either way; a search engine API key runs it")
    # what the profile's scan stage will run
    fake = type("Eng", (), {"profile": profiles[profile], "scope_cfg": {}})()
    root = pipeline._nuclei_templates_root()
    if root is None:
        con.print(f"nuclei templates: [red]MISSING[/red] (not under {pipeline._NUCLEI_ROOTS[0]}; run `nuclei -ut`)")
        return
    try:
        templates, exclude = pipeline.nuclei_selection(fake)
        leaving = pipeline.nuclei_leaving(fake, templates, exclude)
    except ValueError as e:
        con.print(f"nuclei templates: [red]{e}[/red]"); return
    if not templates:
        con.print(f"nuclei templates: [green]ok[/green] {root} · {profile} uses nuclei's automatic mode")
    else:
        count = sum(1 for name in templates for _ in (root / name).rglob("*.yaml"))
        off = sum(1 for name in exclude for _ in (root / name).rglob("*.yaml"))
        con.print(f"nuclei templates: [green]ok[/green] {root} · {profile} runs {' + '.join(templates)}"
                  + (f" minus {', '.join(exclude)}" if exclude else "")
                  + f" — about {count - off - len(leaving):,} templates per host")
    if leaving:
        # the scope guard sees the hosts arsenal hands to nuclei, not what a template
        # asks for: those that ask somebody else are found and left out on every run
        hosts = sorted({h for hs in leaving.values() for h in hs})
        con.print(f"  not run, they send a request to another host: [bold]{len(leaving)}[/bold] template(s) "
                  f"({', '.join(hosts[:5])}{', …' if len(hosts) > 5 else ''})")


@app.command()
def update():
    """Update toolchain + templates (pdtm, nuclei templates, resolvers, repos)."""
    import subprocess
    cmds = [
        ["pdtm", "-ua"],
        ["nuclei", "-ut"],
    ]
    for c in cmds:
        if integrations.shutil.which(c[0]):
            con.print(f"[dim]running[/dim] {' '.join(c)}")
            subprocess.run(c)
        else:
            con.print(f"[yellow]skip {c[0]} (not found)[/yellow]")
    # refresh resolvers
    rs = config.resolve_path("wordlists/dns")
    rs.mkdir(parents=True, exist_ok=True)
    con.print("[dim]refresh resolvers manually:[/dim] "
              "wget -O wordlists/dns/resolvers-trusted.txt "
              "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt")


@app.command()
def version():
    """Print the arsenal version."""
    from . import __version__
    con.print(f"arsenal {__version__}")


@app.command("capabilities")
def capabilities_list(stage: str = typer.Option(None, "--stage", "-s")):
    """List the registered capabilities, their risk tier and approval rule."""
    table = Table(title="capabilities")
    table.add_column("id"); table.add_column("stage"); table.add_column("risk")
    table.add_column("approval"); table.add_column("description")
    for cap in sorted(capabilities.registry().values(), key=lambda c: (c.stage, c.id)):
        if stage and cap.stage != stage:
            continue
        table.add_row(cap.id, cap.stage, cap.risk,
                      "[yellow]required[/yellow]" if cap.approval else "auto",
                      cap.description)
    con.print(table)


@app.command()
def request(name: str, capability: str = typer.Option(..., "--capability", "-c"),
            target: str = typer.Option(..., "--target", "-t"),
            param: str = typer.Option(None, "--param")):
    """Record an intrusive/exploit request. Nothing runs until it is approved."""
    eng = _eng(name)
    try:
        row = approvals.request(eng, capability, target,
                                {"param": param} if param else {})
    except ValueError as e:
        con.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    con.print(f"[yellow]pending[/yellow] {row['task_id']}")
    con.print(f"  capability: {row['capability']} ({row['risk']})")
    con.print(f"  target: {row['target']}")
    con.print(f"  command: {row['command']}")
    con.print(f"  approve with: arsenal approve {name} {row['task_id']}")


@app.command("approvals")
def approvals_list(name: str, all_: bool = typer.Option(False, "--all")):
    """List pending approval requests, or all of them with --all."""
    eng = _eng(name)
    rows = approvals.list_pending(eng, None if all_ else "pending")
    if not rows:
        con.print("no approval requests" if all_ else "no pending approval requests")
        return
    table = Table(title="approval requests")
    table.add_column("task"); table.add_column("capability")
    table.add_column("risk"); table.add_column("status"); table.add_column("target")
    for row in rows:
        table.add_row(row["task_id"], row["capability"], row["risk"],
                      row["status"], row["target"])
    con.print(table)


@app.command()
def approve(name: str, task_id: str,
            operator: str = typer.Option(None, "--operator")):
    """Approve and run one request. This is the human trigger for the action."""
    eng = _eng(name)
    con.print(f"running [bold]{task_id}[/bold] …")
    try:
        row = approvals.approve(eng, task_id, operator or os.environ.get("USER"))
    except ValueError as e:
        con.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    if row["status"] == "done":
        con.print(f"[green]{task_id} done[/green] — evidence: {row['evidence']}")
    else:
        con.print(f"[red]{task_id} {row['status']}[/red]: {row['error']} "
                  f"— evidence: {row['evidence']}")
        raise typer.Exit(1)


@app.command()
def reject(name: str, task_id: str,
           operator: str = typer.Option(None, "--operator")):
    """Reject one pending request; nothing is run."""
    eng = _eng(name)
    try:
        row = approvals.reject(eng, task_id, operator or os.environ.get("USER"))
    except ValueError as e:
        con.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    con.print(f"{task_id} {row['status']}")


def main():
    app()


if __name__ == "__main__":
    main()
