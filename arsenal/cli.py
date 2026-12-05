"""arsenal command-line interface."""
from __future__ import annotations
import sys
from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table

from . import config, pipeline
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
        force: bool = typer.Option(False, "--force"),
        dry: bool = typer.Option(False, "--dry-run")):
    """Run the full pipeline (or a single --stage)."""
    eng = _eng(name, profile, dry)
    stages = [stage] if stage else pipeline.STAGES
    for st in stages:
        if st not in pipeline.STAGES:
            con.print(f"[red]unknown stage {st}[/red] (have: {', '.join(pipeline.STAGES)})")
            raise typer.Exit(1)
    pipeline.reset_warnings()
    failed = [st for st in stages if not pipeline.run_stage(eng, st, _log, force=force)]
    n = write_candidates(eng)
    con.print(f"[green]candidate patterns[/green]: {n}  (full URL lists: candidates/*_all.txt)")
    report_mod.write_report(eng)
    con.print(f"[green]report[/green]: {eng.dir/'recon_report.md'}")
    if pipeline.WARNINGS:
        con.print(f"\n[yellow]⚠ {len(pipeline.WARNINGS)} tool problem(s) this run:[/yellow]")
        for w in pipeline.WARNINGS:
            con.print(f"  [yellow]- {w}[/yellow]")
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
                                   help="Burp's listener as reachable from WSL")):
    """Feed live hosts + candidate URLs through Burp. From WSL in NAT mode Burp on
    Windows is not on 127.0.0.1: pass the Windows host's address, and make Burp
    listen on all interfaces."""
    eng = _eng(name)
    integrations.burp_feed(eng, _log, proxy=proxy)
    eng.close()


@app.command()
def triage(name: str):
    """AI triage with Claude Code (requires ai.allowed: true)."""
    eng = _eng(name)
    integrations.triage(eng, _log)
    eng.close()


@app.command()
def doctor(profile: str = typer.Option("standard", "--profile")):
    """Check tools, wordlists and resolvers are present."""
    tools = config.load_tools()
    from .runner import Runner
    con.print(f"base dir: [bold]{config.base_dir()}[/bold]")
    t = Table(title="tools")
    t.add_column("tool"); t.add_column("binary"); t.add_column("status")
    missing = 0
    for name, spec in tools.items():
        ok = Runner.have(spec["bin"])
        missing += 0 if ok else 1
        t.add_row(name, spec["bin"], "[green]ok[/green]" if ok else "[red]MISSING[/red]")
    con.print(t)
    # wordlist + resolvers
    profiles = config.load_profiles()
    wl = config.resolve_path(profiles[profile]["wordlist"])
    rs = config.resolve_path("wordlists/dns/resolvers-trusted.txt")
    con.print(f"wordlist ({profile}): {'[green]ok[/green]' if wl.exists() else '[red]MISSING[/red]'} {wl}")
    con.print(f"resolvers: {'[green]ok[/green]' if rs.exists() else '[red]MISSING[/red]'} {rs}")
    con.print(f"\n{missing} tool(s) missing" if missing else "\n[green]all tools present[/green]")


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


def main():
    app()


if __name__ == "__main__":
    main()
