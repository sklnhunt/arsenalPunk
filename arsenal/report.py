"""Recon summary report (Markdown + HTML) from the asset store."""
from __future__ import annotations
import html
from datetime import datetime
from .candidates import candidates


def _sev_order(rows):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(rows, key=lambda r: order.get((r["data"].get("severity") or "info").lower(), 5))


def _cell(value) -> str:
    """A value as a table cell: a pipe would end the cell."""
    return str(value if value is not None else "").replace("|", "/")


def build_markdown(eng) -> str:
    c = eng.store.counts()
    # the profile the stages were actually run with — not the one this command happened
    # to be invoked with (`arsenal report` on its own defaults to standard)
    profile = eng.store.get_meta("profile") or eng.profile_name
    L = [f"# Recon summary — {eng.name}", "",
         f"_Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} · profile: {profile}_",
         "", "## Asset counts", ""]
    for kind in ("subdomain", "resolved", "ip", "cidr", "port", "live", "service", "url", "endpoint",
                 "param", "tech", "waf", "secret", "vuln", "info", "xss", "takeover", "listing",
                 "email"):
        if kind in c:
            L.append(f"- **{kind}**: {c[kind]}")
    # live hosts table
    live = eng.store.rows("live")
    if live:
        L += ["", "## Live web hosts", "", "| URL | Status | Title | Tech | Found by |",
              "| --- | --- | --- | --- | --- |"]
        for r in live[:200]:
            d = r["data"]
            tech = ", ".join(d.get("tech") or [])[:40]
            L.append(f"| {r['value']} | {d.get('status','')} | "
                     f"{(d.get('title') or '')[:40]} | {tech} | {', '.join(r['tools'])} |")
    # technologies named by nuclei: recon, not findings — what to look up CVEs for
    tech = eng.store.rows("tech")
    if tech:
        by_host: dict = {}
        for r in tech:
            label, _, host = r["value"].rpartition(" @ ")
            by_host.setdefault(host, []).append(label)
        L += ["", "## Technologies (nuclei)", "",
              "What runs on the host. Not findings — what to look for known weaknesses in.", ""]
        for host, names in list(by_host.items())[:100]:
            L.append(f"- {host}: {', '.join(sorted(set(names)))}")
    # directory listings: a server showing files it was not meant to serve
    listings = eng.store.rows("listing")
    if listings:
        L += ["", "## Directory listings", "",
              "Paths that list their directory, with what they link to. Nothing here was "
              "downloaded: ask for the interesting names by hand.", "",
              "| URL | Page title | Entries |", "| --- | --- | --- |"]
        for r in listings[:50]:
            d = r["data"]
            L.append(f"| `{r['value']}` | {_cell(d.get('title'))} | "
                     f"{_cell(', '.join(d.get('entries') or []))} |")
    # subdomain takeovers
    takeovers = eng.store.rows("takeover")
    if takeovers:
        L += ["", "## Subdomain takeovers (dnsReaper)", "",
              "| Host | Points at | Confidence | What dnsReaper saw |", "| --- | --- | --- | --- |"]
        for r in takeovers[:100]:
            d = r["data"]
            L.append(f"| {r['value']} | {_cell(d.get('service'))} | {_cell(d.get('confidence'))} | "
                     f"{_cell((d.get('info') or '')[:160])} |")
    # vulns
    vulns = _sev_order(eng.store.rows("vuln"))
    if vulns:
        L += ["", "## Nuclei findings", "", "| Severity | Finding | Template |",
              "| --- | --- | --- |"]
        for r in vulns[:300]:
            d = r["data"]
            L.append(f"| {d.get('severity','?')} | {r['value'][:80]} | {d.get('template','')} |")
    # informational findings: kept since v1.5, sorted by class
    info = sorted(eng.store.rows("info"),
                  key=lambda r: (r["data"].get("class") or "zz", r["value"]))
    if info:
        L += ["", "## Informational findings (nuclei)", "",
              "Recon, not vulnerabilities: missing headers, exposed files and pages. "
              "Each missing security header is its own row.", "",
              "| Class | Finding | Host | Where | Detail |", "| --- | --- | --- | --- | --- |"]
        for r in info[:300]:
            d = r["data"]
            label, _, host = r["value"].rpartition(" @ ")
            where = d.get("matched") or ""
            if where.startswith(host):
                where = where[len(host):] or "/"
            detail = ", ".join(d.get("extracted") or []) or ", ".join(d.get("cve") or [])
            L.append(f"| {_cell(d.get('class'))} | {_cell(label)} | {_cell(host)} | `{_cell(where)}` | "
                     f"{_cell(detail[:100])} |")
    # XSS findings (dalfox)
    xss = _sev_order(eng.store.rows("xss"))
    if xss:
        L += ["", "## XSS findings (dalfox)", "", "| Severity | Param | Evidence | PoC |",
              "| --- | --- | --- | --- |"]
        for r in xss[:200]:
            d = r["data"]
            L.append(f"| {d.get('severity','?')} | {d.get('param','?')} | "
                     f"{(d.get('evidence') or '')[:70]} | {r['value'][:200]} |")
    # endpoints with the method a script calls them with
    endpoints = sorted(eng.store.rows("endpoint"), key=lambda r: (r["data"].get("methods") == ["GET"], r["value"]))
    if endpoints:
        L += ["", "## API endpoints and their methods (from JavaScript)", "",
              "The call a script makes for each path. A method other than GET is where "
              "state changes without a page of its own.", "",
              "| Methods | URL | In script |", "| --- | --- | --- |"]
        for r in endpoints[:300]:
            d = r["data"]
            script = (d.get("file") or "").rsplit("/", 1)[-1]
            L.append(f"| {', '.join(d.get('methods') or [])} | `{r['value']}` | {_cell(script)} |")
    # candidates: listed here, not just named. After junk filtering the lists are short
    # (9 parameterised patterns on the first real target), so the report can carry them.
    cand = candidates(eng)
    if cand:
        L += ["", "## Manual-testing candidates", ""]
        for bucket, items in cand.items():
            L += [f"### {bucket}: {len(items)} pattern(s)", ""]
            for u in items[:40]:
                L.append(f"- `{u}`")
            if len(items) > 40:
                L.append(f"- … {len(items) - 40} more in `candidates/{bucket}.txt`")
            L += ["", f"Every URL per pattern: `candidates/{bucket}_all.txt`", ""]
    # what the fuzzers found that no hint claims. It exists — that is what a fuzzer
    # proves — and it is in no list above: on Juice Shop /metrics (Prometheus metrics)
    # was in the store and nowhere else.
    listed = {u for items in cand.values() for u in items}
    fuzzed = [r for r in eng.store.rows("url")
              if {"ffuf", "feroxbuster"} & set(r["tools"]) and r["value"] not in listed]
    if fuzzed:
        fuzzed.sort(key=lambda r: (r["data"].get("status") != 200, r["value"]))
        L += ["", "## Found by content discovery", "", "| URL | Status | Found by |", "| --- | --- | --- |"]
        for r in fuzzed[:60]:
            L.append(f"| `{r['value']}` | {r['data'].get('status', '')} | {', '.join(r['tools'])} |")
        if len(fuzzed) > 60:
            L += ["", f"… {len(fuzzed) - 60} more are in the store (`assets.db`, kind `url`)."]
    # secrets
    secs = eng.store.rows("secret")
    if secs:
        L += ["", "## Secrets (review manually)", ""]
        for r in secs[:100]:
            # value = detector + where it lives, never the secret itself
            L.append(f"- {r['value']}")
    L += ["", "---", "_Every tool invocation is logged in activity.log._"]
    return "\n".join(L)


def build_html(md: str, title: str) -> str:
    body = html.escape(md)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>{html.escape(title)}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem auto;max-width:1000px;color:#1a1a1a}}
pre{{white-space:pre-wrap;background:#f6f8fa;padding:1rem;border-radius:8px}}
</style></head><body><pre>{body}</pre></body></html>"""


def write_report(eng):
    md = build_markdown(eng)
    (eng.dir / "recon_report.md").write_text(md, encoding="utf-8")
    (eng.dir / "recon_report.html").write_text(
        build_html(md, f"Recon — {eng.name}"), encoding="utf-8")
    return eng.dir / "recon_report.md"
