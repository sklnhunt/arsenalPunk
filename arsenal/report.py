"""Recon summary report (Markdown + HTML) from the asset store."""
from __future__ import annotations
import html
from datetime import datetime
from .candidates import candidates


def _sev_order(rows):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(rows, key=lambda r: order.get((r["data"].get("severity") or "info").lower(), 5))


def build_markdown(eng) -> str:
    c = eng.store.counts()
    # the profile the stages were actually run with — not the one this command happened
    # to be invoked with (`arsenal report` on its own defaults to standard)
    profile = eng.store.get_meta("profile") or eng.profile_name
    L = [f"# Recon summary — {eng.name}", "",
         f"_Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} · profile: {profile}_",
         "", "## Asset counts", ""]
    for kind in ("subdomain", "resolved", "ip", "port", "live", "service", "url", "param",
                 "waf", "secret", "vuln", "xss"):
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
    # vulns
    vulns = _sev_order(eng.store.rows("vuln"))
    if vulns:
        L += ["", "## Nuclei findings", "", "| Severity | Finding | Template |",
              "| --- | --- | --- |"]
        for r in vulns[:300]:
            d = r["data"]
            L.append(f"| {d.get('severity','?')} | {r['value'][:80]} | {d.get('template','')} |")
    # XSS findings (dalfox)
    xss = _sev_order(eng.store.rows("xss"))
    if xss:
        L += ["", "## XSS findings (dalfox)", "", "| Severity | Param | Evidence | PoC |",
              "| --- | --- | --- | --- |"]
        for r in xss[:200]:
            d = r["data"]
            L.append(f"| {d.get('severity','?')} | {d.get('param','?')} | "
                     f"{(d.get('evidence') or '')[:70]} | {r['value'][:200]} |")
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
    # proves — and it is in no list above: on Juice Shop /ftp (an open directory
    # listing) and /metrics (Prometheus metrics) were in the store and nowhere else.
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
