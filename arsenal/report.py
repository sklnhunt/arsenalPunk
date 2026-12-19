"""Recon summary report (Markdown + HTML) from the asset store."""
from __future__ import annotations
import html
import re
from datetime import datetime
from urllib.parse import urlparse
from . import parsers
from .candidates import candidates


def _sev_order(rows):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(rows, key=lambda r: order.get((r["data"].get("severity") or "info").lower(), 5))


def _cell(value) -> str:
    """A value as a table cell: a pipe would end the cell."""
    return str(value if value is not None else "").replace("|", "/")


def _here(eng, rows) -> list:
    """The rows about addresses the scope covers today. A finding the store holds
    from before the engagement was narrowed, or one a template matched somewhere
    that is not the target (13 Dec: under login.microsoftonline.com), is not this
    engagement's and is not reported."""
    return [r for r in rows if eng.scope.allows(r["value"].rpartition(" @ ")[2])]


# A path that means "look at this before anything else" when it is known on the
# target, whoever found it — a fuzzer, a crawl, an archive. Two kinds:
#   - a file or directory that should not be served at all: wherever it sits, known
#     to exist or only archived;
#   - an endpoint that is often left open (metrics, a console, a backup): only at
#     the root of a host, and only when a tool saw it answer. "metrics" is also a
#     word in an ordinary path of an application (13 Dec: a Salesforce site's
#     webruntime/log/metrics), and front-end routes that merely sound like them
#     (/debug, /console) are left out on purpose.
_SENSITIVE_FILE = re.compile(
    r"(?:^|/)(?:\.git|\.env|\.svn|\.hg|\.htaccess|\.htpasswd|\.ssh|id_rsa|web\.config|wp-config"
    r"|phpinfo|server-status|server-info|trace\.axd|elmah\.axd|jmx-console|manager/html"
    r"|crossdomain\.xml|clientaccesspolicy\.xml)(?:$|/|\.)|\.(?:bak|sql|kdbx|pem|key)$", re.I)
_SENSITIVE_ROOT = re.compile(
    r"^/(?:metrics|actuator|swagger|api-docs|openapi\.json|backup|backups|dump)(?:/|$)", re.I)
_ANSWERS = {200, 401, 403}
_CREDENTIAL = re.compile(r"credential|secret|token|password|passwd|private key|api.?key", re.I)


def _sensitive(rows) -> list:
    """"(url, status)" of the stored URLs that are sensitive by the rules above."""
    found = []
    for r in rows:
        path = urlparse(r["value"]).path
        status = r["data"].get("status")
        if _SENSITIVE_FILE.search(path) or (_SENSITIVE_ROOT.match(path) and status in _ANSWERS):
            found.append((r["value"], status))
    return found


def _look_first(eng) -> list[str]:
    """The section "Look at these first": what the run found that is worth a
    person's attention before the lists, by class. Until 13 Dec a credential
    disclosure on a production host was one `info` row of 72, between missing
    headers, and the only way to notice it was to read the table."""
    def rows(kind):
        return _here(eng, eng.store.rows(kind))

    bullets = []

    def add(title, items):
        if items:
            bullets.append(f"- **{title}** ({len(items)}): "
                           + ", ".join(f"`{_cell(i)}`" for i in items[:10])
                           + (f" … {len(items) - 10} more" if len(items) > 10 else ""))

    add("Vulnerabilities (nuclei)", [f"{r['data'].get('severity', '?')}: {r['value']}" for r in _sev_order(rows("vuln"))])
    exposures = [r for r in rows("info") if r["data"].get("class") == "exposures"]
    is_credential = lambda r: bool(_CREDENTIAL.search(r["value"] + str(r["data"].get("tags") or "")))
    add("Exposed credentials and files (nuclei)",
        [r["value"] for r in sorted(exposures, key=lambda r: not is_credential(r))])
    add("Directory listings", [r["value"] for r in rows("listing")])
    add("Secrets in code", [r["value"] for r in rows("secret")])
    add("XSS (dalfox)", [r["value"] for r in _sev_order(rows("xss"))])
    add("Subdomain takeovers (dnsReaper)", [r["value"] for r in rows("takeover")])
    add("Sensitive paths", [f"{url} ({status})" for url, status in _sensitive(rows("url"))])
    if not bullets:
        return ["## Look at these first", "",
                "Nothing of the kind was found: no vulnerability, no exposure, no directory "
                "listing, no secret, and no sensitive path among the addresses known.", ""]
    return ["## Look at these first", "",
            "By class, what is worth a person's attention before the lists below. "
            "Each is in its own section as well.", ""] + bullets + [""]


def build_markdown(eng) -> str:
    c = eng.store.counts()
    # the profile the stages were actually run with — not the one this command happened
    # to be invoked with (`arsenal report` on its own defaults to standard)
    profile = eng.store.get_meta("profile") or eng.profile_name
    L = [f"# Recon summary — {eng.name}", "",
         f"_Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} · profile: {profile}_", ""]
    L += _look_first(eng)
    L += ["## Asset counts", ""]
    for kind in ("subdomain", "resolved", "ip", "cidr", "port", "live", "redirect", "service", "url", "endpoint",
                 "param", "tech", "waf", "secret", "vuln", "info", "xss", "takeover", "listing",
                 "email", "dork", "code"):
        if kind in c:
            L.append(f"- **{kind}**: {c[kind]}")
    # redirects: where an address sends the browser, and whether arsenal went there
    redirects = eng.store.rows("redirect")
    if redirects:
        L += ["", "## Redirects", "",
              "Where an address sends the browser. A target the scope covers was asked once "
              "more and is a live host of its own; one it does not cover was not asked for.", "",
              "| From | Status | To | Followed |", "| --- | --- | --- | --- |"]
        for r in redirects[:200]:
            to = r["data"].get("location") or ""
            L.append(f"| `{r['value']}` | {r['data'].get('status', '')} | `{_cell(to)}` | "
                     f"{'yes' if eng.scope.allows(to) else 'no: outside the scope'} |")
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
    # external intelligence from the surface stage: third-party answers, kept as
    # leads. The scope still decides what may be stored or scanned.
    ext_hosts = [r for r in eng.store.rows("subdomain")
                 if {"shodan", "censys"} & set(r.get("tools") or [])]
    ext_services = [r for r in eng.store.rows("service")
                    if {"shodan", "censys"} & set(r.get("tools") or [])]
    ext_dorks = eng.store.rows("dork")
    ext_urls = [r for r in eng.store.rows("url")
                if "dorks" in set(r.get("tools") or [])]
    ext_code = eng.store.rows("code")
    if ext_hosts or ext_services or ext_dorks or ext_urls or ext_code:
        L += ["", "## External intelligence (Shodan, Censys, dorks, GitHub code)", "",
              "Third-party answers. They are leads, not proof; an address the scope does "
              "not cover is not stored and nothing here is scanned automatically.", ""]
        if ext_hosts:
            names = sorted({r["value"] for r in ext_hosts})
            L.append(f"- **hostnames** ({len(names)}): "
                     + ", ".join(f"`{_cell(n)}`" for n in names[:80])
                     + (f" … {len(names) - 80} more" if len(names) > 80 else ""))
        if ext_services:
            L += ["", "| Service | Source | Product | Version |", "| --- | --- | --- | --- |"]
            for r in sorted(ext_services, key=lambda r: r["value"])[:100]:
                d = r.get("data") or {}
                sources = ", ".join(sorted({"shodan", "censys"} & set(r.get("tools") or [])))
                L.append(f"| `{r['value']}` | {sources} | "
                         f"{_cell(d.get('product') or d.get('service'))} | {_cell(d.get('version'))} |")
            if len(ext_services) > 100:
                L.append(f"| … {len(ext_services) - 100} more in assets.db | | | |")
        if ext_dorks:
            queries = sorted({r["value"] for r in ext_dorks})
            L += ["", "**Dork queries** (also written to `recon/dorks.txt`):", ""]
            for q in queries[:50]:
                L.append(f"- `{_cell(q)}`")
            if len(queries) > 50:
                L.append(f"- … {len(queries) - 50} more in `recon/dorks.txt`")
        if ext_urls:
            L += ["", f"**Search results inside the scope** ({len(ext_urls)}):", ""]
            for r in sorted(ext_urls, key=lambda r: r["value"])[:50]:
                L.append(f"- `{r['value']}`")
            if len(ext_urls) > 50:
                L.append(f"- … {len(ext_urls) - 50} more in assets.db")
        if ext_code:
            L += ["", "**GitHub code search hits** (metadata only; no secret value is stored):", ""]
            for r in sorted(ext_code, key=lambda r: r["value"])[:100]:
                d = r.get("data") or {}
                L.append(f"- `{r['value']}`" + (f" — {d.get('url')}" if d.get("url") else ""))
            if len(ext_code) > 100:
                L.append(f"- … {len(ext_code) - 100} more in assets.db")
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
    listings = _here(eng, eng.store.rows("listing"))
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
    takeovers = _here(eng, eng.store.rows("takeover"))
    if takeovers:
        L += ["", "## Subdomain takeovers (dnsReaper)", "",
              "| Host | Points at | Confidence | What dnsReaper saw |", "| --- | --- | --- | --- |"]
        for r in takeovers[:100]:
            d = r["data"]
            L.append(f"| {r['value']} | {_cell(d.get('service'))} | {_cell(d.get('confidence'))} | "
                     f"{_cell((d.get('info') or '')[:160])} |")
    # vulns
    vulns = _sev_order(_here(eng, eng.store.rows("vuln")))
    if vulns:
        L += ["", "## Nuclei findings", "", "| Severity | Finding | Template |",
              "| --- | --- | --- |"]
        for r in vulns[:300]:
            d = r["data"]
            L.append(f"| {d.get('severity','?')} | {r['value'][:80]} | {d.get('template','')} |")
    # informational findings: kept since v1.5, sorted by class
    info = sorted(_here(eng, eng.store.rows("info")),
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
    xss = _sev_order(_here(eng, eng.store.rows("xss")))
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
    # first what a report must not carry: what a nuclei finding extracted, in rows
    # an earlier version of arsenal stored as it came
    parsers.redact_extracted(eng)
    md = build_markdown(eng)
    (eng.dir / "recon_report.md").write_text(md, encoding="utf-8")
    (eng.dir / "recon_report.html").write_text(
        build_html(md, f"Recon — {eng.name}"), encoding="utf-8")
    return eng.dir / "recon_report.md"
