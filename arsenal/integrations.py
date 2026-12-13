"""Optional integrations: Excel tracker sync, Burp feed, Claude Code triage.
All three no-op cleanly when not configured."""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse


# ---------------- Excel tracker sync ----------------
def sync_tracker(eng, tracker_path: Path, log):
    """Mark the Recon sheet rows In Progress and drop evidence paths in Notes.
    Pass/Fail stays the tester's decision — we never set those.
    The tracker is the tester's deliverable and this rewrites it in place, so the
    file as it was before this sync is kept beside it as <name>.bak.xlsx."""
    try:
        from openpyxl import load_workbook
    except ImportError:
        log("tracker: openpyxl not installed (pip install openpyxl)"); return
    tracker_path = Path(tracker_path)
    if not tracker_path.exists():
        log(f"tracker: not found at {tracker_path}"); return
    wb = load_workbook(tracker_path)
    target = None
    for name in wb.sheetnames:
        if name.lower().endswith("recon") or "recon" in name.lower():
            target = wb[name]; break
    if target is None:
        log("tracker: no Recon sheet found"); return
    touched = 0
    # columns: A ID, H Status, K Notes (matches the tracker we built)
    for row in target.iter_rows(min_row=2):
        status_cell = row[7]   # H
        notes_cell = row[10]   # K
        if status_cell.value in (None, "Not Started"):
            status_cell.value = "In Progress"
            touched += 1
        if not notes_cell.value:
            notes_cell.value = f"arsenal recon: {eng.dir}/recon (see recon_report.md)"
    backup = tracker_path.with_name(f"{tracker_path.stem}.bak{tracker_path.suffix}")
    try:
        shutil.copy2(tracker_path, backup)
        wb.save(tracker_path)
    except OSError as e:       # PermissionError when the workbook is open in Excel
        log(f"tracker: could not write {tracker_path.name} ({e.strerror or e}); is it open in Excel?")
        return
    log(f"tracker: updated {touched} Recon rows in {tracker_path.name} "
        f"(the file as it was before: {backup.name})")


# ---------------- Burp feed ----------------
def burp_urls(eng) -> tuple[list[str], int]:
    """(urls, left_out): the application's own URLs, in the order the feed sends
    them, and how many stored URLs are not among them. Only what the scope allows
    today: the feed sends every one of them."""
    from .candidates import candidates, clean_urls
    stored = set(eng.store.values("url"))
    clean = clean_urls(eng)
    urls = list(dict.fromkeys(eng.scope.in_scope(eng.store.values("live")) + sorted(clean)))
    for items in candidates(eng).values():
        urls.extend(items)
    return list(dict.fromkeys(urls))[:2000], len(stored - clean)


def default_gateway() -> str | None:
    """Where WSL's NAT network reaches the Windows host: the gateway of the default
    route. /proc/net/route keeps it in little-endian hex — 014018AC is 172.24.64.1.
    It changes with the NAT subnet, so it is read, not configured. None without one."""
    try:
        rows = Path("/proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return None
    for row in rows:
        parts = row.split()
        if len(parts) > 2 and parts[1] == "00000000" and parts[2] != "00000000":
            return ".".join(str(int(parts[2][i:i + 2], 16)) for i in (6, 4, 2, 0))
    return None


def burp_feed(eng, log, proxy="http://127.0.0.1:8080", list_only=False):
    """Push the application's own URLs through Burp so the site map fills: every
    live host, every URL in the store that is an endpoint of the application — not
    archive junk, a payload in the path, a static file or a transport handshake
    (candidates.clean_urls) — and the candidate lists. One plain GET per URL, sent
    to the proxy whatever the environment's proxy variables say, one at a time and
    no faster than the engagement's request rate.
    Requires Burp's listener reachable from WSL — in WSL's default NAT mode that is
    the Windows host's address, not 127.0.0.1, and Burp must listen on it.
    With `list_only` nothing is sent: the URLs are printed, one per line."""
    import time
    import urllib.error
    import urllib.request
    urls, left_out = burp_urls(eng)
    if list_only:
        for u in urls:
            print(u)                      # plain, to be reviewed or replayed from elsewhere
        return
    if not urls:
        log("burp: no urls to feed (run recon first)"); return
    if left_out:
        log(f"burp: leaving out {left_out} stored url(s) that are not endpoints of the "
            f"application (archive junk, payloads, static files, transport handshakes)")
    # ProxyHandler({}): the default handler applies http_proxy / no_proxy from the
    # environment. The proxy is set on each request instead, so nothing bypasses Burp.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    p = urlparse(proxy)
    rate = getattr(eng, "rate", 0)
    log(f"burp: {len(urls)} url(s) to feed through {proxy}" + (f", no faster than {rate} a second" if rate else ""))
    ok = fail = unanswered = 0
    for i, u in enumerate(urls):
        if not eng.scope.allows(u):         # nothing is sent outside the scope, whatever built the list
            continue
        if rate and i:
            time.sleep(1 / rate)
        req = urllib.request.Request(u, headers={"User-Agent": "arsenal-burp-feed"})
        req.set_proxy(p.netloc, p.scheme)
        try:
            with opener.open(req, timeout=8) as resp:
                resp.read(1)
            ok += 1
            unanswered = 0
        except urllib.error.HTTPError as e:
            # 4xx/5xx from the target means the proxy passed the request on and the
            # URL is in the site map. Only the proxy's own answers are failures.
            if e.code in (407, 502, 504):
                fail += 1
            else:
                ok += 1
            unanswered = 0
        except Exception:  # noqa: BLE001
            fail += 1
            unanswered += 1
        if unanswered == 3:
            # No answer three times running: the listener is not there, or it is
            # holding the requests. On 11 Dec an unreachable one cost 8 s per URL —
            # 20 minutes for one engagement — before a word was said.
            log(f"burp: stopped after {i + 1} of {len(urls)}: three in a row got no answer")
            _burp_unreachable(log, proxy)
            return
    log(f"burp: fed {ok} urls through {proxy} ({fail} failed)")
    if not ok:
        _burp_unreachable(log, proxy)


def _burp_unreachable(log, proxy):
    """What to do when nothing went through. On 11 Dec a Burp bound to 127.0.0.1 on
    Windows, and a relay to it that the Windows firewall dropped, both looked like this."""
    gateway = default_gateway()
    hint = ""
    if gateway:
        p = urlparse(proxy)
        port = p.port or (443 if p.scheme == "https" else 80)
        hint = (f" From here the Windows host is {gateway}, not 127.0.0.1 (WSL's NAT mode): in Burp, "
                f"Proxy > Options > Proxy listeners, bind the listener to that address instead of "
                f"loopback and let it through the Windows firewall, then run this with "
                f"--proxy http://{gateway}:{port}.")
    log("burp: nothing went through: Burp's listener is not reachable at this address "
        "(or its Intercept tab is holding the requests)." + hint)


# ---------------- Claude Code triage ----------------
def triage(eng, log):
    """Summarise results and ask Claude Code (non-interactive) to rank and suggest.
    Gated by scope.ai.allowed."""
    if not eng.ai_allowed():
        log("triage: AI not approved for this engagement (set ai.allowed: true in scope.yaml)")
        return
    if not shutil.which("claude"):
        log("triage: 'claude' CLI not found in PATH"); return
    # build a compact context file (no raw secrets values)
    ctx = {
        "engagement": eng.name,
        "counts": eng.store.counts(),
        "live": [{"url": r["value"], "tech": r["data"].get("tech"),
                  "status": r["data"].get("status")} for r in eng.store.rows("live")[:150]],
        "vulns": [{"name": r["value"], "severity": r["data"].get("severity")}
                  for r in eng.store.rows("vuln")[:150]],
        "info": [{"name": r["value"], "class": r["data"].get("class")}
                 for r in eng.store.rows("info")[:150]],
        "listings": [{"url": r["value"], "entries": r["data"].get("entries")}
                     for r in eng.store.rows("listing")[:50]],
        "endpoints": [{"methods": r["data"].get("methods"), "url": r["value"]}
                      for r in eng.store.rows("endpoint")[:150]],
        "candidate_counts": {k: len(v) for k, v in __import__(
            "arsenal.candidates", fromlist=["candidates"]).candidates(eng).items()},
    }
    ctx_file = eng.dir / "triage_context.json"
    ctx_file.write_text(json.dumps(ctx, indent=2))
    prompt = (
        "You are assisting an authorised web-app pentest. Based on this recon JSON, "
        "rank the 10 most promising targets/endpoints to test first and why, flag likely "
        "quick wins, and suggest any custom nuclei template ideas. Be concise.\n\n"
        + ctx_file.read_text()
    )
    out = eng.dir / "triage_result.md"
    try:
        proc = subprocess.run(["claude", "-p", prompt], capture_output=True,
                              text=True, timeout=600)
        out.write_text(proc.stdout or proc.stderr)
        log(f"triage: wrote {out}")
    except Exception as e:  # noqa: BLE001
        log(f"triage: failed ({e})")
