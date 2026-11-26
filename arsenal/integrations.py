"""Optional integrations: Excel tracker sync, Burp feed, Claude Code triage.
All three no-op cleanly when not configured."""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path


# ---------------- Excel tracker sync ----------------
def sync_tracker(eng, tracker_path: Path, log):
    """Mark the Recon sheet rows In Progress and drop evidence paths in Notes.
    Pass/Fail stays the tester's decision — we never set those."""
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
    counts = eng.store.counts()
    done = counts.get("live", 0) > 0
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
    wb.save(tracker_path)
    log(f"tracker: updated {touched} Recon rows in {tracker_path.name}")


# ---------------- Burp feed ----------------
def burp_feed(eng, log, proxy="http://127.0.0.1:8080"):
    """Push live hosts + candidate URLs through Burp so the site map fills.
    Uses curl via the proxy; requires Burp's proxy listener reachable from WSL."""
    import urllib.request
    urls = list(dict.fromkeys(eng.store.values("live") + eng.store.values("url")))
    from .candidates import candidates
    for items in candidates(eng).values():
        urls.extend(items)
    urls = list(dict.fromkeys(urls))[:2000]
    if not urls:
        log("burp: no urls to feed (run recon first)"); return
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    opener = urllib.request.build_opener(handler)
    ok = fail = 0
    for u in urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "arsenal-burp-feed"})
            opener.open(req, timeout=8).read(1)
            ok += 1
        except Exception:  # noqa: BLE001
            fail += 1
    log(f"burp: fed {ok} urls through {proxy} ({fail} failed)")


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
