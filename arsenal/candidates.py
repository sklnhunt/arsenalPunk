"""Sort discovered URLs into manual-testing candidate buckets by bug class.

Never attacks anything — it hands you a prioritised to-do list.

URLs are collapsed to unique *patterns* (host + normalised path + sorted parameter
names), so 600 archived variants of `listproducts.php?cat=...` become one entry
with one clean sample URL. The full per-bucket URL lists are still written to
`candidates/<bucket>_all.txt`.
"""
from __future__ import annotations
import os
import re
from urllib.parse import urlparse, parse_qs

# param-name -> bug class hints
BUCKETS = {
    "ssrf":  ["url", "uri", "path", "dest", "redirect", "redirect_uri", "return",
              "return_url", "next", "continue", "data", "reference", "site", "html",
              "feed", "host", "port", "to", "out", "view", "dir", "show", "callback",
              "page", "img", "image", "source", "domain", "proxy", "fetch", "load"],
    "lfi":   ["file", "document", "folder", "root", "path", "pg", "style", "template",
              "php_path", "doc", "include", "inc", "locate", "show", "download", "read"],
    "idor":  ["id", "user", "user_id", "uid", "account", "number", "order", "no", "doc",
              "key", "email", "group", "profile", "edit", "report", "cart", "invoice",
              "org", "tenant", "customer", "pid", "item"],
    "redirect": ["redirect", "url", "redirect_uri", "return", "returnurl", "return_url",
                 "next", "target", "rurl", "dest", "destination", "redir", "out", "go",
                 "continue", "forward", "callback", "login_url", "logout", "r", "u",
                 "link", "goto", "returnto", "return_to", "redirect_url"],
    "sqli":  ["id", "select", "report", "search", "category", "cat", "order", "sort",
              "where", "query", "filter", "q", "name", "user", "num", "offset"],
    "xss":   ["q", "s", "search", "query", "keyword", "term", "lang", "name", "message",
              "comment", "redirect", "url", "return", "callback", "ref", "email", "title",
              "searchfor", "text", "msg", "keywords"],
    "ssti":  ["name", "template", "preview", "id", "page", "message", "content", "subject"],
}

# matched against PATH tokens only (not the query string, not payloads)
UPLOAD_HINTS = {"upload", "uploads", "uploader", "import", "attachment", "attachments",
                "avatar", "avatars", "media", "files", "fileupload"}
ADMIN_HINTS = {"admin", "administrator", "manage", "management", "dashboard", "console",
               "internal", "staff", "backend", "cpanel", "portal", "debug", "actuator",
               "swagger", "api-docs", "phpmyadmin", "wp-admin", "adminer"}

STATIC_EXT = {".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
              ".woff2", ".ttf", ".eot", ".map", ".mp4", ".mp3", ".webp", ".pdf", ".zip",
              ".swf", ".bmp", ".tif", ".tiff"}

# signs that a URL carries an old payload rather than real app structure
JUNK = re.compile(r"[<>\"'`(){}\\]|%3c|%3e|%22|%27|%28|%29|%7b|%7d|%5c|\.\./|%2e%2e"
                  r"|union[+ %20]+select|javascript:|alert\(|onerror", re.I)

_ID_SEG = re.compile(r"^(\d+|[0-9a-f]{16,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_SPLIT = re.compile(r"[._\-]")

# "params" = every unique parameterised endpoint, whatever its param names are.
# Hint buckets are a head start; params.txt is the full attack-surface list.
ALL_BUCKETS = ["params"] + list(BUCKETS) + ["upload", "admin", "graphql"]


def _norm_path(path: str) -> str:
    segs = [("{id}" if _ID_SEG.match(s) else s) for s in path.split("/")]
    return "/".join(segs) or "/"


def _tokens(path: str) -> set:
    toks = set()
    for seg in path.split("/"):
        if not seg:
            continue
        toks.add(seg)
        toks.update(t for t in _SPLIT.split(seg) if t)
    return toks


def _analyze(eng) -> dict:
    """bucket -> {pattern_key: [urls]} for clean patterns, plus '_all' raw lists."""
    urls = set(eng.store.values("url")) | set(eng.store.values("live"))
    urls |= {p for p in eng.store.values("param") if "?" in p}
    groups = {b: {} for b in ALL_BUCKETS}
    raw = {b: set() for b in ALL_BUCKETS}
    for u in urls:
        try:
            p = urlparse(u)
            params = [k.lower() for k in parse_qs(p.query, keep_blank_values=True)]
        except ValueError:
            continue
        if not p.netloc:
            continue
        path = (p.path or "/").lower()
        if os.path.splitext(path)[1] in STATIC_EXT:
            continue
        hits = [b for b, hints in BUCKETS.items() if any(x in hints for x in params)]
        if params:
            hits.append("params")
        path_junk = bool(JUNK.search(p.path or ""))
        if not path_junk:
            toks = _tokens(path)
            if toks & UPLOAD_HINTS:
                hits.append("upload")
            if toks & ADMIN_HINTS:
                hits.append("admin")
            if "graphql" in toks:
                hits.append("graphql")
        if not hits:
            continue
        key = (p.netloc.lower(), _norm_path(path), tuple(sorted(set(params))))
        for b in hits:
            raw[b].add(u)
            if not path_junk:           # payload-in-path URLs are not real endpoints
                groups[b].setdefault(key, []).append(u)
    return {"groups": groups, "raw": raw}


def _sample(urls: list) -> str:
    clean = [u for u in urls if not JUNK.search(u)]
    return min(clean or urls, key=lambda u: (len(u), u))


def candidates(eng) -> dict:
    """bucket -> one representative URL per unique endpoint+params pattern."""
    groups = _analyze(eng)["groups"]
    out = {b: sorted(_sample(v) for v in g.values()) for b, g in groups.items()}
    return {k: v for k, v in out.items() if v}


def write_candidates(eng) -> dict:
    a = _analyze(eng)
    cdir = eng.dir / "candidates"
    cdir.mkdir(exist_ok=True)
    for old in cdir.glob("*.txt"):          # don't leave stale lists from older runs
        old.unlink()
    counts = {}
    for b in ALL_BUCKETS:
        g = a["groups"][b]
        if g:
            lines = []
            for key, urls in sorted(g.items()):
                lines.append(f"{_sample(urls)}\t# {len(urls)} url(s)")
            (cdir / f"{b}.txt").write_text("\n".join(lines) + "\n")
            counts[b] = len(g)
        if a["raw"][b]:
            (cdir / f"{b}_all.txt").write_text("\n".join(sorted(a["raw"][b])) + "\n")
    return counts
