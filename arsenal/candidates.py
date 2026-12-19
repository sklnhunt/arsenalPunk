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

# A query string on a static file is never processed server-side, and on a heavily
# scanned target such archive entries dominate the harvest (.txt/.html added after
# 201 of 210 remaining "patterns" on testasp.vulnweb.com were /t/fit.txt?… variants).
STATIC_EXT = {".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
              ".woff2", ".ttf", ".eot", ".map", ".mp4", ".mp3", ".webp", ".avif", ".pdf",
              ".zip", ".swf", ".bmp", ".tif", ".tiff", ".txt", ".html", ".htm"}

# Real-time transport handshakes (socket.io's polling fallback and its likes). Every
# poll is a new URL — a timestamp, a session id — and none of it is a parameter to
# test: a headless crawl of Juice Shop produced 14 of them, and they took two of the
# four places in params.txt.
TRANSPORT = re.compile(r"/(?:socket\.io|engine\.io|sockjs|signalr|hub)/", re.I)

# signs that a URL carries an old payload rather than real app structure
JUNK = re.compile(r"[<>\"'`(){}\\]|%3c|%3e|%3f|%22|%27|%28|%29|%7b|%7d|%5c|%00"
                  r"|\.\./|\.\.%2f|%2e%2e|\.%2e|%2e\."     # every spelling of ../
                  r"|union(?:[+ %20]+all)?[+ %20]+select|javascript:|alert\(|onerror", re.I)

# Structural junk: archive entries that were never a real URL of the app. On a
# well-scanned target these are most of the harvest — e.g. 643 of 974 parameterised
# URLs on testasp.vulnweb.com were `/t/fit.txt?\x00.com/chart?cht=qr&...` left behind
# by earlier scanners. Two tells that no real URL has:
#   - a raw control character (NUL etc.) anywhere in the URL
#   - a parameter name holding a path separator or `?`, or starting with a dot
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
BAD_PARAM = re.compile(r"[/\\?#]")


def _bad_param(name: str) -> bool:
    """`?q=a&hl=en` → fine. `?.com/search?hl=en` → the 'name' is `.com/search?hl`.
    A dot is allowed inside a name (user.name, filter[name].x), just not leading.
    `name` is already percent-decoded, so this also catches an encoded NUL (%00)."""
    return (bool(CONTROL.search(name)) or name.startswith(".")
            or bool(BAD_PARAM.search(name)))


def _norm_netloc(scheme: str, netloc: str) -> str:
    """host:80 over http and host:443 over https are the same host as the bare name."""
    netloc = netloc.lower()
    if scheme == "http" and netloc.endswith(":80"):
        return netloc[:-3]
    if scheme == "https" and netloc.endswith(":443"):
        return netloc[:-4]
    return netloc


# a whole value shaped like a relative path on disk: "html/about.html", "../../etc/passwd"
_PATH_SHAPED = re.compile(r"^(?:\.\./)*[\w.\-~]+(?:/[\w.\-~]+)+$")


def _looks_like_file_path(value: str) -> bool:
    """`item=html/about.html`, `tpl=../../etc/passwd`: a value that is entirely a path
    on the server's disk suggests inclusion, whatever the parameter is called. The
    name hints alone missed Templatize.asp?item=html/about.html on testasp.vulnweb.com,
    which is the strongest lead on that site. The whole value must be a path: a URL,
    a same-site URL path (RetURL=/showforum.asp) or an old SQLi payload that happens
    to contain "../" somewhere inside it do not count."""
    return bool(_PATH_SHAPED.fullmatch(value.strip()))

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


# A path that is safe to start a crawler from: plain ASCII name characters only ...
_CLEAN_PATH = re.compile(r"^[A-Za-z0-9_./~-]*$")
# ... and no file extension buried inside a segment. Archive junk on a scanned target
# looks like "/t/fit.txt5-Excellent5-Excellent", "/Login.asp[/url]" or "/%E2%80%99";
# fed to katana as seeds, 300 of them produced 264 junk links (testasp.vulnweb.com).
_EMBEDDED_EXT = (".txt", ".js", ".html", ".htm", ".asp", ".aspx", ".php", ".css", ".gif",
                 ".jpg", ".jpeg", ".png")
# The path of an endpoint, more loosely than for a crawler: percent-encoding is allowed.
_ENDPOINT_PATH = re.compile(r"^[A-Za-z0-9_.~/%-]*$")


def _embedded_extension(path: str) -> bool:
    """A file extension buried inside a segment: "/t/fit.txt5-Excellent",
    "/Login.asp[/url]" — the shape of archive junk on a scanned target."""
    return any(ext in seg and not seg.endswith(ext)
               for seg in path.split("/") for ext in _EMBEDDED_EXT)


def plausible_endpoint_path(path: str) -> bool:
    """A path a crawler and a request can be pointed at: plain ASCII name
    characters, and no file extension buried inside a segment."""
    return bool(_CLEAN_PATH.fullmatch(path)) and not _embedded_extension(path)


def wrong_scheme(url: str) -> bool:
    """`https://host:80/…` and `http://host:443/…`: a port that does not match the
    scheme. Archives hold such addresses, and no server answers them as written. On
    13 Dec three of them in a row ended a crawl as "no longer accepts connections"."""
    try:
        p = urlparse(url)
    except ValueError:
        return True
    return (p.scheme, p.port) in {("https", 80), ("http", 443)}


def crawl_seeds(eng, live: list[str]) -> list[str]:
    """Clean in-scope endpoints already in the store, for the crawler to start from
    besides the front page. On testasp.vulnweb.com the root answers 500, so a crawl
    seeded with the host alone found a single URL while seven real endpoints were
    already known. Parameterless, non-static, junk-free, plausible, capped."""
    origins = {f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in live}
    seeds, seen = [], set()
    for u in sorted(eng.store.values("url")):
        p = urlparse(u)
        if p.query or JUNK.search(u) or CONTROL.search(u) or TRANSPORT.search(p.path):
            continue
        if os.path.splitext(p.path)[1] in STATIC_EXT or not plausible_endpoint_path(p.path):
            continue
        if f"{p.scheme}://{p.netloc}" in origins and u not in seen:
            seen.add(u)
            seeds.append(u)
    return seeds[:300]


def _plain_host(url: str) -> str:
    """Drop the default port from the sample: archives hold `host:80` and `host` for
    the same page, and a tester should not be shown two spellings of one endpoint.
    Anything else is returned exactly as written."""
    p = urlparse(url)
    host = p.netloc
    if p.scheme == "http" and host.endswith(":80"):
        host = host[:-3]
    elif p.scheme == "https" and host.endswith(":443"):
        host = host[:-4]
    if host == p.netloc:
        return url
    rest = url.split("://", 1)[1][len(p.netloc):]      # path, query and fragment as written
    return f"{p.scheme}://{host}{rest}"


def _analyze(eng) -> dict:
    """bucket -> {pattern_key: [urls]} for clean patterns, plus '_all' raw lists,
    plus the URLs that are endpoints of the application at all ("clean").
    Only what the scope allows today: this is where the lists that are *sent* come
    from — dalfox's targets, arjun's, the Burp feed — and a stored URL is checked
    when it enters the store, not afterwards."""
    urls = set(eng.store.values("url")) | set(eng.store.values("live"))
    urls |= {p for p in eng.store.values("param") if "?" in p}
    groups = {b: {} for b in ALL_BUCKETS}
    raw = {b: set() for b in ALL_BUCKETS}
    clean = set()
    for u in urls:
        try:
            p = urlparse(u)
            qs = parse_qs(p.query, keep_blank_values=True)
            params = [k.lower() for k in qs]
        except ValueError:
            continue
        if not p.netloc or CONTROL.search(u) or any(_bad_param(k) for k in params):
            continue        # never a real URL of this app: kept out of every list
        if not eng.scope.allows(u):
            continue        # stored while the scope covered it, or by a wider one: not this engagement's
        if wrong_scheme(u):
            continue        # never answered as written: nothing to test, nothing to send
        if TRANSPORT.search(p.path):
            continue        # a fresh URL per poll, nothing in it to test
        path = (p.path or "/").lower()
        if os.path.splitext(path)[1] in STATIC_EXT:
            continue
        # an endpoint of the application at all: no junk anywhere, and a path made of
        # name characters (percent-encoding allowed) with no extension buried in a segment
        if not JUNK.search(u) and _ENDPOINT_PATH.fullmatch(p.path or "/") and not _embedded_extension(p.path or ""):
            clean.add(u)
        path_junk = bool(JUNK.search(p.path or ""))
        hits = [b for b, hints in BUCKETS.items() if any(x in hints for x in params)]
        if "lfi" not in hits and any(_looks_like_file_path(v) for vals in qs.values() for v in vals):
            hits.append("lfi")
        if params:
            hits.append("params")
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
        key = (_norm_netloc(p.scheme, p.netloc), _norm_path(path), tuple(sorted(set(params))))
        for b in hits:
            raw[b].add(u)
            if not path_junk:           # payload-in-path URLs are not real endpoints
                groups[b].setdefault(key, []).append(u)
    return {"groups": groups, "raw": raw, "clean": clean}


def clean_urls(eng) -> set[str]:
    """The URLs and live hosts of the store that are endpoints of the application:
    no archive junk, no payload in the path, no transport handshake, no static
    file. What `arsenal burp` is fed, so that Burp's site map fills with the
    application and not with what other people's scans left behind."""
    return _analyze(eng)["clean"]


def _sample(urls: list, key=None) -> str:
    """A clean URL if the pattern has one. If every archived variant carries a
    payload, the pattern is rebuilt with empty values instead, so a tester is
    never handed someone else's payload as the sample."""
    clean = [u for u in urls if not JUNK.search(u) and not CONTROL.search(u)]
    if clean or key is None:
        return _plain_host(min(clean or urls, key=lambda u: (len(u), u)))
    # rebuilt from a real URL of the pattern: the key is lower-cased, and paths and
    # parameter names are case-sensitive on many servers
    first = urlparse(urls[0])
    names = parse_qs(first.query, keep_blank_values=True)      # original case and order
    return f"{first.scheme or 'http'}://{first.netloc}{first.path}?" + "&".join(f"{k}=" for k in names)


def candidates(eng) -> dict:
    """bucket -> one representative URL per unique endpoint+params pattern."""
    groups = _analyze(eng)["groups"]
    out = {b: sorted(_sample(v, k) for k, v in g.items()) for b, g in groups.items()}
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
                lines.append(f"{_sample(urls, key)}\t# {len(urls)} url(s)")
            (cdir / f"{b}.txt").write_text("\n".join(lines) + "\n")
            counts[b] = len(g)
        if a["raw"][b]:
            (cdir / f"{b}_all.txt").write_text("\n".join(sorted(a["raw"][b])) + "\n")
    return counts
