"""Parse tool output files into (kind, value, data) tuples. Tolerant of partial output."""
from __future__ import annotations
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from .candidates import JUNK


def _lines(path: Path):
    if not path.exists():
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield line


def _json_lines(path: Path):
    for line in _lines(path):
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def plain_hosts(path: Path):
    for line in _lines(path):
        yield ("subdomain", line.split()[0], {})


def asnmap(path: Path):
    for obj in _json_lines(path):
        for c in (obj.get("as_range") or []):
            yield ("cidr", c, {"asn": obj.get("as_number"), "org": obj.get("as_name")})


def subs(path: Path):
    for line in _lines(path):
        yield ("subdomain", line, {})


def dnsx(path: Path):
    for obj in _json_lines(path):
        host = obj.get("host")
        if host:
            yield ("resolved", host, {"a": obj.get("a"), "cname": obj.get("cname")})
            for ip in (obj.get("a") or []):
                yield ("ip", ip, {"host": host})


def naabu(path: Path):
    for obj in _json_lines(path):
        ip = obj.get("ip") or obj.get("host")
        port = obj.get("port")
        if isinstance(port, dict):          # some naabu versions emit {"Port": 80, ...}
            port = port.get("Port") or port.get("port")
        if ip and port:
            yield ("port", f"{obj.get('host') or ip}:{port}", {"ip": ip, "port": port})


def resolved(path: Path):
    """Plain list of names that resolved (puredns)."""
    for line in _lines(path):
        yield ("resolved", line.split()[0], {})


_DEFAULT_PORT = re.compile(r"^(http://[^/]+):80(?=/|$)|^(https://[^/]+):443(?=/|$)")


def _strip_default_port(url: str) -> str:
    """http://h:80 and http://h are the same host. arsenal probes both forms (bare
    host + host:port), so without this one host becomes two 'live' assets and every
    later stage does its work twice."""
    return _DEFAULT_PORT.sub(lambda m: m.group(1) or m.group(2), url, count=1)


def httpx(path: Path):
    for obj in _json_lines(path):
        url = _strip_default_port(obj.get("url") or "")
        if not url:
            continue
        yield ("live", url, {
            "status": obj.get("status_code"), "title": obj.get("title"),
            "tech": obj.get("tech") or obj.get("technologies") or [],
            "webserver": obj.get("webserver"), "cdn": obj.get("cdn_name") or obj.get("cdn"),
            "favicon": obj.get("favicon"), "host": obj.get("host"),
        })


def urls(path: Path):
    for line in _lines(path):
        if line.startswith("http"):
            yield ("url", line, {})


def jsluice(path: Path):
    """jsluice urls: one JSON object per URL found in a file (url, method, type, ...).
    `url` is absolute because the run resolves relative paths against the file they
    came from (tools.yaml: -R); a bare "/api/x" has no host and the scope guard
    would drop it."""
    for obj in _json_lines(path):
        u = obj.get("url")
        if u:
            yield ("url", u, {"from": "js", "method": obj.get("method"), "type": obj.get("type")})


def xnlink(path: Path):
    for line in _lines(path):
        yield ("url", line, {"from": "js"})


def trufflehog(path: Path):
    """Yield secret locations — detector + where it lives, never the raw value.
    Raw bytes stay in the tool's own output for manual review, so reports, the
    store and AI prompts stay safe to share with the client.

    trufflehog 3.x JSON (checked against 3.99.9): DetectorName, Verified, and
    SourceMetadata.Data.<Source>{...}, e.g. Data.Git{repository,file,line,commit}.
    The secret itself appears in Raw, RawV2 and SecretParts — none are read here.
    Progress/log lines also arrive as JSON and are skipped by the DetectorName check."""
    for obj in _json_lines(path):
        det = obj.get("DetectorName") or obj.get("detector_name")
        if not det:
            continue
        sources = (obj.get("SourceMetadata") or {}).get("Data") or {}
        kind, meta = next(iter(sources.items()), (None, {}))
        meta = meta if isinstance(meta, dict) else {}
        where = meta.get("repository") or obj.get("SourceName") or kind or "unknown source"
        loc = f" @ {meta['file']}" if meta.get("file") else ""
        yield ("secret", f"{det} in {where}{loc}", {
            "detector": det, "source_type": kind, "verified": obj.get("Verified"),
            **{k: meta[k] for k in ("file", "line", "commit") if meta.get(k)},
        })


def arjun(path: Path):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
    except json.JSONDecodeError:
        return
    # `arjun -oJ` writes {url: {"method": "GET|POST|JSON", "params": [...], "headers": {...}}}
    for url, found in (data.items() if isinstance(data, dict) else []):
        params = found.get("params") if isinstance(found, dict) else None
        for p in (params if isinstance(params, list) else []):
            yield ("param", f"{url}?{p}",
                   {"url": url, "param": p, "method": found.get("method")})


def nuclei(path: Path):
    """nuclei -j: one JSON object per finding. The value is keyed on the finding name
    and the host, not on `matched-at`: that can carry a random probe path (the IIS
    short-name template matches on /<random>*~1*/a.aspx), and the store de-duplicates
    on the value, so re-runs would pile up look-alike rows. The exact URL matched is
    kept in the metadata."""
    for obj in _json_lines(path):
        info = obj.get("info") or {}
        host = obj.get("host") or obj.get("matched-at", "")
        yield ("vuln", f"{info.get('name','?')} @ {host}", {
            "severity": info.get("severity"), "template": obj.get("template-id"),
            "matched": obj.get("matched-at"), "tags": info.get("tags"),
        })


def dalfox(path: Path):
    """dalfox v3.3 `scan -f jsonl`: one `meta` summary line per run, then one line per
    finding. Shape taken from a real run against a reflective test endpoint. The PoC
    URL is in `data`; type "V" means dalfox asserts the input is exploitable."""
    for obj in _json_lines(path):
        if "meta" in obj or not obj.get("data"):
            continue
        yield ("xss", obj["data"], {
            "type": obj.get("type"), "severity": (obj.get("severity") or "").lower(),
            "param": obj.get("param"), "method": obj.get("method"),
            "inject_type": obj.get("inject_type"), "cwe": obj.get("cwe"),
            "evidence": obj.get("evidence"), "message": obj.get("message_str"),
        })


def tlsx(path: Path):
    for obj in _json_lines(path):
        host = obj.get("host")
        if not host:
            continue
        yield ("tls", f"{host}:{obj.get('port', '443')}", {
            "version": obj.get("tls_version"), "cipher": obj.get("cipher"),
            "expired": obj.get("expired"), "self_signed": obj.get("self_signed"),
            "mismatched": obj.get("mismatched"), "san": obj.get("subject_an"),
        })


def wafw00f(path: Path):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="ignore") or "[]")
    except json.JSONDecodeError:
        return
    for item in (data if isinstance(data, list) else [data]):
        if item.get("detected"):
            yield ("waf", item.get("url", "?"), {"firewall": item.get("firewall")})


def nmap(path: Path):
    """nmap -oX: one <host> per scanned host, its open ports carrying <service> details."""
    if not path.exists():
        return
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return
    for host in root.iter("host"):
        ip = next((a.get("addr") for a in host.iter("address")
                   if a.get("addrtype") in ("ipv4", "ipv6")), None)
        names = [h.get("name") for h in host.iter("hostname") if h.get("name")]
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            yield ("service", f"{ip}:{port.get('portid')}", {
                "ip": ip, "host": names[0] if names else None,
                "port": port.get("portid"), "proto": port.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
            })


# What a content-discovery "hit" must be to be worth an asset. A wordlist produces a
# lot that is not an endpoint: on testasp.vulnweb.com feroxbuster recorded 3,295
# responses of which 2,983 were 404 pages (they echo the requested path, so each looks
# unique) and 35 were malformed-request 400s; ffuf's 62 hits were half query-string
# wordlist entries landing on the broken front page (500). Kept: success, redirect,
# 401 and 403 (exists, but login required or listing denied). Dropped: every other
# status, and paths that are payloads rather than names (traversal strings that the
# server rejects with 403). The query string is dropped too: a fuzzer tests paths.
_FUZZ_KEEP_STATUS = frozenset(range(200, 400)) | {401, 403}


def _fuzz_hit(status, url: str):
    """The URL to store for a ffuf/feroxbuster hit, or None when it is noise.
    Returns the path without its query string or fragment."""
    if status not in _FUZZ_KEEP_STATUS:
        return None
    p = urlparse(url)
    if not p.netloc or JUNK.search(p.path):
        return None
    return f"{p.scheme}://{p.netloc}{p.path}"


def ffuf(path: Path):
    """ffuf -of json: one object holding a `results` list, one entry per hit.
    Shape confirmed against real output (ffuf on the vulnasp engagement)."""
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
    except json.JSONDecodeError:
        return
    seen = set()
    for r in ((data.get("results") if isinstance(data, dict) else None) or []):
        url = _fuzz_hit(r.get("status"), r.get("url") or "")
        if url and url not in seen:      # one path, with and without a query string
            seen.add(url)
            yield ("url", url, {"status": r.get("status"), "length": r.get("length"),
                                "words": r.get("words"), "lines": r.get("lines")})


def feroxbuster(path: Path):
    """feroxbuster --json: one JSON object per line. Discoveries have type "response"
    and carry status, content_length, word_count, line_count and a `wildcard` flag.
    Shape confirmed against real output (feroxbuster on the vulnasp engagement)."""
    seen = set()
    for obj in _json_lines(path):
        if obj.get("type") != "response" or obj.get("wildcard"):
            continue
        url = _fuzz_hit(obj.get("status"), obj.get("url") or "")
        if url and url not in seen:
            seen.add(url)
            yield ("url", url, {"status": obj.get("status"), "length": obj.get("content_length"),
                                "words": obj.get("word_count"), "lines": obj.get("line_count")})


# Map an aggregates-group to its parser. Several tools share a parser-by-format.
PARSERS = {
    "asnmap": asnmap, "subfinder": subs, "amass": subs, "alterx": subs,
    "puredns": resolved, "dnsx": dnsx, "naabu": naabu, "httpx": httpx,
    "gau": urls, "waymore": urls, "urlfinder": urls, "katana": urls,
    "jsluice": jsluice, "xnLinkFinder": xnlink, "trufflehog": trufflehog,
    "arjun": arjun, "nuclei": nuclei, "dalfox": dalfox, "wafw00f": wafw00f,
    "tlsx": tlsx, "ffuf": ffuf, "feroxbuster": feroxbuster, "nmap": nmap,
}


def parse(tool: str, path: Path):
    fn = PARSERS.get(tool)
    if not fn:
        return []
    return list(fn(Path(path)))
