"""Parse tool output files into (kind, value, data) tuples. Tolerant of partial output."""
from __future__ import annotations
import json
import re
from pathlib import Path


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


def httpx(path: Path):
    for obj in _json_lines(path):
        url = obj.get("url")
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
    for obj in _json_lines(path):
        u = obj.get("url")
        if u:
            yield ("url", u, {"from": "js"})


def xnlink(path: Path):
    for line in _lines(path):
        yield ("url", line, {"from": "js"})


def trufflehog(path: Path):
    """Yield secret locations — detector + source reference, never the raw
    value. Raw bytes stay in the tool's own output for manual review, so
    reports and the store stay safe to share with the client."""
    for obj in _json_lines(path):
        det = obj.get("DetectorName") or obj.get("detector_name")
        if not det:
            continue
        src = ((obj.get("SourceMetadata") or {}).get("data")) or {}
        git = src.get("Git") or {}
        where = git.get("repository") or src.get("SourceName") or "unknown source"
        loc = f" @ {git['path']}" if git.get("path") else ""
        yield ("secret", f"{det} in {where}{loc}", {"detector": det, "meta": src})


def arjun(path: Path):
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
    except json.JSONDecodeError:
        return
    for url, params in (data.items() if isinstance(data, dict) else []):
        for p in (params if isinstance(params, list) else []):
            yield ("param", f"{url}?{p}", {"url": url, "param": p})


def nuclei(path: Path):
    for obj in _json_lines(path):
        info = obj.get("info") or {}
        yield ("vuln", f"{info.get('name','?')} @ {obj.get('matched-at', obj.get('host',''))}", {
            "severity": info.get("severity"), "template": obj.get("template-id"),
            "matched": obj.get("matched-at"), "tags": info.get("tags"),
        })


def dalfox(path: Path):
    for obj in _json_lines(path):
        yield ("xss", obj.get("data") or obj.get("poc") or str(obj)[:120],
               {"type": obj.get("type"), "severity": obj.get("severity")})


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


# Map an aggregates-group to its parser. Several tools share a parser-by-format.
PARSERS = {
    "asnmap": asnmap, "subfinder": subs, "amass": subs, "alterx": subs,
    "puredns": resolved, "dnsx": dnsx, "naabu": naabu, "httpx": httpx,
    "gau": urls, "waymore": urls, "urlfinder": urls, "katana": urls,
    "jsluice": jsluice, "xnLinkFinder": xnlink, "trufflehog": trufflehog,
    "arjun": arjun, "nuclei": nuclei, "dalfox": dalfox, "wafw00f": wafw00f,
    "tlsx": tlsx,
}


def parse(tool: str, path: Path):
    fn = PARSERS.get(tool)
    if not fn:
        return []
    return list(fn(Path(path)))
