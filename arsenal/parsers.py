"""Parse tool output files into (kind, value, data) tuples. Tolerant of partial output."""
from __future__ import annotations
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlparse

from .candidates import JUNK, STATIC_EXT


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
    """httpx v1.13.0 `-json -sc -title -location`: one object per address that
    answered. A live host is an origin — scheme, host, port — whatever path
    answered (`at` says which).
    A redirect is not a host. It is one row of kind `redirect` with the address it
    points at, made absolute, and the active stage decides whether to go there
    (pipeline._follow_redirects). Until 13 Dec `-fr` had httpx follow every redirect
    itself, silently: to the https of a site already probed on http — two live hosts
    for one — and to hosts the scope did not cover (shapes from httpx on a local
    server that redirects to itself and to a second one)."""
    for obj in _json_lines(path):
        url = _strip_default_port(obj.get("url") or "")
        if not url:
            continue
        status = obj.get("status_code")
        if isinstance(status, int) and 300 <= status < 400 and obj.get("location"):
            yield ("redirect", url, {"status": status,
                                     "location": urljoin(url.rstrip("/") + "/", obj["location"])})
            continue
        p = urlparse(url)
        yield ("live", f"{p.scheme}://{p.netloc}", {
            "status": status, "title": obj.get("title"),
            "tech": obj.get("tech") or obj.get("technologies") or [],
            "webserver": obj.get("webserver"), "cdn": obj.get("cdn_name") or obj.get("cdn"),
            "favicon": obj.get("favicon"), "host": obj.get("host"),
            "at": None if (p.path or "/") == "/" and not p.query else url,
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


# A string in a JavaScript file that names an endpoint of the app: root-relative,
# two or more segments, plain path characters. In the Juice Shop bundles 109 strings
# start with a slash: all 42 API paths have two segments or more (/api/Users,
# /rest/user/login), as do 7 nested front-end routes, while the rest are
# single-segment routes (/login, /about) and junk (/10, "/.", "//ipinfo.io").
_JS_PATH = re.compile(r"/[A-Za-z0-9_.~-]+(?:/[A-Za-z0-9_.~-]+)+/?")
_JS_QUERY = re.compile(r"[A-Za-z0-9_.~=&%+-]*")
_JS_EXPR = re.compile(r"\$\{[^}]*\}")


def _js_endpoint(value: str) -> str | None:
    """"/api/Users" → /api/Users; "`${this.hostServer}/rest/products/search?q=${t}`"
    → /rest/products/search?q=; None for anything that is not a clean path.
    The value comes as written, quotes included. An expression is dropped: a
    leading one is the app's base URL (empty unless the API sits on another host),
    and one inside the path leaves a gap ("/rest/basket/${id}/checkout") that the
    path rule then refuses, while the parameter of `?q=${t}` is kept."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'`":
        value = value[1:-1]
    value = _JS_EXPR.sub("", value)
    path, sep, query = value.partition("?")
    # the last check refuses "." and ".." as segments (the empties are the slashes)
    if (not _JS_PATH.fullmatch(path)
            or any(s.strip(".") == "" for s in path.split("/") if s)
            or (sep and not _JS_QUERY.fullmatch(query))):
        return None
    return f"{path}?{query}" if query else path


def _script_lines(path: Path):
    """(origin url, line) for every line of a jsluice pass over local files.
    The command (tools.yaml) prints `@@ <url>` before each file's output: on a
    local file jsluice itself names nothing — it names a file only when it fetched
    the URL itself, which used to mean downloading every file once per pass."""
    origin = None
    for line in _lines(path):
        if line.startswith("@@ "):
            origin = line[3:]
        elif origin:
            yield origin, line


def _origin_root(url: str) -> str | None:
    """scheme://host:port of a script's URL, or None when it is not a web URL."""
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme in ("http", "https") and p.netloc else None


def _script_json(path: Path):
    """(origin url, its root, the decoded line) for every JSON line a jsluice pass
    wrote under a web origin."""
    for origin, line in _script_lines(path):
        root = _origin_root(origin)
        try:
            obj = json.loads(line)
        except ValueError:
            continue            # a line cut short by a multi-line template literal
        if root:
            yield origin, root, obj


def jsluice_strings(path: Path):
    """jsluice query for string and template literals: one JSON-encoded value per
    line — `"/api/Users"`, "`/rest/admin`" (a template keeps its backticks) — with
    `&` and the like written the way JSON writes them, so each line is decoded
    here. `jsluice urls` reports only what looks like a URL — a host, an
    extension, a parameter — and a single-page app names its API with bare paths
    instead: 4 results from a 1.2 MB bundle holding 42."""
    seen = set()
    for origin, root, value in _script_json(path):
        if not isinstance(value, str):
            continue
        endpoint = _js_endpoint(value)
        if not endpoint or os.path.splitext(endpoint)[1].lower() in STATIC_EXT:
            continue
        url = f"{root}{endpoint}"
        if url not in seen:
            seen.add(url)
            yield ("url", url, {"from": "js", "file": origin})


_HTTP_METHODS = frozenset(("get", "post", "put", "patch", "delete", "head", "options"))
_JS_LITERAL = re.compile(r"`[^`]*`|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'")


def _js_literals(arg: str) -> list[str]:
    """The string and template literals of a call's first argument, in order:
    `this.host + "/api/Users/" + id` becomes ['"/api/Users/"'].
    A string passed on its own comes without its quotes — `fetch("/api/x")` gives
    `/api/x` — so a bare root-relative argument is the literal itself."""
    literals = [m.group(0) for m in _JS_LITERAL.finditer(arg)]
    if arg.startswith("/") and not literals:
        literals.append(arg)
    return literals


def jsluice_methods(path: Path):
    """jsluice query for the call that carries a path: one JSON object per call
    with the callee (`fn`: "this.http.post", "fetch") and its whole first argument
    (`arg`: the source as written). A single-page app names its API as
    `this.http.get(this.hostServer + "/rest/user/login")`, so the path is taken
    from the literals inside the argument — the first one that is a path.
    Only HTTP verbs count: `.get` is also localStorage, a header bag, a store.
    One row per URL, with every method it was called with."""
    found = {}
    for origin, root, obj in _script_json(path):
        if not isinstance(obj, dict):
            continue
        method = str(obj.get("fn") or "").rsplit(".", 1)[-1].lower()
        if method == "fetch":           # fetch(path, {method: "POST"}); without the object, a GET
            method = str(obj.get("verb") or "get").lower()
        if method not in _HTTP_METHODS:
            continue
        endpoint = next((e for e in map(_js_endpoint, _js_literals(str(obj.get("arg") or ""))) if e), None)
        if not endpoint or os.path.splitext(endpoint)[1].lower() in STATIC_EXT:
            continue
        entry = found.setdefault(f"{root}{endpoint}", {"methods": set(), "file": origin})
        entry["methods"].add(method.upper())
    for url, entry in found.items():
        yield ("endpoint", url, {"methods": sorted(entry["methods"]), "file": entry["file"]})


def jsluice_secrets(path: Path):
    """jsluice secrets: one JSON object per secret in a script — kind, severity,
    context, and `data`, which holds the secret itself (shape from the tool's own
    output on a file holding fake keys). As with trufflehog, the store and the
    report get what was found and in which script, never the value: the script
    itself stays on disk in recon/js/ for whoever tests it."""
    seen = set()
    for origin, root, obj in _script_json(path):
        kind = obj.get("kind") if isinstance(obj, dict) else None
        if not kind or (kind, origin) in seen:
            continue
        seen.add((kind, origin))
        yield ("secret", f"{kind} in {origin}",
               {"detector": kind, "file": origin, "source_type": "javascript",
                "severity": (obj.get("severity") or "").lower() or None})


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
    # `arjun -oJ` writes {url: {"method": "GET|POST|JSON", "params": [...], "headers": {...}}},
    # one entry per URL: its own parameters first, then the ones arjun found. arjun
    # also runs on URLs that carry parameters already ("/rest/user/change-password?
    # current="), where "url?param" would turn a found name into the value of an
    # existing one (current=new instead of current=&new=).
    for url, found in (data.items() if isinstance(data, dict) else []):
        params = found.get("params") if isinstance(found, dict) else None
        names = list(parse_qs(urlparse(url).query, keep_blank_values=True))
        names += [p for p in (params if isinstance(params, list) else []) if p not in names]
        if names:
            yield ("param", f"{url.split('?', 1)[0]}?" + "&".join(f"{n}=" for n in names),
                   {"url": url, "params": params or [], "method": found.get("method")})


_NUCLEI_VULN = frozenset(("critical", "high", "medium", "low"))


# What a finding extracts is as often a secret as a fact: on 13 Dec a credential
# disclosure on a production target put an API key into a store and a report, where
# trufflehog's and jsluice's never went. As with those, the store and the report get
# what the value is called and where it is; the value itself stays in recon/nuclei.out
# for whoever tests it.
_REDACTED = "<value not stored>"
_SECRET_SHAPED = (
    re.compile(r"^(?:sk|rk|pk)[-_]|^AKIA|^ASIA|^gh[pousr]_|^github_pat_|^xox[baprs]-|^AIza"
               r"|^ya29\.|^eyJ|^hf_|^SG\.|^key-"),                      # by how a key starts
    re.compile(r"^[A-Za-z0-9+/_\-.=]{20,}$"),                            # one unbroken run
    re.compile(r"^(?:[A-Za-z0-9]{3,}[-_.]){3,}[A-Za-z0-9]{3,}$"),        # blocks: XXXXX-XXXXX-…
    re.compile(r"^(?=[A-Za-z0-9+/=_\-.]*\d)(?=[A-Za-z0-9+/=_\-.]*[A-Za-z])[A-Za-z0-9+/=_\-.]{16,}$"),
)
_CREDENTIAL_NAME = re.compile(
    r"key|token|secret|passw|pwd|auth|cred|sign|sess|cookie|bearer|api|cert|private", re.I)


def _secret_shaped(value: str) -> bool:
    value = value.strip().strip("\"'")
    return any(p.search(value) for p in _SECRET_SHAPED)


def _redacted(item) -> str:
    """"API_key="<the key>" → "API_key=<value not stored>"; a bare value that is shaped
    like a key → "<value not stored>". A bare name — a cookie, a bucket, a service —
    is a fact and stays."""
    item = str(item)
    name, sep, value = item.partition("=")
    if sep and re.fullmatch(r"[\w.\-]+", name.strip()):
        if _CREDENTIAL_NAME.search(name) or _secret_shaped(value):
            return f"{name.strip()}={_REDACTED}"
        return item
    return _REDACTED if _secret_shaped(item) else item


def redact_extracted(eng) -> int:
    """Take out of what is stored what a nuclei finding extracted: rows an earlier
    version of arsenal filed hold the values as they came (13 Dec). Returns how many
    rows changed; a second call finds nothing to do."""
    def decide(value, data):
        done = [_redacted(x) for x in (data.get("extracted") or [])]
        return None if done == data.get("extracted") else {**data, "extracted": done}

    return sum(eng.store.edit(kind, "nuclei", decide) for kind in ("vuln", "info", "tech"))


def _nuclei_host(obj) -> str:
    """Where a finding is, as nuclei says: the origin of the URL it matched. `host`
    alone can be "172.24.77.67" for an application that lives on :3000."""
    p = urlparse(str(obj.get("matched-at") or ""))
    if p.scheme in ("http", "https") and p.netloc:
        return f"{p.scheme}://{p.netloc}"
    return obj.get("host") or obj.get("matched-at") or ""


def nuclei(path: Path):
    """nuclei -jsonl: one JSON object per match. Where it goes (v3.11.1, the quick
    template set against Juice Shop):
      vuln  severity low to critical — something to verify;
      tech  an `info` from a technology template (tag `tech`): the product is recon,
            not a vulnerability, and its name is in `matcher-name` ("google-font-api")
            because the templates themselves are generic ("Wappalyzer Technology
            Detection");
      info  every other `info` — missing headers, exposed files, pages — one row per
            matcher, so that eight missing headers are eight rows. Until v1.5 these
            were thrown away.
    The value is keyed on the finding name and the host, not on `matched-at`: that
    can carry a random probe path (the IIS short-name template matches on
    /<random>*~1*/a.aspx), and the store de-duplicates on the value, so re-runs
    would pile up look-alike rows. The exact URL matched is kept in the metadata."""
    found, order = {}, []
    for obj in _json_lines(path):
        info = obj.get("info") or {}
        name = info.get("name") or obj.get("template-id") or "?"
        host = _nuclei_host(obj)
        severity = (info.get("severity") or "unknown").lower()
        template = str(obj.get("template") or "")
        matcher = obj.get("matcher-name")
        tags = info.get("tags") or []
        tags = [t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags)]
        if severity in _NUCLEI_VULN:
            kind, label = "vuln", name
        elif "tech" in tags:
            kind, label = "tech", matcher or name
        else:
            kind, label = "info", f"{name} ({matcher})" if matcher else name
        extracted = obj.get("extracted-results")
        classification = info.get("classification") or {}
        data = {
            "severity": severity, "template": obj.get("template-id"),
            "class": template.split("/")[1] if template.startswith("http/") and "/" in template else None,
            "matched": obj.get("matched-at"), "tags": info.get("tags"),
            "matcher": [matcher] if matcher else [],
            "extracted": [_redacted(x) for x in extracted] if isinstance(extracted, list) else [],
            "cve": [str(c) for c in (classification.get("cve-id") or [])[:5]],
            "reference": [str(r) for r in (info.get("reference") or [])[:3]],
        }
        value = f"{label} @ {host}"
        if value in found:              # the same finding, matched again: keep every detail
            for key in ("matcher", "extracted"):
                found[value][key] = sorted(set(found[value][key]) | set(data[key]))
            continue
        found[value] = data
        order.append((kind, value))
    for kind, value in order:
        yield (kind, value, found[value])


def dnsreaper(path: Path):
    """dnsReaper 2.0.3 `--out-format json`: a JSON array of the takeovers found,
    written one finding per line as they arrive; the file stays empty when there
    are none. Shape from a real finding (an address under github.io that was never
    claimed: signature github_pages, confidence CONFIRMED). Read line by line, so
    a run that was killed keeps the findings it had already written."""
    for line in _lines(path):
        line = line.strip().lstrip("[,").rstrip("]")
        if not line.startswith("{"):
            continue
        try:
            f = json.loads(line)
        except ValueError:
            continue
        if not isinstance(f, dict) or not f.get("domain"):
            continue
        yield ("takeover", str(f["domain"]).strip().lower(), {
            "service": f.get("signature"), "confidence": (f.get("confidence") or "").lower(),
            "info": (f.get("info") or "").strip(), "cname": f.get("cname_records") or [],
            "ns": f.get("ns_records") or [], "a": f.get("a_records") or [],
            "more_info": f.get("more_info_url") or None,
        })


def theharvester(path: Path):
    """theHarvester 4.11.1 `-f <prefix>`: <prefix>.json, one object with the command
    line and a list of strings per kind of result — ips, emails, hosts, vhosts,
    interesting_urls, trello_urls, … — and only the lists that hold something
    (keys from its own __main__.py; shape from a real run on
    testasp.vulnweb.com, which found one address). An address a public source
    attributes to the target is no licence to scan it: ingest() keeps it only when
    the scope covers it, as with any other bare IP. People are left out: they are
    not part of the attack surface."""
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    for key in ("hosts", "vhosts"):                      # "host", or "host:ip"
        for host in data.get(key) or []:
            yield ("subdomain", str(host).split("/")[0].split(":")[0].strip().lower(), {})
    for ip in data.get("ips") or []:
        yield ("ip", str(ip).strip(), {})
    for key in ("interesting_urls", "trello_urls"):
        for url in data.get(key) or []:
            yield ("url", str(url).strip(), {})
    for mail in data.get("emails") or []:
        yield ("email", str(mail).strip().lower(), {})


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
            # When no fingerprint matches, nmap names the port after its registered
            # service (method="table"): "www" for 80, "ppp" for 3000. That is the
            # port number translated, not a detection — Juice Shop showed as "ppp".
            method = svc.get("method") if svc is not None else None
            detected = svc is not None and method != "table"
            yield ("service", f"{ip}:{port.get('portid')}", {
                "ip": ip, "host": names[0] if names else None,
                "port": port.get("portid"), "proto": port.get("protocol"),
                "service": svc.get("name") if detected else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "method": method,
            })


# What a content-discovery "hit" must be to be worth an asset. A wordlist produces a
# lot that is not an endpoint: on testasp.vulnweb.com feroxbuster recorded 3,295
# responses of which 2,983 were 404 pages (they echo the requested path, so each looks
# unique) and 35 were malformed-request 400s; ffuf's 62 hits were half query-string
# wordlist entries landing on the broken front page (500). Kept: success, redirect,
# 401 and 403 (exists, but login required or listing denied). Dropped: every other
# status, paths that are payloads rather than names (traversal strings that the server
# rejects with 403), and a success with an empty body: on Juice Shop, a single-page app
# that answers every unknown path with its index page, ffuf reported 33 such hits
# spread over the whole run — answers cut off under 40 parallel connections, each of
# the paths answering like any other when asked by hand. (A 401 or 403 that lost its
# body is still true: the status says the path exists.) The query string is dropped
# too: a fuzzer tests paths.
_FUZZ_KEEP_STATUS = frozenset(range(200, 400)) | {401, 403}


def _fuzz_hit(status, url: str, length=None):
    """The URL to store for a ffuf/feroxbuster hit, or None when it is noise.
    Returns the path without its query string or fragment."""
    if status not in _FUZZ_KEEP_STATUS:
        return None
    if 200 <= status < 300 and length == 0:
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
        url = _fuzz_hit(r.get("status"), r.get("url") or "", r.get("length"))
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
        url = _fuzz_hit(obj.get("status"), obj.get("url") or "", obj.get("content_length"))
        if url and url not in seen:
            seen.add(url)
            yield ("url", url, {"status": obj.get("status"), "length": obj.get("content_length"),
                                "words": obj.get("word_count"), "lines": obj.get("line_count")})


def fuzzer_front_status(tool: str, path: Path):
    """The status a fuzzer's own client was answered on the front page, from the
    one-request run of its refusal_check (tools.yaml; pipeline._refused); None when
    its output says nothing of it. Shapes from real output of ffuf 2.1.0-dev and
    feroxbuster 2.14.0 on a throwaway server."""
    if tool == "ffuf":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8", errors="ignore") or "{}")
        except (OSError, json.JSONDecodeError):
            return None
        results = (data.get("results") if isinstance(data, dict) else None) or []
        return results[0].get("status") if results else None
    for obj in _json_lines(path):      # feroxbuster asks for the root first and reports it
        if obj.get("type") == "response" and (urlparse(obj.get("url") or "").path or "/") == "/":
            return obj.get("status")
    return None


# Map an aggregates-group to its parser. Several tools share a parser-by-format.
PARSERS = {
    "asnmap": asnmap, "subfinder": subs, "amass": subs, "alterx": subs,
    "theHarvester": theharvester, "dnsreaper": dnsreaper,
    "puredns": resolved, "dnsx": dnsx, "naabu": naabu, "httpx": httpx,
    "gau": urls, "waymore": urls, "urlfinder": urls, "katana": urls,
    "jsluice": jsluice, "jsluice-strings": jsluice_strings, "xnLinkFinder": xnlink,
    "jsluice-methods": jsluice_methods, "jsluice-secrets": jsluice_secrets,
    "trufflehog": trufflehog,
    "arjun": arjun, "nuclei": nuclei, "dalfox": dalfox, "wafw00f": wafw00f,
    "tlsx": tlsx, "ffuf": ffuf, "feroxbuster": feroxbuster, "nmap": nmap,
}


def parse(tool: str, path: Path):
    fn = PARSERS.get(tool)
    if not fn:
        return []
    return list(fn(Path(path)))
