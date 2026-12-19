"""External intelligence: third-party sources that do not touch the target.

Shodan, Censys, Google dorks and GitHub code search are queried from the
engagement's scope (its domains, CIDRs and target addresses). Their answers are
leads, not scope grants: a hostname still goes through Scope.allows(), and a
service is stored only when the scope already covers its address. No request is
sent to the target from here.

Keys live in ~/.config/arsenal/keys.yaml (or ARSENAL_KEYS), never in the repo or
the engagement. Responses are cached under recon/surface/cache/ so a later run
does not spend the same API credits again.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__, config

SHODAN_API = "https://api.shodan.io"
CENSYS_API = "https://search.censys.io/api"
CENSYS_PLATFORM_API = "https://api.platform.censys.io/v3/global"
GITHUB_API = "https://api.github.com"
GOOGLE_API = "https://www.googleapis.com/customsearch/v1"

_USER_AGENT = f"arsenal/{__version__}"
_CACHE_SECONDS = 7 * 24 * 3600
_SEARCH_CACHE_SECONDS = 24 * 3600

_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")
_CPE23 = re.compile(r"^cpe:2\.3:[aho]:[^:]+:([^:]+):([^:]*):")

# Provider limits. Shodan allows one request a second on every API plan; Censys
# allows 25 a second per client IP (and 1 concurrent request on Free/Starter,
# 25 on Search/Core); GitHub code search allows 10 requests a minute. Tests set
# these to zero so the local API doubles do not have to wait.
_PROVIDER_INTERVAL = {
    "shodan": 1.0,
    "censys": 1 / 25,
    "dorks": 0.0,
    "github-code": 6.0,
}
_DEFAULT_QUERY_LIMIT = {"shodan": 10, "censys": 10, "google": 20, "github": 10}
# A conservative default for Censys, lowered when a tier is named. `limits:` in
# keys.yaml overrides both. Credits are the user's: a run never spends more than
# this many API queries per provider.
_CENSYS_TIER_QUERY_LIMIT = {"free": 5, "starter": 5, "search": 20, "core": 50}
_THROTTLE_LOCKS = {}
_LAST_CALL = {}


class SurfaceError(Exception):
    """An API request did not give an answer. The message never carries a URL,
    because an API key is part of some of them (Shodan, Google)."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _answer(req, timeout: int = 30):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        # str(e) contains the full URL, which may hold a key: keep only the status.
        raise SurfaceError(f"HTTP {e.code}: {e.reason}", e.code) from None
    except urllib.error.URLError as e:
        raise SurfaceError(f"request failed: {e.reason}") from None
    except ValueError:
        raise SurfaceError("request could not be made") from None
    except OSError as e:
        raise SurfaceError(f"request failed: {e}") from None
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise SurfaceError("response was not JSON") from None


def _get(url: str, params: dict | None = None, headers: dict | None = None,
         timeout: int = 30):
    query = urllib.parse.urlencode(params or {})
    full = f"{url}?{query}" if query else url
    req = urllib.request.Request(
        full, headers={"User-Agent": _USER_AGENT, **(headers or {})})
    return _answer(req, timeout)


def _post_json(url: str, body: dict, params: dict | None = None,
               headers: dict | None = None, timeout: int = 30):
    query = urllib.parse.urlencode(params or {})
    full = f"{url}?{query}" if query else url
    req = urllib.request.Request(
        full, data=json.dumps(body).encode("utf-8"), method="POST",
        headers={"User-Agent": _USER_AGENT, "Content-Type": "application/json",
                 **(headers or {})})
    return _answer(req, timeout)


def _throttle(tool: str):
    interval = _PROVIDER_INTERVAL.get(tool, 0.0)
    if interval <= 0:
        return
    lock = _THROTTLE_LOCKS.setdefault(tool, threading.Lock())
    with lock:
        now = time.monotonic()
        wait = interval - (now - _LAST_CALL.get(tool, 0.0))
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL[tool] = time.monotonic()


def _get_throttled(tool: str, url: str, params: dict | None = None,
                   headers: dict | None = None, timeout: int = 30):
    _throttle(tool)
    return _get(url, params, headers, timeout)


def _post_throttled(tool: str, url: str, body: dict, params: dict | None = None,
                    headers: dict | None = None, timeout: int = 30):
    _throttle(tool)
    return _post_json(url, body, params, headers, timeout)


def _query_limit(keys: dict, provider: str, tier: str | None = None) -> int:
    """The most API queries this run may spend on one provider. `limits:` in
    keys.yaml wins; otherwise Censys uses a conservative per-tier default and
    the others use the module default."""
    value = _DEFAULT_QUERY_LIMIT.get(provider, 10)
    limits = keys.get("limits") if isinstance(keys, dict) else None
    explicit = False
    if isinstance(limits, dict) and limits.get(provider) is not None:
        try:
            value = int(limits[provider])
            explicit = True
        except (TypeError, ValueError):
            pass
    if provider == "censys":
        cap = _CENSYS_TIER_QUERY_LIMIT.get(str(tier or "").lower())
        if cap is not None:
            value = min(value, cap) if explicit else cap
    return max(0, value)


def _cache_file(eng, provider: str, key: str):
    folder = eng.out("surface", "cache")
    folder.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return folder / f"{provider}_{digest}.json"


def _cached(eng, provider: str, key: str, ttl: int, fetch):
    path = _cache_file(eng, provider, key)
    now = time.time()
    if path.exists():
        try:
            blob = json.loads(path.read_text(encoding="utf-8"))
            if now - float(blob.get("at", 0)) < ttl:
                return blob["response"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
    response = fetch()
    try:
        path.write_text(json.dumps({
            "at": now, "provider": provider, "query": key, "response": response,
        }), encoding="utf-8")
    except OSError:
        pass                    # a cache is a convenience, not a requirement
    return response


def _keys(eng, warn, tool: str) -> dict:
    try:
        return config.load_keys()
    except Exception:           # noqa: BLE001 — never echo a YAML error: it can quote a value
        warn(tool, f"could not read {config.keys_path()} (expected a mapping of provider names "
                   f"to keys); no key was used")
        return {}


def _key_string(keys: dict, name: str) -> str | None:
    value = keys.get(name)
    if isinstance(value, dict):
        value = value.get("token") or value.get("api_key")
    return value.strip() if isinstance(value, str) and value.strip() else None


def _censys_creds(keys: dict) -> dict | None:
    value = keys.get("censys")
    if isinstance(value, str):
        token = value.strip()
        return {"mode": "platform", "token": token, "organization_id": None} if token else None
    if not isinstance(value, dict):
        return None
    token = str(value.get("personal_access_token") or value.get("token") or "").strip()
    if token:
        organization_id = str(value.get("organization_id") or value.get("org_id") or "").strip() or None
        tier = str(value.get("tier") or "").strip().lower() or None
        return {"mode": "platform", "token": token,
                "organization_id": organization_id, "tier": tier}
    api_id = str(value.get("api_id") or "").strip()
    api_secret = str(value.get("api_secret") or "").strip()
    if api_id and api_secret:
        return {"mode": "legacy", "api_id": api_id, "api_secret": api_secret}
    return None


def _google_creds(keys: dict) -> tuple[str, str] | None:
    value = keys.get("google")
    if not isinstance(value, dict):
        return None
    api_key = str(value.get("api_key") or "").strip()
    cx = str(value.get("cx") or "").strip()
    return (api_key, cx) if api_key and cx else None


def _domains(eng) -> list[str]:
    names = set()
    for pattern in getattr(eng.scope, "in_domains", []) or []:
        name = str(pattern).strip().lower()
        if name.startswith("*."):
            name = name[2:]
        if name and eng.scope.allows(name):
            names.add(name)
    return sorted(names)


def _cidrs(eng) -> list[str]:
    ins = (eng.scope_cfg.get("in_scope") or {})
    return sorted({str(c).strip() for c in (ins.get("cidrs") or []) if str(c).strip()})


def _target_ips(eng) -> list[str]:
    """Addresses the engagement itself is scoped to (scope.yaml `domain` and IP
    entries in in_scope.domains), as stored by Engagement.__init__."""
    return sorted(eng.store.values("ip", tool="scope"))


def _host(value) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if (not name or "/" in name or ":" in name or "*" in name
            or not _HOST.fullmatch(name)):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def _store_service(eng, ip, port, tool: str, data: dict, hostnames=()) -> bool:
    """A service on an address the scope already covers. The address is not
    registered from a third party's attribution: a domain-only engagement keeps
    the hostname and leaves the address for its own dnsx run."""
    if not isinstance(ip, str) or not ip or not eng.scope.allows(ip):
        return False
    try:
        number = int(port)
    except (TypeError, ValueError):
        return False
    if not 0 < number < 65536:
        return False
    value = f"{ip}:{number}"
    payload = {
        "ip": ip, "port": number,
        "service": data.get("service"),
        "product": data.get("product"),
        "version": data.get("version"),
        "cpe": data.get("cpe") or [],
        "transport": data.get("transport"),
        "hostnames": [h for h in hostnames if _host(h) and eng.scope.allows(_host(h))][:20],
        "source": tool,
    }
    eng.store.add("service", value, tool, payload)
    # Only TCP is put in the port list that the active stage probes and nmap reads.
    if str(payload["transport"] or "tcp").lower() == "tcp":
        eng.store.add("port", value, tool, {"ip": ip, "port": number, "source": tool})
    return True


def _cpe(value) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, None
    match = _CPE23.match(value)
    if match:
        return match.group(1) or None, match.group(2) or None
    parts = value.split(":")
    if value.startswith("cpe:/") and len(parts) >= 4:
        return parts[3] or None, (parts[4] if len(parts) > 4 and parts[4] else None)
    return None, None


def _shodan_record(eng, obj: dict, tool: str, seen_hosts=None,
                   seen_services=None) -> tuple[int, int, int]:
    """Ingest one /shodan/host/search match or one /shodan/host/{ip} result."""
    seen_hosts = seen_hosts if seen_hosts is not None else set()
    seen_services = seen_services if seen_services is not None else set()
    hosts = services = dropped = 0
    ip = obj.get("ip_str") or obj.get("ip")
    if isinstance(ip, int):
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            ip = None
    top_hostnames = [h for h in (obj.get("hostnames") or []) if isinstance(h, str)]
    entries = obj.get("data")
    if not isinstance(entries, list) or not entries:
        entries = [obj]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for name in top_hostnames + [h for h in (entry.get("hostnames") or [])
                                     if isinstance(h, str)]:
            name = _host(name)
            if not name or name in seen_hosts:
                continue
            seen_hosts.add(name)
            if eng.scope.allows(name):
                eng.store.add("subdomain", name, tool, {"source": tool})
                hosts += 1
            else:
                dropped += 1
        entry_ip = entry.get("ip_str") or ip
        if entry.get("port") is None:
            continue
        service_key = f"{entry_ip}:{entry.get('port')}"
        if service_key in seen_services:
            continue
        seen_services.add(service_key)
        stored = _store_service(eng, entry_ip, entry.get("port"), tool, {
            "service": entry.get("product"),
            "product": entry.get("product"),
            "version": entry.get("version"),
            "cpe": entry.get("cpe") or [],
            "transport": entry.get("transport"),
        }, top_hostnames)
        if stored:
            services += 1
        else:
            dropped += 1
    return hosts, services, dropped


def shodan(eng, log, warn) -> None:
    tool = "shodan"
    keys = _keys(eng, warn, tool)
    key = _key_string(keys, "shodan")
    if not key:
        log(f"{tool}: skipped (no shodan key in {config.keys_path()})")
        return
    work = [("search", f"hostname:{d}") for d in _domains(eng)]
    work += [("search", f"net:{c}") for c in _cidrs(eng)]
    work += [("host", ip) for ip in _target_ips(eng)]
    if not work:
        log(f"{tool}: skipped (no domain, CIDR or address in scope to query)")
        return
    limit = _query_limit(keys, "shodan")
    if len(work) > limit:
        log(f"{tool}: query budget {limit}; {len(work) - limit} of {len(work)} query(ies) "
            f"are not run (keys.yaml `limits.shodan`)")
        work = work[:limit]
    if not work:
        log(f"{tool}: skipped (query budget is 0)")
        return
    if eng.runner.dry_run:
        log(f"{tool}: (dry-run) would use {len(work)} query(ies) at Shodan")
        return
    hosts = services = dropped = requests = errors = 0
    seen_hosts, seen_services = set(), set()
    stop = False
    for kind, value in work:
        try:
            if kind == "search":
                params = {"key": key, "query": value, "page": 1, "minify": "true"}
                payload = _cached(
                    eng, tool, f"search:{value}", _CACHE_SECONDS,
                    lambda p=params: _get_throttled(
                        tool, f"{SHODAN_API}/shodan/host/search", p))
            else:
                payload = _cached(
                    eng, tool, f"host:{value}", _CACHE_SECONDS,
                    lambda address=value: _get_throttled(
                        tool,
                        f"{SHODAN_API}/shodan/host/{urllib.parse.quote(address, safe='')}",
                        {"key": key}))
        except SurfaceError as e:
            warn(tool, str(e)); errors += 1
            if e.status in (401, 403, 429):
                stop = True; break
            continue
        requests += 1
        if kind == "search":
            matches = payload.get("matches") if isinstance(payload, dict) else None
            if not isinstance(matches, list):
                warn(tool, "search response had no matches list")
                continue
            for match in matches:
                if isinstance(match, dict):
                    h, s, d = _shodan_record(eng, match, tool, seen_hosts, seen_services)
                    hosts += h; services += s; dropped += d
        elif isinstance(payload, dict):
            h, s, d = _shodan_record(eng, payload, tool, seen_hosts, seen_services)
            hosts += h; services += s; dropped += d
    if hosts or services:
        log(f"{tool}: +{hosts} name(s), +{services} service(s) from {requests} query(ies)"
            + (f"; {dropped} outside the scope, not stored" if dropped else "")
            + (f"; {errors} query(ies) failed" if errors else ""))
    elif errors:
        log(f"{tool}: nothing stored from {requests} query(ies); {errors} query(ies) failed"
            + (f"; {dropped} outside the scope, not stored" if dropped else ""))
    else:
        log(f"{tool}: nothing found in {requests} query(ies)"
            + (f"; {dropped} result(s) outside the scope, not stored" if dropped else ""))


def _censys_record(eng, host: dict, tool: str, seen_hosts=None,
                   seen_services=None) -> tuple[int, int, int]:
    seen_hosts = seen_hosts if seen_hosts is not None else set()
    seen_services = seen_services if seen_services is not None else set()
    hosts = services = dropped = 0
    ip = host.get("ip") or host.get("host")
    if not isinstance(ip, str):
        return 0, 0, 0
    names = []
    dns = host.get("dns")
    if isinstance(dns, dict):
        value = dns.get("names")
        if isinstance(value, str):
            names.append(value)
        elif isinstance(value, list):
            names.extend(n for n in value if isinstance(n, str))
    for key in ("name", "names", "hostnames"):
        value = host.get(key)
        if isinstance(value, str):
            names.append(value)
        elif isinstance(value, list):
            names.extend(n for n in value if isinstance(n, str))
    for value in names:
        name = _host(value)
        if not name or name in seen_hosts:
            continue
        seen_hosts.add(name)
        if eng.scope.allows(name):
            eng.store.add("subdomain", name, tool, {"source": tool})
            hosts += 1
        else:
            dropped += 1
    for service in host.get("services") or []:
        if not isinstance(service, dict):
            continue
        service_key = f"{ip}:{service.get('port')}"
        if service_key in seen_services:
            continue
        seen_services.add(service_key)
        cpes = []
        product = version = None
        for software in service.get("software") or []:
            if not isinstance(software, dict):
                continue
            cpe = software.get("uniform_resource_identifier") or software.get("cpe")
            if isinstance(cpe, str) and cpe:
                cpes.append(cpe)
            product = product or software.get("product")
            version = version or software.get("version")
        if cpes and (not product or not version):
            from_cpe = _cpe(cpes[0])
            product = product or from_cpe[0]
            version = version or from_cpe[1]
        stored = _store_service(eng, ip, service.get("port"), tool, {
            "service": (service.get("service_name") or service.get("protocol")
                        or service.get("extended_service_name")),
            "product": product, "version": version, "cpe": cpes,
            "transport": service.get("transport_protocol"),
        }, names)
        if stored:
            services += 1
        else:
            dropped += 1
    return hosts, services, dropped


def _platform_host(hit):
    """The host resource in a Platform search hit (`host_v1.resource`)."""
    if not isinstance(hit, dict):
        return None
    for key in ("host_v1", "host"):
        node = hit.get(key)
        if isinstance(node, dict):
            resource = node.get("resource")
            return resource if isinstance(resource, dict) else node
    resource = hit.get("resource")
    if isinstance(resource, dict):
        return resource
    return hit if isinstance(hit.get("ip"), str) else None


def censys(eng, log, warn) -> None:
    tool = "censys"
    keys = _keys(eng, warn, tool)
    creds = _censys_creds(keys)
    if not creds:
        log(f"{tool}: skipped (no censys personal_access_token or legacy "
            f"api_id/api_secret in {config.keys_path()})")
        return
    platform = creds["mode"] == "platform"
    if platform and not creds.get("organization_id"):
        log(f"{tool}: skipped (no organization_id; the Platform search endpoint "
            f"refuses a PAT without one — add organization_id to {config.keys_path()})")
        return
    if platform:
        queries = [f'host.dns.names: "{d}"' for d in _domains(eng)]
        queries += [f'host.ip: "{c}"' for c in _cidrs(eng)]
        queries += [f'host.ip: "{ip}"' for ip in _target_ips(eng)]
    else:
        queries = [f'dns.names: "{d}"' for d in _domains(eng)]
        queries += [f'ip: "{c}"' for c in _cidrs(eng)]
        queries += [f'ip: "{ip}"' for ip in _target_ips(eng)]
    queries = list(dict.fromkeys(queries))
    if not queries:
        log(f"{tool}: skipped (no domain, CIDR or address in scope to query)")
        return
    limit = _query_limit(keys, "censys", creds.get("tier"))
    if len(queries) > limit:
        log(f"{tool}: query budget {limit}; {len(queries) - limit} of {len(queries)} "
            f"query(ies) are not run (keys.yaml `limits.censys` or the tier default)")
        queries = queries[:limit]
    if not queries:
        log(f"{tool}: skipped (query budget is 0)")
        return
    if eng.runner.dry_run:
        log(f"{tool}: (dry-run) would search {len(queries)} Censys query(ies) through "
            f"the {'Platform API' if platform else 'legacy Search API'}"
            + (f" (tier {creds.get('tier')})" if creds.get("tier") else ""))
        return
    if platform:
        headers = {"Authorization": f"Bearer {creds['token']}",
                   "Accept": "application/json"}
        if creds.get("organization_id"):
            headers["X-Organization-ID"] = creds["organization_id"]
        organization_id = creds.get("organization_id") or ""
        fields = ["host.ip", "host.dns.names", "host.services.port",
                  "host.services.protocol", "host.services.transport_protocol",
                  "host.services.software"]
    else:
        auth = base64.b64encode(
            f"{creds['api_id']}:{creds['api_secret']}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}"}
    hosts = services = dropped = requests = errors = 0
    seen_hosts, seen_services = set(), set()
    stop = False
    for query in queries:
        try:
            if platform:
                payload = _cached(
                    eng, tool, f"platform:{organization_id}:search:{query}",
                    _CACHE_SECONDS,
                    lambda q=query: _post_throttled(
                        tool, f"{CENSYS_PLATFORM_API}/search/query",
                        {"query": q, "page_size": 100, "fields": fields},
                        headers=headers))
            else:
                payload = _cached(
                    eng, tool, f"legacy:search:{query}", _CACHE_SECONDS,
                    lambda q=query: _get_throttled(
                        tool, f"{CENSYS_API}/v2/hosts/search",
                        {"q": q, "per_page": 100}, headers))
        except SurfaceError as e:
            warn(tool, str(e)); errors += 1
            if e.status in (401, 403, 429):
                stop = True; break
            continue
        requests += 1
        result = payload.get("result") if isinstance(payload, dict) else None
        hits = result.get("hits") if isinstance(result, dict) else None
        if not isinstance(hits, list):
            warn(tool, "search response had no result.hits list")
            continue
        for hit in hits:
            host = _platform_host(hit) if platform else hit
            if isinstance(host, dict):
                h, s, d = _censys_record(eng, host, tool, seen_hosts, seen_services)
                hosts += h; services += s; dropped += d
    if hosts or services:
        log(f"{tool}: +{hosts} name(s), +{services} service(s) from {requests} query(ies)"
            + (f"; {dropped} outside the scope, not stored" if dropped else "")
            + (f"; {errors} query(ies) failed" if errors else ""))
    elif errors:
        log(f"{tool}: nothing stored from {requests} query(ies); {errors} query(ies) failed"
            + (f"; {dropped} outside the scope, not stored" if dropped else ""))
    else:
        log(f"{tool}: nothing found in {requests} query(ies)"
            + (f"; {dropped} result(s) outside the scope, not stored" if dropped else ""))


_DORK_TEMPLATES = (
    ("index", "site:{d}"),
    ("documents", "site:{d} filetype:pdf"),
    ("spreadsheets", "site:{d} filetype:xls OR filetype:xlsx"),
    ("configs", "site:{d} ext:env OR ext:ini OR ext:conf"),
    ("backups", "site:{d} ext:bak OR ext:old OR ext:sql OR ext:log"),
    ("panels", "site:{d} inurl:admin OR inurl:login"),
    ("directory-listings", "site:{d} intitle:index.of"),
    ("api-keys", 'site:{d} "api_key" OR "apikey" OR "secret"'),
    ("credentials", 'site:{d} "password" filetype:txt OR filetype:csv'),
    ("github", 'site:github.com "{d}"'),
    ("paste", 'site:pastebin.com "{d}"'),
)


def _dork_queries(domains: list[str]) -> list[tuple[str, str, str]]:
    """(kind, query, domain), in a stable order, one set per in-scope domain."""
    return [(kind, template.format(d=d), d)
            for d in domains for kind, template in _DORK_TEMPLATES]


def dorks(eng, log, warn) -> None:
    tool = "dorks"
    domains = _domains(eng)
    queries = _dork_queries(domains)
    if not queries:
        log(f"{tool}: skipped (no domain name in scope to build site: queries from)")
        return
    keys = _keys(eng, warn, tool)
    google = _google_creds(keys)
    if eng.runner.dry_run:
        log(f"{tool}: (dry-run) would write {len(queries)} query(ies) to recon/dorks.txt"
            + (", and run them through the Google search API" if google else
               "; no google api_key/cx configured, so they would not be searched"))
        return
    for kind, query, domain in queries:
        eng.store.add("dork", query, tool,
                      {"engine": "google", "domain": domain, "kind": kind, "source": tool})
    path = eng.out("dorks.txt")
    path.write_text("\n".join(query for _, query, _ in queries) + "\n", encoding="utf-8")
    log(f"{tool}: wrote {len(queries)} Google dork query(ies) to recon/dorks.txt")
    if not google:
        log(f"{tool}: not run (no google api_key/cx in {config.keys_path()})")
        return
    limit = _query_limit(keys, "google")
    execute = queries
    if len(execute) > limit:
        log(f"{tool}: Google query budget {limit}; {len(execute) - limit} of "
            f"{len(execute)} query(ies) are not run (keys.yaml `limits.google`)")
        execute = execute[:limit]
    if not execute:
        log(f"{tool}: skipped (query budget is 0)")
        return
    api_key, cx = google
    found = outside = errors = 0
    seen_links = set()
    stop = False
    for _, query, _ in execute:
        try:
            payload = _cached(
                eng, tool, f"google:{cx}:{query}", _SEARCH_CACHE_SECONDS,
                lambda q=query: _get_throttled(tool, GOOGLE_API, {
                    "key": api_key, "cx": cx, "q": q, "num": 10}))
        except SurfaceError as e:
            warn(tool, str(e)); errors += 1
            if e.status in (401, 403, 429):
                stop = True; break
            continue
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            link = item.get("link")
            if not isinstance(link, str) or not link:
                continue
            if link in seen_links:
                continue
            seen_links.add(link)
            if eng.scope.allows(link):
                eng.store.add("url", link, tool,
                              {"query": query, "title": item.get("title"), "source": "google"})
                found += 1
            else:
                outside += 1
    if found:
        log(f"{tool}: +{found} URL(s) inside the scope"
            + (f"; {outside} result(s) outside it not stored" if outside else "")
            + (f"; {errors} query(ies) failed" if errors else ""))
    elif errors:
        log(f"{tool}: nothing stored; {errors} query(ies) failed")
    else:
        log(f"{tool}: no result inside the scope"
            + (f"; {outside} outside it not stored" if outside else ""))


_CODE_TEMPLATES = (
    ("password", '"{d}" password'),
    ("api-key", '"{d}" api_key'),
    ("secret", '"{d}" secret'),
    ("env-file", '"{d}" filename:.env'),
    ("private-key", '"{d}" extension:pem'),
)


_CODE_NOISE_DIRS = {
    "data", "dataset", "datasets", "benchmark", "benchmarks", "corpus",
    "corpora", "privacy", "policies",
}
_CODE_NOISE_EXT = (".csv", ".tsv", ".md", ".rst", ".txt", ".html", ".htm", ".pdf")


def _code_hit_noise(path: str) -> bool:
    """A GitHub hit in a privacy, dataset or documentation path is not the kind of
    code a secret belongs in. These paths were most of the 19 Dec results."""
    value = path.lower().replace("\\", "/")
    if value.endswith(_CODE_NOISE_EXT):
        return True
    if any(part in _CODE_NOISE_DIRS for part in value.split("/")):
        return True
    return "privacy-policy" in value or "privacy_policy" in value


def github_code(eng, log, warn) -> None:
    tool = "github-code"
    keys = _keys(eng, warn, tool)
    token = _key_string(keys, "github")
    if not token:
        log(f"{tool}: skipped (no github token in {config.keys_path()})")
        return
    if not eng.runner.dry_run:
        pruned = eng.store.rewrite(
            "code", tool,
            lambda value, data: "drop"
            if _code_hit_noise(str(data.get("path") or value.partition(":")[2]))
            else None)
        if pruned:
            log(f"{tool}: pruned {pruned} data/doc hit(s) from an earlier run")
    queries = [(kind, template.format(d=d), d)
               for d in _domains(eng) for kind, template in _CODE_TEMPLATES]
    if not queries:
        log(f"{tool}: skipped (no domain name in scope to build code queries from)")
        return
    limit = _query_limit(keys, "github")
    if len(queries) > limit:
        log(f"{tool}: query budget {limit}; {len(queries) - limit} of "
            f"{len(queries)} query(ies) are not run (keys.yaml `limits.github`)")
        queries = queries[:limit]
    if not queries:
        log(f"{tool}: skipped (query budget is 0)")
        return
    if eng.runner.dry_run:
        log(f"{tool}: (dry-run) would run {len(queries)} GitHub code search(es)")
        return
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    hits = errors = requests = noise = 0
    seen_hits = set()
    stop = False
    for kind, query, _ in queries:
        try:
            payload = _cached(
                eng, tool, f"search:{query}", _SEARCH_CACHE_SECONDS,
                lambda q=query: _get_throttled(
                    tool, f"{GITHUB_API}/search/code",
                    {"q": q, "per_page": 50}, headers))
        except SurfaceError as e:
            warn(tool, str(e)); errors += 1
            if e.status in (401, 403, 429):
                stop = True; break
            continue
        requests += 1
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            warn(tool, "search response had no items list")
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            repo = item.get("repository") if isinstance(item.get("repository"), dict) else {}
            full_name = repo.get("full_name") or ""
            path = item.get("path") or ""
            if not full_name or not path:
                continue
            value = f"{full_name}:{path}"
            if value in seen_hits:
                continue
            seen_hits.add(value)
            if _code_hit_noise(path):
                noise += 1
                continue
            eng.store.add("code", value, tool, {
                "repository": full_name, "path": path,
                "url": item.get("html_url") or repo.get("html_url"),
                "query": query, "kind": kind, "source": "github",
            })
            hits += 1
        if stop:
            break
    if hits:
        log(f"{tool}: +{hits} code hit(s) from {requests} query(ies)"
            + (f"; {noise} data/doc hit(s) skipped" if noise else "")
            + (f"; {errors} query(ies) failed" if errors else ""))
    elif errors:
        log(f"{tool}: nothing stored from {requests} query(ies); {errors} query(ies) failed"
            + (f"; {noise} data/doc hit(s) skipped" if noise else ""))
    else:
        if noise:
            log(f"{tool}: nothing kept from {requests} query(ies); "
                f"{noise} data/doc hit(s) skipped")
        else:
            log(f"{tool}: nothing found in {requests} query(ies)")


PROVIDERS = (
    ("shodan", shodan),
    ("censys", censys),
    ("dorks", dorks),
    ("github-code", github_code),
)


def run(eng, log, warn, wanted=None):
    """The surface stage. Every step is independent; `wanted` lets `--tool` narrow
    the run. Returns None: a missing key is a skip, not a failed stage."""
    for name, step in PROVIDERS:
        if wanted is not None and not wanted(name):
            continue
        step(eng, log, warn)
    return None
