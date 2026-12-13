"""Scope enforcement. Nothing gets scanned unless it passes these checks."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlparse


class Scope:
    """Decides whether a host / IP / URL is in scope for an engagement.

    scope.yaml shape:
        domain: acme.com
        in_scope:
          domains: ["acme.com", "*.acme.com"]
          cidrs:   ["203.0.113.0/24"]
        out_of_scope:
          domains: ["status.acme.com", "*.vendor.com"]
          cidrs:   []

    IPs are opt-in: a bare IP (e.g. an IP-literal URL harvested from archives)
    is in scope only when covered by in_scope.cidrs, or when it was resolved
    from an in-scope domain during this engagement (see register_ip()).

    An engagement can also be scoped to an address instead of a name:
        domain: 172.24.77.67
    There are no subdomains of an address, so it is simply the target itself:
    in scope from the start, and not listed among the names to enumerate.
    """

    def __init__(self, scope_cfg: dict):
        ins = (scope_cfg.get("in_scope") or {})
        out = (scope_cfg.get("out_of_scope") or {})
        root = (scope_cfg.get("domain") or "").strip()
        self.in_domains = list(ins.get("domains") or [])
        if root and not self.in_domains:
            self.in_domains = [root, f"*.{root}"]
        # IPs the pipeline resolved from in-scope names during this engagement, plus
        # any address the engagement itself is scoped to (see the class docstring)
        self.known_ips: set = set()
        if root and self.ip_of(root):
            self.register_ip(root)
        names = []
        for pattern in self.in_domains:
            base = pattern[2:] if pattern.startswith("*.") else pattern
            if self.ip_of(base):
                self.register_ip(base)
            else:
                names.append(pattern)
        self.in_domains = names
        self.out_domains = list(out.get("domains") or [])
        self.in_cidrs = [ipaddress.ip_network(c, strict=False) for c in (ins.get("cidrs") or [])]
        self.out_cidrs = [ipaddress.ip_network(c, strict=False) for c in (out.get("cidrs") or [])]

    @staticmethod
    def _host_of(value: str) -> str:
        v = value.strip()
        if "://" in v:
            try:
                return (urlparse(v).hostname or "").lower()
            except ValueError:
                # "http://http[[www.in.honda..com/robots.txt", from an archive: one
                # malformed address among 1.29 million ended the passive stage on 13 Dec
                return ""
        # strip any :port
        return v.split("/")[0].split(":")[0].lower()

    @staticmethod
    def _match_domain(host: str, pattern: str) -> bool:
        pattern = pattern.lower().strip()
        if pattern.startswith("*."):
            base = pattern[2:]
            return host == base or host.endswith("." + base)
        return host == pattern

    @staticmethod
    def ip_of(value: str):
        """The IPv4/IPv6Address when `value` is an IP literal, else None."""
        try:
            return ipaddress.ip_address(value.strip())
        except ValueError:
            return None

    def register_ip(self, value: str):
        """Trust an IP the pipeline resolved from an in-scope domain itself
        (dnsx A-records, naabu host resolutions). No-op for non-IPs."""
        try:
            self.known_ips.add(ipaddress.ip_address(value.strip()))
        except ValueError:
            pass

    def allows(self, value: str) -> bool:
        """True if value (host, IP, or URL) is in scope and not excluded."""
        host = self._host_of(value)
        if not host:
            return False
        ip = self.ip_of(host)
        # explicit exclusions win
        if ip is not None:
            if any(ip in c for c in self.out_cidrs):
                return False
            if any(ip in c for c in self.in_cidrs):
                return True
            # Bare IPs are opt-in: in scope only when covered by in_scope.cidrs
            # or resolved from an in-scope domain this run. Harvested
            # IP-literal URLs are NOT scope.
            return ip in self.known_ips
        else:
            if any(self._match_domain(host, p) for p in self.out_domains):
                return False
            return any(self._match_domain(host, p) for p in self.in_domains)

    def filter(self, values):
        """Split an iterable into (in_scope, out_of_scope) lists, order preserved, deduped."""
        seen, keep, drop = set(), [], []
        for v in values:
            v = v.strip()
            if not v or v in seen:
                continue
            seen.add(v)
            (keep if self.allows(v) else drop).append(v)
        return keep, drop

    def in_scope(self, values) -> list[str]:
        """Only the values in scope, in their order and without repeats.
        For every list a stage builds from what the store already holds — scripts to
        fetch, candidates to test, live hosts to scan. The store is checked when
        something enters it and not again afterwards: on 13 Dec an engagement
        narrowed to one host still fetched 171 script addresses of four others,
        because its store had them from before the scope changed."""
        return self.filter(values)[0]
