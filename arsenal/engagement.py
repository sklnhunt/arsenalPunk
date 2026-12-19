"""Per-engagement context tying together config, scope, store and runner."""
from __future__ import annotations
import threading
from pathlib import Path
from . import config
from .scope import Scope
from .store import Store
from .runner import Runner


class Engagement:
    def __init__(self, name: str, profile: str = "standard", dry_run: bool = False):
        self.name = name
        self.dir = config.engagement_dir(name)
        self.scope_cfg = config.load_scope(name)
        self.scope = Scope(self.scope_cfg)
        self.tools = config.load_tools()
        profiles = config.load_profiles()
        if profile not in profiles:
            raise ValueError(f"unknown profile '{profile}' (have: {', '.join(profiles)})")
        self.profile_name = profile
        self.profile = profiles[profile]
        self.store = Store(self.dir / "assets.db")
        # an engagement scoped to an address keeps it as an 'ip' asset found by "scope"
        for ip in sorted(self.scope.known_ips, key=str):
            self.store.add("ip", str(ip), "scope")
        # An address the pipeline resolved from an in-scope name earlier in this
        # engagement is still a known one in a later run — not only in the run that
        # resolved it (scope.known_ips lives for the process). Without this the IP
        # theHarvester names for the target is dropped as out of scope in any stage
        # that does not resolve it again.
        for row in self.store.rows("ip"):
            if set(row["tools"]) & set(self._IP_DERIVED_TOOLS):
                self.scope.register_ip(row["value"])
        self.runner = Runner(self.dir, dry_run=dry_run)
        # A stage that runs several hosts at once gives each worker a share of the
        # engagement's rate ceiling. The override is per thread, so the tools one
        # task starts use only its share.
        self._rate_local = threading.local()
        for sub in ("recon", "scans", "evidence", "loot"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)

    # ---- helpers ----
    def out(self, *parts) -> Path:
        p = self.dir / "recon"
        p.mkdir(exist_ok=True)
        return p.joinpath(*parts)

    def resolvers(self) -> str:
        r = self.scope_cfg.get("resolvers")
        return str(config.resolve_path(r)) if r else str(
            config.resolve_path("wordlists/dns/resolvers-trusted.txt"))

    def wordlist(self) -> str:
        wl = self.scope_cfg.get("wordlist") or self.profile.get("wordlist")
        return str(config.resolve_path(wl))

    @property
    def rate(self) -> int:
        """Requests per second anything in this engagement may send: the profile's
        rate, under the ceiling of scope.yaml `rate_limit`."""
        override = getattr(self._rate_local, "rate", None)
        if override is not None:
            return int(override)
        return max(1, min(int(self.profile["rate"]), int(self.scope_cfg.get("rate_limit", 10_000))))

    def set_thread_rate(self, rate: int):
        self._rate_local.rate = max(1, int(rate))

    def reset_thread_rate(self):
        self._rate_local.rate = None

    def subs(self, extra: dict | None = None) -> dict:
        base = {
            "domain": self.scope_cfg.get("domain", ""),
            "rate": str(self.rate),
            "threads": str(self.profile["threads"]),
            "resolvers": self.resolvers(),
            "wordlist": self.wordlist(),
        }
        if extra:
            base.update(extra)
        return base

    def ai_allowed(self) -> bool:
        return bool((self.scope_cfg.get("ai") or {}).get("allowed"))

    def active_ok(self) -> bool:
        return bool(self.profile.get("active_traffic", True))

    # Their IP-literal outputs come from resolving in-scope hosts ourselves,
    # so those IPs count as in-scope even when scope.yaml defines no CIDRs.
    _IP_DERIVED_TOOLS = ("dnsx", "naabu")

    def ingest(self, tool: str, outfile: Path, scope_filter: bool = True):
        """Parse a tool's output and store in-scope assets. Returns (kept, dropped).
        Nothing is filed in a dry run: no tool has run, and what is in `outfile`
        is an earlier run's — on 13 Dec a dry run of a whole stage also marked it
        `done`, and the real run that followed skipped it (run_stage)."""
        if self.runner.dry_run:
            return 0, 0
        from . import parsers
        kept = dropped = 0
        tuples = parsers.parse(tool, Path(outfile))
        if tool in self._IP_DERIVED_TOOLS:
            for kind, value, data in tuples:
                if kind in ("ip", "port"):
                    self.scope.register_ip((data or {}).get("ip") or value)
        for kind, value, data in tuples:
            if kind in ("url", "live", "resolved", "subdomain", "ip", "port", "endpoint", "takeover"):
                if scope_filter and not self.scope.allows(value):
                    dropped += 1
                    self._drop(kind, value, tool)
                    continue
            if kind in ("vuln", "info", "tech") and scope_filter:
                # where it was found. A nuclei finding is named after the address it
                # matched, and a template can match somewhere that is not the target
                # (13 Dec: one under login.microsoftonline.com, from a template that
                # asked Microsoft about the domain). Not this engagement's finding.
                where = (data or {}).get("matched")
                if where and not self.scope.allows(where):
                    dropped += 1
                    self._drop(kind, value, tool)
                    continue
            self.store.add(kind, value, tool, data)
            kept += 1
        return kept, dropped

    def _drop(self, kind, value, tool):
        with open(self.dir / "out_of_scope.log", "a", encoding="utf-8") as fh:
            fh.write(f"{tool}\t{kind}\t{value}\n")

    def close(self):
        self.store.close()
