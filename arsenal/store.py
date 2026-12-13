"""SQLite asset store with per-tool provenance. One DB per engagement."""
from __future__ import annotations
import sqlite3
import json
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL,          -- subdomain|url|ip|port|live|secret|vuln|...
    value      TEXT NOT NULL,
    data       TEXT,                   -- json blob of extra fields
    first_seen REAL NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS provenance (
    asset_id   INTEGER NOT NULL,
    tool       TEXT NOT NULL,
    seen_at    REAL NOT NULL,
    FOREIGN KEY(asset_id) REFERENCES assets(id),
    UNIQUE(asset_id, tool)
);
CREATE TABLE IF NOT EXISTS stage_runs (
    stage      TEXT NOT NULL,
    status     TEXT NOT NULL,          -- done|failed|running
    finished   REAL,
    UNIQUE(stage)
);
CREATE TABLE IF NOT EXISTS meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL           -- e.g. the profile the stages were last run with
);
"""


class Store:
    def __init__(self, db_path: Path):
        self.path = Path(db_path)
        # The passive stage runs its tools in threads and ingests from them, so one
        # connection is shared: it may be used from any thread, and every method
        # holds the lock for its whole transaction.
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self.db.executescript(SCHEMA)   # IF NOT EXISTS: adds new tables to older DBs too
            self.db.commit()

    def set_meta(self, key: str, value: str):
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))
            self.db.commit()

    def get_meta(self, key: str):
        with self._lock:
            r = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return r["value"] if r else None

    def add(self, kind: str, value: str, tool: str, data: dict | None = None):
        with self._lock:
            return self._add(kind, value, tool, data)

    def _add(self, kind: str, value: str, tool: str, data: dict | None = None):
        now = time.time()
        cur = self.db.execute(
            "INSERT OR IGNORE INTO assets(kind,value,data,first_seen) VALUES(?,?,?,?)",
            (kind, value, json.dumps(data or {}), now),
        )
        if cur.rowcount == 0 and data:
            # merge new data fields into existing row
            row = self.db.execute(
                "SELECT id,data FROM assets WHERE kind=? AND value=?", (kind, value)
            ).fetchone()
            merged = {**json.loads(row["data"] or "{}"), **data}
            self.db.execute("UPDATE assets SET data=? WHERE id=?", (json.dumps(merged), row["id"]))
            aid = row["id"]
        else:
            aid = self.db.execute(
                "SELECT id FROM assets WHERE kind=? AND value=?", (kind, value)
            ).fetchone()["id"]
        self.db.execute(
            "INSERT OR IGNORE INTO provenance(asset_id,tool,seen_at) VALUES(?,?,?)",
            (aid, tool, now),
        )
        self.db.commit()
        return aid

    def values(self, kind: str, tool: str | None = None) -> list[str]:
        """Values of one kind; with `tool`, only those that tool reported."""
        with self._lock:
            if tool is None:
                rows = self.db.execute(
                    "SELECT value FROM assets WHERE kind=? ORDER BY value", (kind,)
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT a.value FROM assets a JOIN provenance p ON p.asset_id=a.id "
                    "WHERE a.kind=? AND p.tool=? ORDER BY a.value", (kind, tool)
                ).fetchall()
            return [r["value"] for r in rows]

    def rows(self, kind: str) -> list[dict]:
        out = []
        with self._lock:
            for r in self.db.execute("SELECT * FROM assets WHERE kind=? ORDER BY value", (kind,)):
                tools = [p["tool"] for p in self.db.execute(
                    "SELECT tool FROM provenance WHERE asset_id=? ORDER BY tool", (r["id"],))]
                out.append({"value": r["value"], "data": json.loads(r["data"] or "{}"),
                            "tools": tools, "first_seen": r["first_seen"]})
        return out

    def counts(self) -> dict:
        with self._lock:
            rows = self.db.execute("SELECT kind, COUNT(*) c FROM assets GROUP BY kind").fetchall()
            return {r["kind"]: r["c"] for r in rows}

    def rewrite(self, kind: str, tool: str, decide) -> int:
        """Rethink the `kind` assets that `tool` reported, oldest first. `decide(value,
        data)` returns "drop", the (kind, value) the asset has from now on, or None
        to leave it alone. One that lands on a row that exists gives that row its
        provenance. For a classification that changed between versions. Returns how
        many were dropped or moved."""
        with self._lock:
            rows = self.db.execute(
                "SELECT a.id, a.value, a.data, a.first_seen FROM assets a WHERE a.kind=? AND EXISTS "
                "(SELECT 1 FROM provenance p WHERE p.asset_id=a.id AND p.tool=?) "
                "ORDER BY a.first_seen", (kind, tool)).fetchall()
            changed = 0
            for r in rows:
                to = decide(r["value"], json.loads(r["data"] or "{}"))
                if to is None or to == (kind, r["value"]):
                    continue
                # where the asset lives from now on: a row that exists, a new one, or nowhere
                target = None
                if to != "drop":
                    row = self.db.execute("SELECT id, first_seen FROM assets WHERE kind=? AND value=?",
                                          to).fetchone()
                    if row:
                        target = row["id"]
                        self.db.execute("UPDATE assets SET first_seen=? WHERE id=?",
                                        (min(row["first_seen"], r["first_seen"]), target))
                    else:
                        target = self.db.execute(
                            "INSERT INTO assets(kind,value,data,first_seen) VALUES(?,?,?,?)",
                            (to[0], to[1], r["data"], r["first_seen"])).lastrowid
                if target:
                    # who found it moves with it
                    self.db.execute(
                        "INSERT OR IGNORE INTO provenance(asset_id,tool,seen_at) "
                        "SELECT ?,tool,seen_at FROM provenance WHERE asset_id=?", (target, r["id"]))
                self.db.execute("DELETE FROM provenance WHERE asset_id=?", (r["id"],))
                self.db.execute("DELETE FROM assets WHERE id=?", (r["id"],))
                changed += 1
            self.db.commit()
            return changed

    def edit(self, kind: str, tool: str, decide) -> int:
        """Change the `data` of the `kind` assets that `tool` reported. `decide(value,
        data)` returns the data as it should be from now on, or None to leave the row
        alone. Returns how many rows changed. For what a row holds, not where it is
        (that is `rewrite`): what a nuclei finding extracted, taken out of rows an
        earlier version stored as it came."""
        with self._lock:
            rows = self.db.execute(
                "SELECT a.id, a.value, a.data FROM assets a WHERE a.kind=? AND EXISTS "
                "(SELECT 1 FROM provenance p WHERE p.asset_id=a.id AND p.tool=?)",
                (kind, tool)).fetchall()
            changed = 0
            for r in rows:
                data = decide(r["value"], json.loads(r["data"] or "{}"))
                if data is not None:
                    self.db.execute("UPDATE assets SET data=? WHERE id=?", (json.dumps(data), r["id"]))
                    changed += 1
            self.db.commit()
            return changed

    def mark_stage(self, stage: str, status: str):
        with self._lock:
            self.db.execute(
                "INSERT INTO stage_runs(stage,status,finished) VALUES(?,?,?) "
                "ON CONFLICT(stage) DO UPDATE SET status=excluded.status, finished=excluded.finished",
                (stage, status, time.time()),
            )
            self.db.commit()

    def stage_status(self, stage: str) -> str | None:
        with self._lock:
            r = self.db.execute("SELECT status FROM stage_runs WHERE stage=?", (stage,)).fetchone()
            return r["status"] if r else None

    def close(self):
        with self._lock:
            self.db.close()
