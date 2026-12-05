"""SQLite asset store with per-tool provenance. One DB per engagement."""
from __future__ import annotations
import sqlite3
import json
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
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)       # IF NOT EXISTS: adds new tables to older DBs too
        self.db.commit()

    def set_meta(self, key: str, value: str):
        self.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))
        self.db.commit()

    def get_meta(self, key: str):
        r = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def add(self, kind: str, value: str, tool: str, data: dict | None = None):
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
        for r in self.db.execute("SELECT * FROM assets WHERE kind=? ORDER BY value", (kind,)):
            tools = [p["tool"] for p in self.db.execute(
                "SELECT tool FROM provenance WHERE asset_id=? ORDER BY tool", (r["id"],))]
            out.append({"value": r["value"], "data": json.loads(r["data"] or "{}"),
                        "tools": tools, "first_seen": r["first_seen"]})
        return out

    def counts(self) -> dict:
        rows = self.db.execute("SELECT kind, COUNT(*) c FROM assets GROUP BY kind").fetchall()
        return {r["kind"]: r["c"] for r in rows}

    def mark_stage(self, stage: str, status: str):
        self.db.execute(
            "INSERT INTO stage_runs(stage,status,finished) VALUES(?,?,?) "
            "ON CONFLICT(stage) DO UPDATE SET status=excluded.status, finished=excluded.finished",
            (stage, status, time.time()),
        )
        self.db.commit()

    def stage_status(self, stage: str) -> str | None:
        r = self.db.execute("SELECT status FROM stage_runs WHERE stage=?", (stage,)).fetchone()
        return r["status"] if r else None

    def close(self):
        self.db.close()
