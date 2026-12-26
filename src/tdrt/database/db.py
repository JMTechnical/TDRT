"""SQLite case database: sources, filesystem entries, scan candidates, recordings, checkpoints, audit log."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Optional

from ..util import utc_now_iso

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY, path TEXT UNIQUE, kind TEXT, size INTEGER, sector_size INTEGER,
    sha256 TEXT, added TEXT, details TEXT);
CREATE TABLE IF NOT EXISTS volumes (
    id INTEGER PRIMARY KEY, source_id INTEGER, part_index INTEGER, offset INTEGER, size INTEGER,
    fs_type TEXT, details TEXT, UNIQUE(source_id, offset));
CREATE TABLE IF NOT EXISTS fs_entries (
    id INTEGER PRIMARY KEY, volume_id INTEGER, path TEXT, name TEXT, is_dir INTEGER, deleted INTEGER,
    orphan INTEGER, attrs INTEGER, size INTEGER, valid_size INTEGER, first_cluster INTEGER,
    no_fat_chain INTEGER, dirent_offset INTEGER, created TEXT, modified TEXT, accessed TEXT,
    checksum_ok INTEGER, extents TEXT, extent_method TEXT, alloc TEXT,
    UNIQUE(volume_id, dirent_offset));
CREATE INDEX IF NOT EXISTS fs_entries_cluster ON fs_entries(volume_id, first_cluster);
CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY, source_id INTEGER, offset INTEGER, kind TEXT, est_size INTEGER, details TEXT,
    UNIQUE(source_id, offset, kind));
CREATE TABLE IF NOT EXISTS recordings (
    id INTEGER PRIMARY KEY, source_id INTEGER, origin TEXT, fs_entry_id INTEGER, candidate_id INTEGER,
    original_path TEXT, original_name TEXT, folder_kind TEXT, event_folder TEXT, camera TEXT,
    name_ts TEXT, kind TEXT, offset INTEGER, size INTEGER, extents TEXT, method TEXT,
    encrypted INTEGER, container TEXT, status TEXT, confidence REAL,
    recovered_path TEXT, recovered_sha256 TEXT, recovered_size INTEGER, missing TEXT,
    key_status TEXT, decrypt_status TEXT, decrypted_path TEXT, decrypted_sha256 TEXT,
    validation TEXT, repair TEXT, telemetry TEXT, times TEXT, duplicate_of INTEGER, notes TEXT,
    UNIQUE(source_id, origin, offset, original_path));
CREATE INDEX IF NOT EXISTS recordings_offset ON recordings(source_id, offset);
CREATE TABLE IF NOT EXISTS checkpoints (name TEXT PRIMARY KEY, value TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY, ts TEXT, action TEXT, details TEXT);
"""

JSON_COLS = {"details", "extents", "alloc", "container", "missing", "validation", "repair", "telemetry",
             "times", "value"}


def _enc(col: str, v: Any) -> Any:
    if col in JSON_COLS and v is not None and not isinstance(v, str):
        return json.dumps(v, default=str)
    if isinstance(v, bool):
        return int(v)
    return v


def row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    for k in d:
        if k in JSON_COLS and isinstance(d[k], str):
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    return d


class CaseDB:
    """One investigation: a directory holding case.sqlite plus recovered artefacts."""

    SUBDIRS = ("recovered", "decrypted", "repaired", "export", "reports", "logs", "keys", "telemetry", "thumbs")

    def __init__(self, case_dir):
        self.dir = Path(case_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        for sub in self.SUBDIRS:
            (self.dir / sub).mkdir(exist_ok=True)
        self.path = self.dir / "case.sqlite"
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=60)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        self.conn.execute("INSERT OR IGNORE INTO meta VALUES ('created', ?)", (utc_now_iso(),))
        self.conn.commit()

    # generic helpers -------------------------------------------------
    def execute(self, sql: str, params: Iterable = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, tuple(params))

    def commit(self) -> None:
        with self._lock:
            self.conn.commit()

    def query(self, sql: str, params: Iterable = ()) -> list[dict]:
        with self._lock:
            return [row_to_dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable = ()) -> Optional[dict]:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def insert(self, table: str, *, replace: bool = False, ignore: bool = False, commit: bool = True, **cols) -> int:
        verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE" if ignore else "INSERT"
        keys = list(cols)
        sql = f"{verb} INTO {table} ({','.join(keys)}) VALUES ({','.join('?' * len(keys))})"
        with self._lock:
            cur = self.conn.execute(sql, [_enc(k, cols[k]) for k in keys])
            if commit:
                self.conn.commit()
            return cur.lastrowid

    def update(self, table: str, row_id: int, *, commit: bool = True, **cols) -> None:
        keys = list(cols)
        sql = f"UPDATE {table} SET {','.join(k + '=?' for k in keys)} WHERE id=?"
        with self._lock:
            self.conn.execute(sql, [_enc(k, cols[k]) for k in keys] + [row_id])
            if commit:
                self.conn.commit()

    # domain helpers --------------------------------------------------
    def log(self, action: str, **details) -> None:
        self.insert("audit_log", ts=utc_now_iso(), action=action, details=details)

    def add_source(self, path: str, kind: str, size: int, sector_size: int, sha256: Optional[str] = None,
                   details: Optional[dict] = None) -> int:
        row = self.one("SELECT id FROM sources WHERE path=?", (path,))
        if row:
            fields = {"size": size, "sector_size": sector_size, "kind": kind}
            if sha256:
                fields["sha256"] = sha256
            if details is not None:
                fields["details"] = details
            self.update("sources", row["id"], **fields)
            return row["id"]
        return self.insert("sources", path=path, kind=kind, size=size, sector_size=sector_size, sha256=sha256,
                           added=utc_now_iso(), details=details or {})

    def get_source(self, source_id: Optional[int] = None) -> Optional[dict]:
        if source_id is not None:
            return self.one("SELECT * FROM sources WHERE id=?", (source_id,))
        return self.one("SELECT * FROM sources ORDER BY id DESC LIMIT 1")

    def set_checkpoint(self, name: str, value: Any) -> None:
        self.insert("checkpoints", replace=True, name=name, value=value, updated=utc_now_iso())

    def get_checkpoint(self, name: str) -> Any:
        row = self.one("SELECT value FROM checkpoints WHERE name=?", (name,))
        return row["value"] if row else None

    def close(self) -> None:
        with self._lock:
            self.conn.commit()
            self.conn.close()
