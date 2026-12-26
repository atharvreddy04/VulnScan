import os
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

DB_PATH = Path(__file__).resolve().parent.parent / "vulnscan.db"

TURSO_DATABASE_URL = os.getenv("TURSO_DATABASE_URL", "").strip()
if TURSO_DATABASE_URL.startswith("libsql://"):
    TURSO_DATABASE_URL = TURSO_DATABASE_URL.replace("libsql://", "https://", 1)

TURSO_AUTH_TOKEN = os.getenv("TURSO_AUTH_TOKEN", "").strip()
USE_TURSO = bool(TURSO_DATABASE_URL and TURSO_AUTH_TOKEN)

print(
    f"[DB] USE_TURSO={USE_TURSO} "
    f"URL_SET={bool(TURSO_DATABASE_URL)} "
    f"TOKEN_SET={bool(TURSO_AUTH_TOKEN)}"
)

if USE_TURSO:
    import libsql_client

SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT UNIQUE NOT NULL,
        is_authorized INTEGER DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER,
        scan_type TEXT,
        profile TEXT,
        status TEXT,
        summary TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        module TEXT,
        title TEXT,
        severity TEXT,
        remediation TEXT,
        details TEXT
    )
    """,
)


class TursoRow(dict):
    """Dict-like row that also supports integer indexing like sqlite3.Row."""

    def __init__(self, columns: Sequence[str], values: Sequence[Any]):
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)

    def __iter__(self):
        return iter(self._values)

    def keys(self):
        return super().keys()


class TursoCursor:
    """Minimal sqlite3.Cursor-compatible wrapper for libsql_client results."""

    def __init__(self, result_set: Any):
        self._columns = list(result_set.columns) if getattr(result_set, "columns", None) else []
        self._rows = [TursoRow(self._columns, row) for row in (result_set.rows or [])]
        self._index = 0
        self.lastrowid: Optional[int] = getattr(result_set, "last_insert_rowid", None)
        self.rowcount: int = getattr(result_set, "rows_affected", -1)

    def fetchone(self) -> Optional[TursoRow]:
        if self._index >= len(self._rows):
            return None
        row = self._rows[self._index]
        self._index += 1
        return row

    def fetchall(self) -> list[TursoRow]:
        if self._index >= len(self._rows):
            return []
        rows = self._rows[self._index :]
        self._index = len(self._rows)
        return rows

    def fetchmany(self, size: int = 1) -> list[TursoRow]:
        rows = self._rows[self._index : self._index + size]
        self._index += len(rows)
        return rows

    def __iter__(self):
        return iter(self._rows)


class TursoConnection:
    """Minimal sqlite3.Connection-compatible wrapper around libsql_client."""

    def __init__(self, url: str, auth_token: str):
        self._client = libsql_client.create_client_sync(url=url, auth_token=auth_token)
        self.row_factory = None  # Kept for compatibility

    def execute(self, sql: str, params: Iterable[Any] = ()) -> TursoCursor:
        args = list(params) if params else []
        result = self._client.execute(sql, args)
        return TursoCursor(result)

    def executemany(self, sql: str, seq_of_params: Iterable[Iterable[Any]]) -> None:
        stmts = [(sql, list(p)) for p in seq_of_params]
        if stmts:
            self._client.batch(stmts)

    def executescript(self, script: str) -> None:
        statements = [s.strip() for s in script.split(";") if s.strip()]
        for stmt in statements:
            self._client.execute(stmt)

    def commit(self) -> None:
        # libsql_client executes statements in autocommit mode over HTTP
        pass

    def rollback(self) -> None:
        pass

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def _create_connection():
    if USE_TURSO:
        return TursoConnection(TURSO_DATABASE_URL, TURSO_AUTH_TOKEN)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


class Base:
    class metadata:
        @staticmethod
        def create_all(bind=None):
            conn = _create_connection()
            try:
                for stmt in SCHEMA_STATEMENTS:
                    conn.execute(stmt)
                conn.commit()
            finally:
                conn.close()


engine = None


def get_db():
    conn = _create_connection()
    try:
        yield conn
    finally:
        conn.close()