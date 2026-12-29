#!/usr/bin/env python3
"""Mithaq Verify v3 data layer — SQLite by default, Postgres-ready.

Selection (first match wins):
  1. DATABASE_URL=postgres://… / postgresql://…  -> Postgres via psycopg (v3)
     or psycopg2, whichever is installed. Neither is a hard dependency:
     the app stays stdlib-only until an operator opts into Postgres and
     installs the driver (see requirements.txt).
  2. DATABASE_URL=sqlite:////abs/path.db (or sqlite:///relative.db)
  3. MITHAQ_VERIFY_DB=/path/to.db
  4. ./mithaq_verify.db next to server.py

Application code writes one portable SQL dialect (``?`` placeholders,
SQLite-flavoured DDL). This layer translates for Postgres:
  ? -> %s · INTEGER PRIMARY KEY -> BIGSERIAL PRIMARY KEY ·
  REAL -> DOUBLE PRECISION · INSERT OR IGNORE -> ON CONFLICT DO NOTHING ·
  INSERT OR REPLACE -> ON CONFLICT(id) DO UPDATE · PRAGMA -> no-op ·
  lastrowid via RETURNING id · rows always dict-accessible (row["col"]).

Honesty note: the Postgres path is unit-tested for URL parsing and SQL
translation, but a live Postgres round-trip needs a real DATABASE_URL and
the psycopg driver; SQLite remains the tested default.
"""
import os
import queue
import re
import sqlite3
import threading
from pathlib import Path
from urllib.parse import urlparse, unquote

ROOT = Path(__file__).resolve().parent

# Tables whose primary key column is an auto-incrementing `id`.
ID_TABLES = {
    "users", "orgs", "invitations", "api_keys", "evidence", "usage",
    "audit", "webhooks", "webhook_deliveries", "checks", "cases",
    "rules", "alerts", "alert_events", "integrations", "invoices",
    "status_pings",
}


def parse_database_url(url):
    """Return (backend, target). backend: 'sqlite' | 'postgres'."""
    url = (url or "").strip()
    if not url:
        return "sqlite", None
    low = url.lower()
    if low.startswith(("postgres://", "postgresql://")):
        return "postgres", url
    if low.startswith("sqlite:"):
        rest = url[len("sqlite:"):]
        if rest in ("", "//", "///:memory:", ":memory:"):
            return "sqlite", ":memory:"
        # sqlite:////abs/path -> /abs/path ; sqlite:///rel.db -> rel.db
        if rest.startswith("////"):
            path = unquote(rest[3:])
        elif rest.startswith("///"):
            path = unquote(rest[3:])
        elif rest.startswith("//"):
            path = unquote(rest[2:])
        else:
            path = unquote(rest)
        return "sqlite", path
    raise ValueError(
        f"Unsupported DATABASE_URL scheme: {url.split(':', 1)[0]!r} "
        "(expected postgres://, postgresql:// or sqlite://)")


def resolve_config(env=None):
    """Return (backend, target) from environment."""
    env = os.environ if env is None else env
    url = env.get("DATABASE_URL", "")
    if url.strip():
        backend, target = parse_database_url(url)
        if backend == "sqlite" and target is None:
            target = str(ROOT / "mithaq_verify.db")
        return backend, target
    return "sqlite", env.get("MITHAQ_VERIFY_DB") or str(ROOT / "mithaq_verify.db")


BACKEND, TARGET = resolve_config()


# ------------------------------------------------------------ SQL dialect
_INSERT_OR_IGNORE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+", re.I)
_INSERT_OR_REPLACE = re.compile(
    r"^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+(\w+)\s*\(([^)]*)\)", re.I)
_INSERT_TABLE = re.compile(r"^\s*INSERT\s+INTO\s+(\w+)", re.I)


def translate_sql(sql, backend):
    """Translate portable SQL to the target backend's dialect."""
    if backend != "postgres":
        return sql
    s = sql.strip()
    if s.upper().startswith("PRAGMA"):
        return "SELECT 1 WHERE 1=0"  # no-op, empty result
    m = _INSERT_OR_REPLACE.match(s)
    if m:
        table, cols = m.group(1), [c.strip() for c in m.group(2).split(",")]
        s = _INSERT_OR_REPLACE.sub(f"INSERT INTO {table}({m.group(2)})", s)
        updates = ",".join(f"{c}=EXCLUDED.{c}" for c in cols if c != "id")
        s = s.rstrip(";") + f" ON CONFLICT(id) DO UPDATE SET {updates}"
    elif _INSERT_OR_IGNORE.match(s):
        s = _INSERT_OR_IGNORE.sub("INSERT INTO ", s)
        if "ON CONFLICT" not in s.upper():
            s = s.rstrip(";") + " ON CONFLICT DO NOTHING"
    # DDL type mapping
    s = re.sub(r"\bINTEGER\s+PRIMARY\s+KEY\b", "BIGSERIAL PRIMARY KEY", s, flags=re.I)
    s = re.sub(r"\bREAL\b", "DOUBLE PRECISION", s)
    # placeholders (our SQL never embeds a literal '?' in a string)
    s = s.replace("?", "%s")
    return s


def _wants_returning_id(sql):
    m = _INSERT_TABLE.match(sql.strip())
    return bool(m) and m.group(1).lower() in ID_TABLES \
        and "RETURNING" not in sql.upper()


class Cursor:
    """Minimal DB-API cursor facade: fetchone/fetchall/iteration/lastrowid."""
    def __init__(self, raw, lastrowid=None):
        self._raw = raw
        self.lastrowid = lastrowid
        if lastrowid is None and raw is not None:
            self.lastrowid = getattr(raw, "lastrowid", None)

    @property
    def rowcount(self):
        return self._raw.rowcount if self._raw is not None else -1

    def fetchone(self):
        return self._raw.fetchone() if self._raw is not None else None

    def fetchall(self):
        return self._raw.fetchall() if self._raw is not None else []

    def __iter__(self):
        return iter(self.fetchall())


class Conn:
    """Connection facade over sqlite3 or psycopg/psycopg2."""
    def __init__(self, raw, backend, release=None):
        self._raw = raw
        self.backend = backend
        self._release = release  # callable(raw) for pooling, else close

    def execute(self, sql, params=()):
        params = tuple(params or ())
        if self.backend == "postgres":
            translated = translate_sql(sql, "postgres")
            cur = self._raw.cursor()
            if _wants_returning_id(translated):
                cur.execute(translated.rstrip(";") + " RETURNING id", params)
                row = cur.fetchone()
                return Cursor(cur, lastrowid=row["id"] if row else None)
            cur.execute(translated, params)
            return Cursor(cur)
        return Cursor(self._raw.execute(sql, params))

    def executemany(self, sql, seq_of_params):
        rows = [tuple(p) for p in seq_of_params]
        if self.backend == "postgres":
            cur = self._raw.cursor()
            cur.executemany(translate_sql(sql, "postgres"), rows)
            return Cursor(cur)
        return Cursor(self._raw.executemany(sql, rows))

    def executescript(self, script):
        if self.backend == "postgres":
            for stmt in script.split(";"):
                if stmt.strip():
                    self.execute(stmt)
        else:
            self._raw.executescript(script)

    def table_columns(self, table):
        """Existing column names — PRAGMA on SQLite, information_schema on PG."""
        if self.backend == "postgres":
            rows = self.execute(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_name=?", (table,)).fetchall()
        else:
            rows = self.execute(f"PRAGMA table_info({table})").fetchall()
        return {r["name"] for r in rows}

    def commit(self):
        self._raw.commit()

    def rollback(self):
        try:
            self._raw.rollback()
        except Exception:
            pass

    def close(self):
        if self._release is not None:
            self.rollback()
            self._release(self._raw)
        else:
            self.rollback()
            try:
                self._raw.close()
            except Exception:
                pass


# ------------------------------------------------------------- connectors
_pool = queue.Queue(maxsize=32)
_pool_lock = threading.Lock()
_pool_created = [0]


def _connect_sqlite(path):
    try:
        raw = _pool.get_nowait()
        return Conn(raw, "sqlite", release=_release_sqlite)
    except queue.Empty:
        pass
    with _pool_lock:
        if _pool_created[0] >= 32:
            raw = _pool.get(timeout=10)
            return Conn(raw, "sqlite", release=_release_sqlite)
        _pool_created[0] += 1
    raw = sqlite3.connect(path, timeout=10, check_same_thread=False)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA journal_mode=WAL")
    raw.execute("PRAGMA synchronous=NORMAL")
    raw.execute("PRAGMA busy_timeout=5000")
    raw.execute("PRAGMA foreign_keys=ON")
    raw.execute("PRAGMA cache_size=-8000")
    return Conn(raw, "sqlite", release=_release_sqlite)


def _release_sqlite(raw):
    try:
        _pool.put_nowait(raw)
    except queue.Full:
        raw.close()


def _connect_postgres(url):
    try:
        import psycopg
        from psycopg.rows import dict_row
        raw = psycopg.connect(url, row_factory=dict_row, connect_timeout=10)
        return Conn(raw, "postgres")
    except ImportError:
        pass
    try:
        import psycopg2
        import psycopg2.extras
        raw = psycopg2.connect(url, connect_timeout=10,
                               cursor_factory=psycopg2.extras.RealDictCursor)
        return Conn(raw, "postgres")
    except ImportError:
        raise RuntimeError(
            "DATABASE_URL points to Postgres but no driver is installed. "
            "Install one:  pip install 'psycopg[binary]>=3.2'  "
            "(or unset DATABASE_URL to use the SQLite default).")


def connect(backend=None, target=None):
    backend = backend or BACKEND
    target = TARGET if target is None else target
    if backend == "postgres":
        return _connect_postgres(target)
    return _connect_sqlite(target)
