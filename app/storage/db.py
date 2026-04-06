"""SQLite database connection and schema initialisation."""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

# Re-export write helpers so existing imports keep working.
from app.storage.queries import record_feed_run, upsert_indicator  # noqa: F401


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open (or create) the SQLite database and configure it for the app.

    Enables WAL mode for concurrent reads while the writer thread writes,
    and sets the row factory so queries return dict-like Row objects.

    Args:
        db_path: Filesystem path to the SQLite database file.

    Returns:
        A configured sqlite3.Connection.
    """
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS indicators (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    value           TEXT    NOT NULL,
    type            TEXT    NOT NULL,
    source_feed     TEXT    NOT NULL,
    collected_at    TEXT    NOT NULL,
    severity        TEXT    NOT NULL DEFAULT 'low',
    raw_confidence  REAL    NOT NULL DEFAULT 0.0,
    threat_category TEXT    NOT NULL DEFAULT '',
    geo_country     TEXT    NOT NULL DEFAULT '',
    geo_city        TEXT    NOT NULL DEFAULT '',
    whois_registrar TEXT    NOT NULL DEFAULT '',
    whois_created   TEXT    NOT NULL DEFAULT '',
    raw_record      TEXT    NOT NULL DEFAULT '',
    source_urls     TEXT    NOT NULL DEFAULT '[]',
    UNIQUE(value, type)
);

CREATE INDEX IF NOT EXISTS idx_indicators_type
    ON indicators(type);
CREATE INDEX IF NOT EXISTS idx_indicators_severity
    ON indicators(severity);
CREATE INDEX IF NOT EXISTS idx_indicators_source_feed
    ON indicators(source_feed);
CREATE INDEX IF NOT EXISTS idx_indicators_collected_at
    ON indicators(collected_at);

CREATE TABLE IF NOT EXISTS feed_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name       TEXT    NOT NULL,
    started_at      TEXT    NOT NULL,
    finished_at     TEXT,
    indicator_count INTEGER NOT NULL DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT 'running'
);
"""


def init_schema(conn: sqlite3.Connection) -> None:
    """Create the indicators and feed_runs tables if they do not exist.

    Args:
        conn: An open SQLite connection.
    """
    conn.executescript(_SCHEMA_SQL)
    logger.info("Database schema initialised.")
