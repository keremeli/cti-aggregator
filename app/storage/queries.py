"""SQLite write helpers — upsert indicators and record feed runs."""

from __future__ import annotations

import json
import logging
import sqlite3

from app.storage.models import Indicator

logger = logging.getLogger(__name__)


def upsert_indicator(conn: sqlite3.Connection, indicator: Indicator) -> None:
    """Insert an indicator or update it if (value, type) already exists.

    On conflict the severity, confidence, enrichment fields, and raw_record
    are overwritten with the newer data.  source_urls are merged (set-union)
    so every reporting feed is preserved.

    Args:
        conn: An open SQLite connection (used by the single writer thread).
        indicator: The Indicator to persist.
    """
    source_json = json.dumps(indicator.source_urls)

    row = conn.execute(
        "SELECT source_urls FROM indicators WHERE value = ? AND type = ?",
        (indicator.value, indicator.type),
    ).fetchone()

    if row is not None:
        existing: list[str] = json.loads(row["source_urls"])
        merged = list(set(existing) | set(indicator.source_urls))
        source_json = json.dumps(merged)

    conn.execute(
        """
        INSERT INTO indicators
            (value, type, source_feed, collected_at, severity,
             raw_confidence, threat_category, geo_country, geo_city,
             whois_registrar, whois_created, raw_record, source_urls)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(value, type) DO UPDATE SET
            source_feed     = excluded.source_feed,
            collected_at    = excluded.collected_at,
            severity        = excluded.severity,
            raw_confidence  = excluded.raw_confidence,
            threat_category = excluded.threat_category,
            geo_country     = excluded.geo_country,
            geo_city        = excluded.geo_city,
            whois_registrar = excluded.whois_registrar,
            whois_created   = excluded.whois_created,
            raw_record      = excluded.raw_record,
            source_urls     = ?
        """,
        (
            indicator.value, indicator.type, indicator.source_feed,
            indicator.collected_at, indicator.severity, indicator.raw_confidence,
            indicator.threat_category, indicator.geo_country, indicator.geo_city,
            indicator.whois_registrar, indicator.whois_created,
            indicator.raw_record, source_json, source_json,
        ),
    )
    conn.commit()


def record_feed_run(
    conn: sqlite3.Connection,
    feed_name: str,
    started_at: str,
    finished_at: str | None,
    indicator_count: int,
    status: str,
) -> None:
    """Insert a record tracking when a collector ran and its result.

    Args:
        conn: An open SQLite connection.
        feed_name: Name of the feed (e.g. 'urlhaus', 'feodo').
        started_at: ISO-8601 timestamp when the run started.
        finished_at: ISO-8601 timestamp when the run finished, or None.
        indicator_count: Number of indicators collected in this run.
        status: One of 'running', 'success', 'error'.
    """
    conn.execute(
        """
        INSERT INTO feed_runs (feed_name, started_at, finished_at, indicator_count, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        (feed_name, started_at, finished_at, indicator_count, status),
    )
    conn.commit()
