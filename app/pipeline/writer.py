"""Single-writer thread that consumes indicators from a queue and writes to SQLite.

After persisting each indicator, it is forwarded to the enrichment queue
so that slow GeoIP/WHOIS lookups happen asynchronously without blocking
collection or storage.
"""

from __future__ import annotations

import logging
import queue
import sqlite3
import threading

from app.storage.models import Indicator

logger = logging.getLogger(__name__)

# Enrichment queue — filled by the writer, drained by the enricher thread.
enrich_queue: queue.Queue = queue.Queue()


def _writer_loop(conn: sqlite3.Connection, write_queue: queue.Queue) -> None:
    """Continuously pull indicators from the queue and write them to the DB.

    This function runs in a dedicated daemon thread.  It is the **only**
    code path that writes to SQLite, ensuring single-writer concurrency.

    Blocks on queue.get() — when an Indicator arrives it is upserted into
    the database.  A ``None`` sentinel shuts the loop down gracefully.

    Args:
        conn: The SQLite connection (owned exclusively by this thread).
        write_queue: A queue.Queue of Indicator instances to persist.
    """
    from app.alerting.notifier import check_and_alert
    from app.storage.db import record_feed_run, upsert_indicator

    logger.info("Writer loop running — waiting for indicators.")
    while True:
        try:
            item = write_queue.get()
            if item is None:
                logger.info("Writer loop received shutdown sentinel.")
                break
            if isinstance(item, Indicator):
                upsert_indicator(conn, item)
                logger.debug("Wrote indicator: %s (%s)", item.value, item.type)
                check_and_alert(item)
                # Forward to background enrichment
                enrich_queue.put(item)
            elif isinstance(item, dict) and item.get("_type") == "feed_run":
                record_feed_run(
                    conn,
                    feed_name=item["feed_name"],
                    started_at=item["started_at"],
                    finished_at=item.get("finished_at"),
                    indicator_count=item.get("indicator_count", 0),
                    status=item.get("status", "error"),
                )
                logger.debug("Recorded feed run: %s", item["feed_name"])
        except Exception:
            logger.exception("Writer loop error — skipping item.")


def _enricher_loop(db_path: str) -> None:
    """Background thread that enriches stored indicators with GeoIP/WHOIS.

    Opens its own read-write SQLite connection to update enrichment fields
    after the indicator has already been persisted.

    Args:
        db_path: Path to the SQLite database file.
    """
    from app.pipeline.enricher import enrich
    from app.storage.db import get_connection

    conn = get_connection(db_path)
    logger.info("Enricher loop running — processing indicators in background.")

    while True:
        try:
            item = enrich_queue.get()
            if item is None:
                break
            if not isinstance(item, Indicator):
                continue
            # Skip types that have no enrichment
            if item.type not in ("ip", "domain"):
                continue

            enrich(item)

            # Only update if enrichment produced data
            if item.geo_country or item.geo_city or item.whois_registrar or item.whois_created:
                conn.execute(
                    """UPDATE indicators
                       SET geo_country = ?, geo_city = ?,
                           whois_registrar = ?, whois_created = ?
                       WHERE value = ? AND type = ?""",
                    (item.geo_country, item.geo_city,
                     item.whois_registrar, item.whois_created,
                     item.value, item.type),
                )
                conn.commit()
                logger.debug("Enriched: %s (%s)", item.value, item.type)
        except Exception:
            logger.exception("Enricher loop error — skipping item.")


def start_writer_thread(
    conn: sqlite3.Connection, write_queue: queue.Queue
) -> threading.Thread:
    """Start the background writer thread.

    Args:
        conn: An open SQLite connection for exclusive write use.
        write_queue: The shared queue that collectors push indicators into.

    Returns:
        The started daemon Thread.
    """
    thread = threading.Thread(
        target=_writer_loop,
        args=(conn, write_queue),
        name="db-writer",
        daemon=True,
    )
    thread.start()
    logger.info("Writer thread started.")
    return thread


def start_enricher_thread(db_path: str) -> threading.Thread:
    """Start the background enrichment thread.

    Args:
        db_path: Path to the SQLite database file.

    Returns:
        The started daemon Thread.
    """
    thread = threading.Thread(
        target=_enricher_loop,
        args=(db_path,),
        name="bg-enricher",
        daemon=True,
    )
    thread.start()
    logger.info("Enricher thread started.")
    return thread
