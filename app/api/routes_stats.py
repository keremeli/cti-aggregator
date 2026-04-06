"""Extended statistics API — timeline, geographic, category, and malware data."""

from __future__ import annotations

from collections import Counter

from flask import Blueprint, Response, jsonify

from app.api.helpers import get_read_conn
from app.api.raw_extract import extract_malware

stats_bp = Blueprint("stats", __name__)


@stats_bp.route("/api/stats/extended", methods=["GET"])
def extended_stats() -> Response:
    """Return rich analytics data for dashboard charts.

    Returns JSON with: timeline (30 days), by_country (top 15),
    by_category (top 10), malware_families (top 15).
    """
    conn = get_read_conn()

    timeline = _query_timeline(conn)
    by_country = _query_top(conn, "geo_country", 15)
    by_category = _query_top(conn, "threat_category", 10)
    malware = _query_malware_families(conn)

    conn.close()
    return jsonify({
        "timeline": timeline,
        "by_country": by_country,
        "by_category": by_category,
        "malware_families": malware,
    })


def _query_timeline(conn) -> list[dict[str, str | int]]:
    """Return indicator counts per day for the last 30 days.

    Args:
        conn: An open SQLite connection.

    Returns:
        A list of {day, count} dicts ordered chronologically.
    """
    rows = conn.execute(
        """
        SELECT DATE(collected_at) AS day, COUNT(*) AS cnt
        FROM indicators
        WHERE collected_at >= date('now', '-30 days')
        GROUP BY day ORDER BY day
        """,
    ).fetchall()
    return [{"day": r["day"], "count": r["cnt"]} for r in rows if r["day"]]


_ALLOWED_TOP_COLUMNS = frozenset({
    "type", "severity", "source_feed", "threat_category",
    "geo_country", "geo_city",
})


def _query_top(conn, column: str, limit: int) -> dict[str, int]:
    """Return the top N values for a column by count.

    Args:
        conn: An open SQLite connection.
        column: The column to aggregate (must be whitelisted).
        limit: Maximum number of entries to return.

    Returns:
        A dict mapping values to counts.

    Raises:
        ValueError: If the column is not in the whitelist.
    """
    if column not in _ALLOWED_TOP_COLUMNS:
        raise ValueError(f"Invalid column: {column!r}")
    rows = conn.execute(
        f"SELECT {column}, COUNT(*) AS cnt FROM indicators "
        f"WHERE {column} != '' GROUP BY {column} ORDER BY cnt DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {r[column]: r["cnt"] for r in rows}


def _query_malware_families(conn) -> dict[str, int]:
    """Extract and count malware families from raw_record JSON.

    Scans the most recent 5000 indicators from malware-oriented feeds
    and aggregates family names.

    Args:
        conn: An open SQLite connection.

    Returns:
        A dict mapping malware family names to counts (top 15).
    """
    rows = conn.execute(
        """
        SELECT source_feed, raw_record FROM indicators
        WHERE source_feed IN ('feodo', 'malwarebazaar', 'urlhaus')
        ORDER BY collected_at DESC LIMIT 5000
        """,
    ).fetchall()

    counter: Counter[str] = Counter()
    _skip = {"", "n/a", "none"}
    canonical: dict[str, str] = {}
    for row in rows:
        name = extract_malware(row["source_feed"], row["raw_record"])
        if not name or name.lower() in _skip:
            continue
        key = name.lower()
        if key not in canonical:
            canonical[key] = name
        counter[canonical[key]] += 1

    return dict(counter.most_common(15))
