"""Shared helpers for the Flask REST API routes."""

from __future__ import annotations

import json
import sqlite3

from flask import request

from app.api.raw_extract import extract_highlights
from app.storage.db import get_connection
from config import CONFIG


def get_read_conn() -> sqlite3.Connection:
    """Return a read-only SQLite connection for API queries.

    Opens a fresh connection each call (cheap for SQLite) so Flask
    threads never share a single connection object.

    Returns:
        A configured sqlite3.Connection.
    """
    return get_connection(CONFIG["DATABASE_PATH"])


def build_filters() -> tuple[list[str], list]:
    """Build SQL WHERE clauses from query-string parameters.

    Supported params: type, severity, source, search.

    Returns:
        A tuple of (clause_list, param_list).
    """
    filters: list[str] = []
    params: list = []

    ind_type = request.args.get("type")
    if ind_type:
        filters.append("type = ?")
        params.append(ind_type)

    severity = request.args.get("severity")
    if severity:
        filters.append("severity = ?")
        params.append(severity)

    source = request.args.get("source")
    if source:
        filters.append("source_feed = ?")
        params.append(source)

    search = request.args.get("search")
    if search:
        filters.append("(value LIKE ? OR threat_category LIKE ? OR raw_record LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])

    return filters, params


_ALLOWED_GROUP_COLUMNS = frozenset({
    "type", "severity", "source_feed", "threat_category",
    "geo_country", "geo_city",
})


def group_count(conn, column: str) -> dict[str, int]:
    """Return {value: count} for a given column.

    Args:
        conn: An open SQLite connection.
        column: The column name to group by (must be whitelisted).

    Returns:
        A dict mapping column values to their counts.

    Raises:
        ValueError: If the column is not in the whitelist.
    """
    if column not in _ALLOWED_GROUP_COLUMNS:
        raise ValueError(f"Invalid group column: {column!r}")
    rows = conn.execute(
        f"SELECT {column}, COUNT(*) AS cnt FROM indicators GROUP BY {column}",
    ).fetchall()
    return {r[column]: r["cnt"] for r in rows}


def row_to_dict(row: sqlite3.Row) -> dict:
    """Convert a sqlite3.Row to a JSON-friendly dict.

    Parses source_urls from its JSON string representation.

    Args:
        row: A sqlite3.Row from the indicators table.

    Returns:
        A dictionary suitable for JSON serialisation.
    """
    d = dict(row)
    try:
        d["source_urls"] = json.loads(d.get("source_urls", "[]"))
    except (json.JSONDecodeError, TypeError):
        d["source_urls"] = []
    d["extracted"] = extract_highlights(
        d.get("source_feed", ""), d.get("raw_record", ""),
    )
    return d
