"""Flask REST API routes for the CTI Feed Aggregator."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, Response, jsonify, request, send_from_directory

from app.api.helpers import build_filters, get_read_conn, group_count, row_to_dict

api_bp = Blueprint("api", __name__)

_DASHBOARD_DIR = str(Path(__file__).resolve().parent.parent.parent / "dashboard")


@api_bp.route("/")
def serve_dashboard() -> Response:
    """Serve the single-page dashboard HTML."""
    return send_from_directory(_DASHBOARD_DIR, "index.html")


@api_bp.route("/dashboard.js")
def serve_dashboard_js() -> Response:
    """Serve the dashboard JavaScript file."""
    return send_from_directory(_DASHBOARD_DIR, "dashboard.js")


# ------------------------------------------------------------------
# GET /api/indicators  (paginated, filterable)
# ------------------------------------------------------------------

@api_bp.route("/api/indicators", methods=["GET"])
def list_indicators() -> Response:
    """Return a paginated, filterable list of indicators.

    Query params: page, per_page, type, severity, source, search.
    """
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(200, max(1, request.args.get("per_page", 50, type=int)))

    filters, params = build_filters()
    offset = (page - 1) * per_page

    conn = get_read_conn()
    where = f"WHERE {' AND '.join(filters)}" if filters else ""

    total = conn.execute(
        f"SELECT COUNT(*) AS cnt FROM indicators {where}", params,
    ).fetchone()["cnt"]

    rows = conn.execute(
        f"SELECT * FROM indicators {where} "
        f"ORDER BY collected_at DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()

    items = [row_to_dict(r) for r in rows]
    conn.close()

    return jsonify({
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": (total + per_page - 1) // per_page,
        "items": items,
    })


# ------------------------------------------------------------------
# GET /api/indicators/<id>
# ------------------------------------------------------------------

@api_bp.route("/api/indicators/<int:indicator_id>", methods=["GET"])
def get_indicator(indicator_id: int) -> Response | tuple[Response, int]:
    """Return a single indicator by its database ID."""
    conn = get_read_conn()
    row = conn.execute(
        "SELECT * FROM indicators WHERE id = ?", (indicator_id,),
    ).fetchone()
    conn.close()

    if row is None:
        return jsonify({"error": "Indicator not found"}), 404
    return jsonify(row_to_dict(row))


# ------------------------------------------------------------------
# GET /api/stats
# ------------------------------------------------------------------

@api_bp.route("/api/stats", methods=["GET"])
def get_stats() -> Response:
    """Return aggregate statistics (counts by type, severity, feed)."""
    conn = get_read_conn()
    total = conn.execute("SELECT COUNT(*) AS cnt FROM indicators").fetchone()["cnt"]

    by_type = group_count(conn, "type")
    by_severity = group_count(conn, "severity")
    by_feed = group_count(conn, "source_feed")

    conn.close()
    return jsonify({
        "total": total,
        "by_type": by_type,
        "by_severity": by_severity,
        "by_feed": by_feed,
    })


# ------------------------------------------------------------------
# GET /api/feed-runs
# ------------------------------------------------------------------

@api_bp.route("/api/feed-runs", methods=["GET"])
def list_feed_runs() -> Response:
    """Return recent feed-run history (last 50 runs)."""
    conn = get_read_conn()
    rows = conn.execute(
        "SELECT * FROM feed_runs ORDER BY started_at DESC LIMIT 50",
    ).fetchall()
    conn.close()
    return jsonify({"items": [dict(r) for r in rows]})
