"""Security-focused tests — input validation, SQL injection prevention, XSS."""

from __future__ import annotations

import pytest

from app.api.helpers import _ALLOWED_GROUP_COLUMNS, group_count
from app.api.routes_stats import _ALLOWED_TOP_COLUMNS


class TestSQLInjectionPrevention:
    """Verify that dynamic SQL column names are whitelisted."""

    def test_group_count_rejects_invalid_column(self, db_conn):
        with pytest.raises(ValueError, match="Invalid group column"):
            group_count(db_conn, "1; DROP TABLE indicators; --")

    def test_group_count_accepts_valid_columns(self, db_conn):
        for col in _ALLOWED_GROUP_COLUMNS:
            result = group_count(db_conn, col)
            assert isinstance(result, dict)

    def test_query_top_rejects_invalid_column(self):
        assert "1; DROP TABLE" not in _ALLOWED_TOP_COLUMNS


class TestInputValidation:
    """Verify API input validation."""

    def test_collect_rejects_invalid_feed(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": "<script>alert(1)</script>"})
        assert resp.status_code == 400

    def test_collect_rejects_sql_in_feed(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": "'; DROP TABLE indicators;--"})
        assert resp.status_code == 400

    def test_collect_accepts_valid_feed(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": "urlhaus"})
        assert resp.status_code == 200

    def test_collect_accepts_empty_feed(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": ""})
        assert resp.status_code == 200


class TestSecurityHeaders:
    def test_x_content_type_options(self, app_client):
        resp = app_client.get("/api/stats")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"

    def test_x_frame_options(self, app_client):
        resp = app_client.get("/api/stats")
        assert resp.headers.get("X-Frame-Options") == "DENY"

    def test_content_security_policy(self, app_client):
        resp = app_client.get("/api/stats")
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "script-src" in csp
