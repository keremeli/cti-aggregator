"""Tests for database storage — schema, upsert, deduplication, feed runs."""

from __future__ import annotations

import json

import pytest

from tests.conftest import make_indicator

from app.storage.queries import record_feed_run, upsert_indicator


@pytest.mark.integration
class TestSchema:
    def test_tables_created(self, db_conn):
        tables = db_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
        ).fetchall()
        names = [r["name"] for r in tables]
        assert "indicators" in names
        assert "feed_runs" in names

    def test_indexes_created(self, db_conn):
        indexes = db_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'",
        ).fetchall()
        names = {r["name"] for r in indexes}
        assert "idx_indicators_type" in names
        assert "idx_indicators_severity" in names
        assert "idx_indicators_source_feed" in names
        assert "idx_indicators_collected_at" in names


@pytest.mark.integration
class TestUpsert:
    def test_inserts_new_indicator(self, db_conn):
        ind = make_indicator(value="10.0.0.1", type="ip")
        upsert_indicator(db_conn, ind)
        row = db_conn.execute("SELECT * FROM indicators").fetchone()
        assert row["value"] == "10.0.0.1"
        assert row["type"] == "ip"

    def test_dedup_same_value_type(self, db_conn):
        ind1 = make_indicator(value="evil.com", type="domain", severity="low")
        ind2 = make_indicator(value="evil.com", type="domain", severity="high")
        upsert_indicator(db_conn, ind1)
        upsert_indicator(db_conn, ind2)
        count = db_conn.execute("SELECT COUNT(*) AS cnt FROM indicators").fetchone()["cnt"]
        assert count == 1
        row = db_conn.execute("SELECT severity FROM indicators").fetchone()
        assert row["severity"] == "high"  # overwritten by second upsert

    def test_different_type_not_deduped(self, db_conn):
        ind1 = make_indicator(value="example.com", type="domain")
        ind2 = make_indicator(value="example.com", type="url")
        upsert_indicator(db_conn, ind1)
        upsert_indicator(db_conn, ind2)
        count = db_conn.execute("SELECT COUNT(*) AS cnt FROM indicators").fetchone()["cnt"]
        assert count == 2

    def test_merges_source_urls(self, db_conn):
        ind1 = make_indicator(value="1.2.3.4", type="ip", source_urls=["http://a"])
        ind2 = make_indicator(value="1.2.3.4", type="ip", source_urls=["http://b"])
        upsert_indicator(db_conn, ind1)
        upsert_indicator(db_conn, ind2)
        row = db_conn.execute("SELECT source_urls FROM indicators").fetchone()
        urls = sorted(json.loads(row["source_urls"]))
        assert urls == ["http://a", "http://b"]

    def test_preserves_enrichment_update(self, db_conn):
        ind1 = make_indicator(value="5.5.5.5", type="ip", geo_country="US")
        ind2 = make_indicator(value="5.5.5.5", type="ip", geo_country="DE")
        upsert_indicator(db_conn, ind1)
        upsert_indicator(db_conn, ind2)
        row = db_conn.execute("SELECT geo_country FROM indicators").fetchone()
        assert row["geo_country"] == "DE"


@pytest.mark.integration
class TestFeedRuns:
    def test_record_feed_run(self, db_conn):
        record_feed_run(db_conn, "test_feed", "2025-01-01T00:00:00", "2025-01-01T00:01:00", 42, "success")
        row = db_conn.execute("SELECT * FROM feed_runs").fetchone()
        assert row["feed_name"] == "test_feed"
        assert row["indicator_count"] == 42
        assert row["status"] == "success"

    def test_multiple_feed_runs(self, db_conn):
        for feed in ("urlhaus", "feodo", "otx"):
            record_feed_run(db_conn, feed, "2025-01-01T00:00:00", "2025-01-01T00:01:00", 10, "success")
        count = db_conn.execute("SELECT COUNT(*) AS cnt FROM feed_runs").fetchone()["cnt"]
        assert count == 3
