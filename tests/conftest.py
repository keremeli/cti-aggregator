"""Shared fixtures for the CTI Aggregator test suite."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile

import pytest

# Ensure config is importable without .env side effects.
os.environ.setdefault("DATABASE_PATH", ":memory:")

from app.storage.db import init_schema
from app.storage.models import Indicator
from app.storage.queries import upsert_indicator
from config import CONFIG


@pytest.fixture()
def db_conn():
    """Yield an in-memory SQLite connection with the schema initialised."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    yield conn
    conn.close()


@pytest.fixture()
def db_file(tmp_path):
    """Create a temporary SQLite file and return its path (for API tests)."""
    path = str(tmp_path / "test.db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    conn.close()
    return path


def make_indicator(**overrides) -> Indicator:
    """Factory that builds an Indicator with sensible defaults."""
    defaults = dict(
        value="10.0.0.1",
        type="ip",
        source_feed="test_feed",
        collected_at="2025-01-01T00:00:00+00:00",
        severity="low",
        raw_confidence=0.5,
        threat_category="malware",
        geo_country="",
        geo_city="",
        whois_registrar="",
        whois_created="",
        raw_record="{}",
        source_urls=["https://example.com"],
    )
    defaults.update(overrides)
    return Indicator(**defaults)


@pytest.fixture()
def sample_indicator():
    """Return the make_indicator factory."""
    return make_indicator


@pytest.fixture()
def seeded_db(db_file):
    """Seed a temp DB file with diverse indicators and return the path."""
    conn = sqlite3.connect(db_file)
    conn.row_factory = sqlite3.Row
    indicators = [
        make_indicator(value="10.0.0.1", type="ip", severity="high", source_feed="feodo", threat_category="c2"),
        make_indicator(value="10.0.0.2", type="ip", severity="high", source_feed="feodo", threat_category="c2"),
        make_indicator(value="evil.com", type="domain", severity="medium", source_feed="otx", threat_category="phishing"),
        make_indicator(value="http://bad.com/mal", type="url", severity="medium", source_feed="urlhaus", threat_category="malware"),
        make_indicator(value="abc123hash", type="hash", severity="low", source_feed="malwarebazaar", threat_category="malware"),
        make_indicator(value="CVE-2024-1234", type="cve", severity="high", source_feed="cisa_kev", threat_category="exploited-vulnerability"),
        make_indicator(value="T1059", type="technique", severity="low", source_feed="mitre_attack", threat_category="execution"),
        make_indicator(value="test@evil.com", type="email", severity="low", source_feed="otx", threat_category="phishing"),
    ]
    for ind in indicators:
        upsert_indicator(conn, ind)
    conn.close()
    return db_file


@pytest.fixture()
def app_client(seeded_db):
    """Return a Flask test client backed by the seeded DB."""
    original_path = CONFIG["DATABASE_PATH"]
    CONFIG["DATABASE_PATH"] = seeded_db

    from main import create_app

    app = create_app()
    app.config["TESTING"] = True
    # Provide a write_queue stub for endpoints that need it
    import queue
    app.config["write_queue"] = queue.Queue()
    app.config["scheduler"] = None

    with app.test_client() as client:
        yield client

    CONFIG["DATABASE_PATH"] = original_path
