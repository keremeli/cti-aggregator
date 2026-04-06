"""Tests for the statistics API endpoints."""

from __future__ import annotations

import pytest


@pytest.mark.integration
class TestStats:
    def test_structure(self, app_client):
        resp = app_client.get("/api/stats")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "total" in data
        assert "by_type" in data
        assert "by_severity" in data
        assert "by_feed" in data

    def test_counts_correct(self, app_client):
        data = app_client.get("/api/stats").get_json()
        assert data["total"] == 8
        assert data["by_type"]["ip"] == 2
        assert data["by_type"]["cve"] == 1
        assert data["by_type"]["technique"] == 1
        assert data["by_severity"]["high"] == 3

    def test_by_feed_counts(self, app_client):
        data = app_client.get("/api/stats").get_json()
        assert data["by_feed"]["feodo"] == 2
        assert data["by_feed"]["mitre_attack"] == 1


@pytest.mark.integration
class TestExtendedStats:
    def test_structure(self, app_client):
        resp = app_client.get("/api/stats/extended")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "timeline" in data
        assert "by_country" in data
        assert "by_category" in data
        assert "malware_families" in data
