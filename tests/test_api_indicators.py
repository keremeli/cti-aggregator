"""Tests for the indicators REST API endpoints."""

from __future__ import annotations

import pytest


@pytest.mark.integration
class TestListIndicators:
    def test_returns_200(self, app_client):
        resp = app_client.get("/api/indicators")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "items" in data
        assert "total" in data
        assert "page" in data

    def test_pagination(self, app_client):
        resp = app_client.get("/api/indicators?per_page=3&page=1")
        data = resp.get_json()
        assert data["per_page"] == 3
        assert len(data["items"]) == 3
        assert data["total"] == 8  # seeded_db has 8 indicators

    def test_page_2(self, app_client):
        resp = app_client.get("/api/indicators?per_page=3&page=2")
        data = resp.get_json()
        assert data["page"] == 2
        assert len(data["items"]) == 3

    def test_filter_by_type(self, app_client):
        resp = app_client.get("/api/indicators?type=ip")
        data = resp.get_json()
        assert all(item["type"] == "ip" for item in data["items"])
        assert data["total"] == 2

    def test_filter_by_severity(self, app_client):
        resp = app_client.get("/api/indicators?severity=high")
        data = resp.get_json()
        assert all(item["severity"] == "high" for item in data["items"])
        assert data["total"] == 3  # 2 feodo IPs + 1 CVE

    def test_filter_by_source(self, app_client):
        resp = app_client.get("/api/indicators?source=feodo")
        data = resp.get_json()
        assert all(item["source_feed"] == "feodo" for item in data["items"])
        assert data["total"] == 2

    def test_search(self, app_client):
        resp = app_client.get("/api/indicators?search=CVE")
        data = resp.get_json()
        assert data["total"] >= 1
        assert any("CVE" in item["value"] for item in data["items"])

    def test_per_page_capped_at_200(self, app_client):
        resp = app_client.get("/api/indicators?per_page=999")
        data = resp.get_json()
        assert data["per_page"] == 200


@pytest.mark.integration
class TestGetIndicator:
    def test_by_id(self, app_client):
        resp = app_client.get("/api/indicators/1")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "value" in data
        assert "type" in data

    def test_not_found(self, app_client):
        resp = app_client.get("/api/indicators/9999")
        assert resp.status_code == 404


@pytest.mark.integration
class TestFeedRuns:
    def test_list_feed_runs(self, app_client):
        resp = app_client.get("/api/feed-runs")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "items" in data
