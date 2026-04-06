"""Tests for the settings and control API endpoints."""

from __future__ import annotations

import pytest

from config import CONFIG


@pytest.mark.integration
class TestGetSettings:
    def test_returns_expected_keys(self, app_client):
        resp = app_client.get("/api/settings")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "collect_interval_minutes" in data
        assert "alerting_enabled" in data
        assert "feeds" in data
        assert "mitre_attack" in data["feeds"]


@pytest.mark.integration
class TestTriggerCollect:
    def test_invalid_feed_returns_400(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": "nonexistent"})
        assert resp.status_code == 400
        assert "Invalid feed name" in resp.get_json()["error"]

    def test_valid_feed_returns_200(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": "urlhaus"})
        assert resp.status_code == 200
        assert resp.get_json()["status"] == "ok"

    def test_empty_feed_triggers_all(self, app_client):
        resp = app_client.post("/api/collect", json={"feed": ""})
        assert resp.status_code == 200

    def test_no_queue_returns_503(self, app_client):
        # Temporarily remove the write queue
        app_client.application.config["write_queue"] = None
        resp = app_client.post("/api/collect", json={"feed": ""})
        assert resp.status_code == 503


@pytest.mark.integration
class TestSchedulerStatus:
    def test_returns_empty_jobs_without_scheduler(self, app_client):
        resp = app_client.get("/api/scheduler/status")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["jobs"] == []


@pytest.mark.integration
class TestSecurityHeaders:
    def test_security_headers_present(self, app_client):
        resp = app_client.get("/api/stats")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers
