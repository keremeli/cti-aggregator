"""Tests for the alerting notification buffer and flush logic."""

from __future__ import annotations

from unittest.mock import patch

from tests.conftest import make_indicator

from app.alerting import notifier


class TestCheckAndAlert:
    def setup_method(self):
        """Clear the alert buffer before each test."""
        notifier._buffer.clear()

    def test_disabled_does_nothing(self):
        ind = make_indicator(severity="high")
        with patch.dict(notifier.CONFIG, {"ALERTING_ENABLED": False, "ALERT_SEVERITIES": ["high"]}):
            notifier.check_and_alert(ind)
        assert len(notifier._buffer) == 0

    def test_severity_not_in_threshold(self):
        ind = make_indicator(severity="low")
        with patch.dict(notifier.CONFIG, {"ALERTING_ENABLED": True, "ALERT_SEVERITIES": ["high"]}):
            notifier.check_and_alert(ind)
        assert len(notifier._buffer) == 0

    def test_adds_to_buffer(self):
        ind = make_indicator(severity="high")
        with patch.dict(notifier.CONFIG, {"ALERTING_ENABLED": True, "ALERT_SEVERITIES": ["high"]}), \
             patch.object(notifier, "_ensure_timer"):
            notifier.check_and_alert(ind)
        assert len(notifier._buffer["high"]) == 1


class TestFlushAlerts:
    def setup_method(self):
        notifier._buffer.clear()

    def test_sends_email_when_configured(self):
        ind = make_indicator(severity="high")
        notifier._buffer["high"].append(ind)

        with patch.dict(notifier.CONFIG, {
            "ALERT_EMAIL_TO": "test@example.com",
            "SMTP_HOST": "smtp.example.com",
            "SLACK_WEBHOOK_URL": "",
        }), \
             patch("app.alerting.channels.send_email_digest") as mock_email, \
             patch("app.alerting.channels.send_slack_digest") as mock_slack:
            notifier.flush_alerts()

        mock_email.assert_called_once()
        mock_slack.assert_not_called()

    def test_sends_slack_when_configured(self):
        ind = make_indicator(severity="high")
        notifier._buffer["high"].append(ind)

        with patch.dict(notifier.CONFIG, {
            "ALERT_EMAIL_TO": "",
            "SMTP_HOST": "",
            "SLACK_WEBHOOK_URL": "https://hooks.slack.com/test",
        }), \
             patch("app.alerting.channels.send_email_digest") as mock_email, \
             patch("app.alerting.channels.send_slack_digest") as mock_slack:
            notifier.flush_alerts()

        mock_email.assert_not_called()
        mock_slack.assert_called_once()

    def test_clears_buffer_after_flush(self):
        notifier._buffer["high"].append(make_indicator(severity="high"))

        with patch.dict(notifier.CONFIG, {
            "ALERT_EMAIL_TO": "",
            "SMTP_HOST": "",
            "SLACK_WEBHOOK_URL": "",
        }):
            notifier.flush_alerts()

        assert len(notifier._buffer) == 0
