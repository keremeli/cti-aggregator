"""Alerting — batched notifications for indicators matching a severity threshold.

Alerts are **disabled by default**.  The user enables them via the dashboard
Settings panel by choosing which severity levels to notify on and configuring
at least one channel (email or Slack).

Indicators are accumulated in a thread-safe buffer.  A background timer
flushes the buffer every 60 seconds and sends a single digest message.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict

from app.storage.models import Indicator
from config import CONFIG

logger = logging.getLogger(__name__)

_buffer: dict[str, list[Indicator]] = defaultdict(list)
_lock = threading.Lock()
_timer: threading.Timer | None = None
_FLUSH_INTERVAL = 60


def check_and_alert(indicator: Indicator) -> None:
    """Add an indicator to the alert buffer if it matches the threshold.

    Called by the writer thread after each successful upsert.
    Does nothing when alerting is disabled (the default).

    Args:
        indicator: The just-persisted Indicator to evaluate.
    """
    if not CONFIG.get("ALERTING_ENABLED", False):
        return

    threshold: list[str] = CONFIG.get("ALERT_SEVERITIES", [])
    if indicator.severity not in threshold:
        return

    with _lock:
        _buffer[indicator.severity].append(indicator)
        _ensure_timer()


def flush_alerts() -> None:
    """Send batched digest and clear the buffer.

    Called by the background timer.  Collects all buffered indicators,
    groups them by severity, and sends a single email / Slack message.
    """
    with _lock:
        if not _buffer:
            return
        snapshot = dict(_buffer)
        _buffer.clear()

    total = sum(len(v) for v in snapshot.values())
    if total == 0:
        return

    logger.info("Flushing alert digest: %d indicators.", total)

    from app.alerting.channels import send_email_digest, send_slack_digest

    if CONFIG.get("ALERT_EMAIL_TO") and CONFIG.get("SMTP_HOST"):
        send_email_digest(snapshot, total)

    if CONFIG.get("SLACK_WEBHOOK_URL"):
        send_slack_digest(snapshot, total)


def _ensure_timer() -> None:
    """Start the flush timer if not already running (call under _lock)."""
    global _timer
    if _timer is not None and _timer.is_alive():
        return
    _timer = threading.Timer(_FLUSH_INTERVAL, flush_alerts)
    _timer.daemon = True
    _timer.start()
