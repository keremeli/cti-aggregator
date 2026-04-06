"""Alert delivery channels — email and Slack digest senders."""

from __future__ import annotations

import logging
import smtplib
from email.mime.text import MIMEText

import requests

from app.storage.models import Indicator
from config import CONFIG

logger = logging.getLogger(__name__)


def send_email_digest(by_severity: dict[str, list[Indicator]], total: int) -> None:
    """Send a single email summarising all buffered indicators.

    Args:
        by_severity: Dict mapping severity to list of Indicators.
        total: Total indicator count across all severities.
    """
    subject = f"[CTI ALERT] {total} new indicator(s) detected"
    body = _format_digest(by_severity, total)

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = CONFIG.get("SMTP_USER", "cti-aggregator@localhost")
    msg["To"] = CONFIG["ALERT_EMAIL_TO"]

    try:
        with smtplib.SMTP(CONFIG["SMTP_HOST"], CONFIG["SMTP_PORT"], timeout=15) as srv:
            if CONFIG.get("SMTP_USER") and CONFIG.get("SMTP_PASSWORD"):
                srv.starttls()
                srv.login(CONFIG["SMTP_USER"], CONFIG["SMTP_PASSWORD"])
            srv.sendmail(msg["From"], [CONFIG["ALERT_EMAIL_TO"]], msg.as_string())
        logger.info("Email digest sent to %s.", CONFIG["ALERT_EMAIL_TO"])
    except Exception:
        logger.exception("Failed to send email digest.")


def send_slack_digest(by_severity: dict[str, list[Indicator]], total: int) -> None:
    """Post a single Slack message summarising all buffered indicators.

    Args:
        by_severity: Dict mapping severity to list of Indicators.
        total: Total indicator count across all severities.
    """
    lines = [f"*{total} new indicator(s) detected*\n"]
    for sev in ("high", "medium", "low"):
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"*{sev.upper()}* ({len(items)}):")
        for ind in items[:5]:
            lines.append(f"  `{ind.value}` — {ind.source_feed} ({ind.threat_category})")
        if len(items) > 5:
            lines.append(f"  _...and {len(items) - 5} more_")
    lines.append("\nOpen the dashboard to review all indicators.")

    try:
        requests.post(
            CONFIG["SLACK_WEBHOOK_URL"], json={"text": "\n".join(lines)}, timeout=10,
        ).raise_for_status()
        logger.info("Slack digest sent.")
    except Exception:
        logger.exception("Failed to send Slack digest.")


def _format_digest(by_severity: dict[str, list[Indicator]], total: int) -> str:
    """Format a plain-text email digest.

    Args:
        by_severity: Dict mapping severity to list of Indicators.
        total: Total indicator count.

    Returns:
        A human-readable plain-text string.
    """
    lines = [
        "CTI FEED AGGREGATOR — ALERT DIGEST",
        f"{total} new indicator(s) matching your alert threshold.\n",
    ]
    for sev in ("high", "medium", "low"):
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"--- {sev.upper()} ({len(items)}) ---")
        for ind in items[:10]:
            lines.append(f"  {ind.type:6s}  {ind.value[:60]}  ({ind.source_feed})")
        if len(items) > 10:
            lines.append(f"  ...and {len(items) - 10} more")
        lines.append("")
    lines.append("Open the dashboard to review all indicators.")
    return "\n".join(lines)
