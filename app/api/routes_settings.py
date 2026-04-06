"""Settings and control API routes — schedule, alerts, manual collection."""

from __future__ import annotations

import logging
import threading

from flask import Blueprint, current_app, jsonify, request

from config import CONFIG

logger = logging.getLogger(__name__)

settings_bp = Blueprint("settings", __name__)
# Available feed names for the UI
_FEED_NAMES = [
    "urlhaus", "feodo", "malwarebazaar", "otx", "misp_circl", "mitre_attack", "cisa_kev",
]


@settings_bp.route("/api/settings", methods=["GET"])
def get_settings():
    """Return current runtime configuration (safe subset)."""
    return jsonify({
        "collect_interval_minutes": CONFIG["COLLECT_INTERVAL_MINUTES"],
        "alerting_enabled": CONFIG.get("ALERTING_ENABLED", False),
        "alert_severities": CONFIG.get("ALERT_SEVERITIES", ["high"]),
        "alert_email_to": CONFIG.get("ALERT_EMAIL_TO", ""),
        "smtp_configured": bool(CONFIG.get("SMTP_HOST")),
        "slack_configured": bool(CONFIG.get("SLACK_WEBHOOK_URL")),
        "geoip_configured": bool(CONFIG.get("GEOIP_DB_PATH")),
        "otx_configured": bool(CONFIG.get("OTX_API_KEY")),
        "feeds": _FEED_NAMES,
    })


@settings_bp.route("/api/settings", methods=["PUT"])
def update_settings():
    """Update runtime configuration from a JSON body."""
    data = request.get_json(silent=True) or {}

    interval = data.get("collect_interval_minutes")
    if interval is not None:
        interval = max(1, int(interval))
        CONFIG["COLLECT_INTERVAL_MINUTES"] = interval
        _reschedule_jobs(interval)

    email = data.get("alert_email_to")
    if email is not None:
        CONFIG["ALERT_EMAIL_TO"] = email

    webhook = data.get("slack_webhook_url")
    if webhook is not None:
        CONFIG["SLACK_WEBHOOK_URL"] = webhook

    alerting = data.get("alerting_enabled")
    if alerting is not None:
        CONFIG["ALERTING_ENABLED"] = bool(alerting)

    severities = data.get("alert_severities")
    if severities is not None:
        CONFIG["ALERT_SEVERITIES"] = [s for s in severities if s in ("high", "medium", "low")]

    logger.info("Settings updated via API.")
    return jsonify({"status": "ok"})


@settings_bp.route("/api/collect", methods=["POST"])
def trigger_collect():
    """Trigger an immediate collection run in a background thread."""
    data = request.get_json(silent=True) or {}
    feed = data.get("feed", "")

    if feed and feed not in _FEED_NAMES:
        return jsonify({"error": "Invalid feed name"}), 400

    write_queue = current_app.config.get("write_queue")

    if write_queue is None:
        return jsonify({"error": "Write queue not available"}), 503

    thread = threading.Thread(
        target=_run_collection,
        args=(write_queue, feed),
        name="manual-collect",
        daemon=True,
    )
    thread.start()

    label = feed if feed else "all feeds"
    logger.info("Collection triggered: %s", label)
    return jsonify({"status": "ok", "message": f"Collection triggered: {label}"})


@settings_bp.route("/api/scheduler/status", methods=["GET"])
def scheduler_status():
    """Return status of all scheduled jobs."""
    scheduler = current_app.config.get("scheduler")
    if scheduler is None:
        return jsonify({"jobs": []})

    jobs = []
    for job in scheduler.get_jobs():
        jobs.append({
            "id": job.id,
            "name": job.name,
            "next_run": str(job.next_run_time) if job.next_run_time else None,
            "interval_minutes": CONFIG["COLLECT_INTERVAL_MINUTES"],
        })
    return jsonify({"jobs": jobs})


def _reschedule_jobs(new_interval: int) -> None:
    """Update the interval on all scheduled collector jobs.

    Args:
        new_interval: New interval in minutes.
    """
    from apscheduler.triggers.interval import IntervalTrigger

    scheduler = current_app.config.get("scheduler")
    if scheduler is None:
        return
    for job in scheduler.get_jobs():
        job.reschedule(trigger=IntervalTrigger(minutes=new_interval, jitter=30))
    logger.info("Rescheduled all jobs to %d min interval.", new_interval)

def _run_collection(write_queue, feed_name: str) -> None:
    """Run collection for one or all feeds (called in background thread)."""
    from app.collectors.cisa_kev import CISAKEVCollector
    from app.collectors.feodo import FeodoCollector
    from app.collectors.malwarebazaar import MalwareBazaarCollector
    from app.collectors.misp_feed import MISPCollector
    from app.collectors.otx import OTXCollector
    from app.collectors.taxii_attack import TAXIICollector
    from app.collectors.urlhaus import URLhausCollector

    collectors = [
        URLhausCollector(), FeodoCollector(), MalwareBazaarCollector(),
        OTXCollector(), MISPCollector(), TAXIICollector(), CISAKEVCollector(),
    ]
    if feed_name:
        for c in collectors:
            if c.feed_name == feed_name:
                c.run(write_queue)
                return
        logger.warning("Unknown feed: %s", feed_name)
    else:
        for c in collectors:
            c.run(write_queue)
