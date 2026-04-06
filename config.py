"""Configuration loader for the CTI Feed Aggregator.

Reads all settings from environment variables with sensible defaults.
Call load_dotenv() in main.py before importing this module for local dev.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _bool(value: str) -> bool:
    """Convert a string environment variable to a boolean."""
    return value.strip().lower() in ("1", "true", "yes")


def _parse_list(value: str) -> list[str]:
    """Convert a comma-separated string to a list of stripped values."""
    return [v.strip() for v in value.split(",") if v.strip()]


def load_config() -> dict:
    """Load configuration from environment variables.

    Returns:
        dict with all application settings, type-coerced where needed.
    """
    return {
        # Flask
        "FLASK_HOST": os.environ.get("FLASK_HOST", "0.0.0.0"),
        "FLASK_PORT": int(os.environ.get("FLASK_PORT", "5000")),
        "FLASK_DEBUG": _bool(os.environ.get("FLASK_DEBUG", "false")),
        # Database
        "DATABASE_PATH": str(
            BASE_DIR / os.environ.get("DATABASE_PATH", "data/cti.db")
        ),
        # GeoIP
        "GEOIP_DB_PATH": str(
            BASE_DIR / os.environ.get("GEOIP_DB_PATH", "data/GeoLite2-City.mmdb")
        ),
        # AlienVault OTX
        "OTX_API_KEY": os.environ.get("OTX_API_KEY", ""),
        # MISP
        "MISP_URL": os.environ.get(
            "MISP_URL", "https://www.circl.lu/doc/misp/feed-osint/"
        ),
        "MISP_KEY": os.environ.get("MISP_KEY", ""),
        # TAXII / ATT&CK
        "TAXII_SERVER_URL": os.environ.get(
            "TAXII_SERVER_URL", "https://attack-taxii.mitre.org/api/v21"
        ),
        # CISA KEV
        "CISA_KEV_ENABLED": _bool(os.environ.get("CISA_KEV_ENABLED", "true")),
        # Scheduler
        "COLLECT_INTERVAL_MINUTES": int(
            os.environ.get("COLLECT_INTERVAL_MINUTES", "60")
        ),
        # Alerting
        "ALERTING_ENABLED": _bool(os.environ.get("ALERTING_ENABLED", "false")),
        "ALERT_SEVERITIES": _parse_list(os.environ.get("ALERT_SEVERITIES", "high")),
        # Email alerting
        "SMTP_HOST": os.environ.get("SMTP_HOST", ""),
        "SMTP_PORT": int(os.environ.get("SMTP_PORT", "587")),
        "SMTP_USER": os.environ.get("SMTP_USER", ""),
        "SMTP_PASSWORD": os.environ.get("SMTP_PASSWORD", ""),
        "ALERT_EMAIL_TO": os.environ.get("ALERT_EMAIL_TO", ""),
        # Slack alerting
        "SLACK_WEBHOOK_URL": os.environ.get("SLACK_WEBHOOK_URL", ""),
        # Logging
        "LOG_LEVEL": os.environ.get("LOG_LEVEL", "INFO"),
    }


CONFIG: dict = load_config()
