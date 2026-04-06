"""Per-feed normalisation functions.

Each function is decorated with ``@register`` so it is automatically
available to the ``normalise()`` dispatcher in ``normaliser.py``.
"""

from __future__ import annotations

import json

from app.pipeline.normaliser import now_iso, register, safe_int
from app.storage.models import Indicator

# ---------------------------------------------------------------------------
# URLhaus
# ---------------------------------------------------------------------------

_URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"


@register("urlhaus")
def _normalise_urlhaus(raw: dict) -> Indicator:
    """Normalise a URLhaus CSV row.

    Expected keys: id, dateadded, url, url_status, last_online,
    threat, tags, urlhaus_link, reporter.
    """
    return Indicator(
        value=raw.get("url", ""),
        type="url",
        source_feed="urlhaus",
        collected_at=raw.get("dateadded", "") or now_iso(),
        severity="medium",
        raw_confidence=0.7,
        threat_category=raw.get("threat", "malware"),
        raw_record=json.dumps(raw, default=str),
        source_urls=[_URLHAUS_URL],
    )


# ---------------------------------------------------------------------------
# Feodo Tracker
# ---------------------------------------------------------------------------

_FEODO_IP_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


@register("feodo_ip")
def _normalise_feodo_ip(raw: dict) -> Indicator:
    """Normalise a Feodo Tracker IP blocklist entry.

    Expected keys: ip_address, port, status, hostname, as_number,
    as_name, country, first_seen, last_online, malware.
    """
    return Indicator(
        value=raw.get("ip_address", ""),
        type="ip",
        source_feed="feodo",
        collected_at=raw.get("first_seen", now_iso()),
        severity="high",
        raw_confidence=1.0,
        threat_category="c2",
        geo_country=raw.get("country", ""),
        raw_record=json.dumps(raw, default=str),
        source_urls=[_FEODO_IP_URL],
    )


@register("feodo_domain")
def _normalise_feodo_domain(raw: dict) -> Indicator:
    """Normalise a Feodo Tracker hostname extracted from an IP entry."""
    return Indicator(
        value=raw.get("hostname", ""),
        type="domain",
        source_feed="feodo",
        collected_at=raw.get("first_seen", now_iso()),
        severity="high",
        raw_confidence=1.0,
        threat_category="c2",
        raw_record=json.dumps(raw, default=str),
        source_urls=[_FEODO_IP_URL],
    )


# ---------------------------------------------------------------------------
# MalwareBazaar
# ---------------------------------------------------------------------------

_BAZAAR_URL = "https://bazaar.abuse.ch/export/csv/recent/"


@register("malwarebazaar")
def _normalise_malwarebazaar(raw: dict) -> Indicator:
    """Normalise a MalwareBazaar CSV row.

    Severity is *high* if vendor detections >= 5, else *low*.
    """
    detections = safe_int(raw.get("vendor_intel", "0"))
    severity = "high" if detections >= 5 else "low"

    return Indicator(
        value=raw.get("sha256_hash", ""),
        type="hash",
        source_feed="malwarebazaar",
        collected_at=raw.get("first_seen_utc", now_iso()),
        severity=severity,
        raw_confidence=min(detections / 10.0, 1.0) if detections else 0.3,
        threat_category=raw.get("signature", "malware"),
        raw_record=json.dumps(raw, default=str),
        source_urls=[_BAZAAR_URL],
    )


# ---------------------------------------------------------------------------
# CISA KEV (Known Exploited Vulnerabilities)
# ---------------------------------------------------------------------------

_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


@register("cisa_kev")
def _normalise_cisa_kev(raw: dict) -> Indicator:
    """Normalise a CISA KEV catalogue entry.

    Every KEV entry is high severity — confirmed active exploitation.
    """
    return Indicator(
        value=raw.get("cveID", ""),
        type="cve",
        source_feed="cisa_kev",
        collected_at=raw.get("dateAdded", now_iso()),
        severity="high",
        raw_confidence=1.0,
        threat_category="exploited-vulnerability",
        raw_record=json.dumps(raw, default=str),
        source_urls=[_KEV_URL],
    )

