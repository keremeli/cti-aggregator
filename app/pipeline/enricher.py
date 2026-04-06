"""Enrichment layer — adds GeoIP and WHOIS data to indicators.

GeoIP uses the local MaxMind GeoLite2-City.mmdb database.
WHOIS queries are cached in-memory so repeated lookups for the same domain
do not hammer the network.
"""

from __future__ import annotations

import logging
from functools import lru_cache

from app.storage.models import Indicator
from config import CONFIG

logger = logging.getLogger(__name__)

# Suppress noisy ERROR-level logs from python-whois (socket failures on
# Windows when port 43 is blocked are expected and handled gracefully).
logging.getLogger("whois.whois").setLevel(logging.CRITICAL)

# ---------------------------------------------------------------------------
# GeoIP (local mmdb)
# ---------------------------------------------------------------------------

_geoip_reader = None
_geoip_initialised = False


def _get_geoip_reader():
    """Lazily open the MaxMind database once.

    Returns:
        A geoip2.database.Reader, or None if the file is missing.
    """
    global _geoip_reader, _geoip_initialised
    if _geoip_initialised:
        return _geoip_reader
    _geoip_initialised = True
    try:
        import geoip2.database
        _geoip_reader = geoip2.database.Reader(CONFIG["GEOIP_DB_PATH"])
        logger.info("GeoIP database loaded: %s", CONFIG["GEOIP_DB_PATH"])
    except Exception:
        logger.warning(
            "GeoIP database not available at %s — geo enrichment disabled.",
            CONFIG["GEOIP_DB_PATH"],
        )
    return _geoip_reader


def enrich_geoip(indicator: Indicator) -> Indicator:
    """Add geo_country and geo_city from MaxMind GeoLite2 for IP indicators.

    If the mmdb file is missing or the IP is not found, the indicator is
    returned unchanged (no crash).

    Args:
        indicator: An Indicator whose type is 'ip'.

    Returns:
        The same Indicator with geo_country and geo_city populated.
    """
    if indicator.type != "ip":
        return indicator
    reader = _get_geoip_reader()
    if reader is None:
        return indicator
    try:
        resp = reader.city(indicator.value)
        indicator.geo_country = resp.country.iso_code or ""
        indicator.geo_city = resp.city.name or ""
    except Exception:
        logger.debug("GeoIP lookup failed for %s", indicator.value)
    return indicator


# ---------------------------------------------------------------------------
# WHOIS (network, cached)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=2048)
def _whois_lookup(domain: str) -> tuple[str, str]:
    """Run a WHOIS query and return (registrar, creation_date).

    Results are cached so the same domain is only queried once per process.

    Args:
        domain: The domain name to look up.

    Returns:
        A tuple of (registrar, creation_date) as strings.
    """
    try:
        import whois
        w = whois.whois(domain)
        registrar = w.registrar or ""
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        created_str = str(created) if created else ""
        return str(registrar), created_str
    except Exception:
        logger.debug("WHOIS lookup failed for %s", domain)
        return "", ""


def enrich_whois(indicator: Indicator) -> Indicator:
    """Add whois_registrar and whois_created for domain indicators.

    Network errors are caught — the indicator is returned unchanged on failure.

    Args:
        indicator: An Indicator whose type is 'domain'.

    Returns:
        The same Indicator with whois_registrar and whois_created populated.
    """
    if indicator.type != "domain":
        return indicator
    registrar, created = _whois_lookup(indicator.value)
    indicator.whois_registrar = registrar
    indicator.whois_created = created
    return indicator


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------


def enrich(indicator: Indicator) -> Indicator:
    """Run all applicable enrichments on an indicator.

    CVE-type indicators are returned unchanged — GeoIP and WHOIS do
    not apply to vulnerability identifiers.

    Args:
        indicator: Any Indicator instance.

    Returns:
        The enriched Indicator (mutated in place and also returned).
    """
    if indicator.type == "cve":
        return indicator
    enrich_geoip(indicator)
    enrich_whois(indicator)
    return indicator
