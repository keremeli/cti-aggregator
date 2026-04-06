"""Collector for the CISA Known Exploited Vulnerabilities catalogue (JSON, no auth)."""

from __future__ import annotations

import logging

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator
from app.utils.http import fetch
from config import CONFIG

logger = logging.getLogger(__name__)

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CISAKEVCollector(BaseCollector):
    """Fetch actively exploited CVEs from the CISA KEV catalogue."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "cisa_kev"

    def collect(self) -> list[Indicator]:
        """Fetch and normalise the full CISA KEV catalogue.

        Skips gracefully when ``CISA_KEV_ENABLED`` is False.  The JSON
        contains a top-level ``vulnerabilities`` array with one entry
        per CVE.

        Returns:
            A list of normalised Indicator instances.
        """
        if not CONFIG.get("CISA_KEV_ENABLED", True):
            logger.info("CISA KEV: disabled via config — skipping.")
            return []

        logger.info("CISA KEV: fetching %s", _KEV_URL)
        resp = fetch(_KEV_URL)
        data = resp.json()

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            logger.warning("CISA KEV: no vulnerabilities found in response.")
            return []

        indicators: list[Indicator] = []
        for entry in vulns:
            try:
                ind = normalise(entry, "cisa_kev")
                if ind.value:
                    indicators.append(ind)
            except Exception:
                logger.debug(
                    "CISA KEV: skipping malformed entry: %s",
                    entry.get("cveID", "unknown"),
                )

        logger.info("CISA KEV: parsed %d indicators.", len(indicators))
        return indicators
