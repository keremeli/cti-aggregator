"""Collector for abuse.ch Feodo Tracker (JSON, no auth)."""

from __future__ import annotations

import logging

import requests

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator
from app.utils.http import fetch

logger = logging.getLogger(__name__)

_IP_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


class FeodoCollector(BaseCollector):
    """Fetch botnet C2 IPs and domains from Feodo Tracker."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "feodo"

    def collect(self) -> list[Indicator]:
        """Fetch indicators from Feodo Tracker IP blocklist.

        Each IP entry may also contain a ``hostname`` field — those are
        emitted as separate domain indicators.  The former dedicated
        domain blocklist endpoint was removed by abuse.ch.

        Returns:
            A list of normalised Indicator instances.
        """
        logger.info("Feodo: fetching %s", _IP_URL)
        try:
            resp = fetch(_IP_URL)
        except requests.RequestException:
            logger.exception("Feodo: failed to fetch IP blocklist.")
            return []

        entries = resp.json()
        if not isinstance(entries, list):
            logger.warning("Feodo: unexpected IP response format.")
            return []

        results: list[Indicator] = []
        for entry in entries:
            try:
                ind = normalise(entry, "feodo_ip")
                if ind.value:
                    results.append(ind)
            except Exception:
                logger.debug("Feodo: skipping malformed IP entry.")

            # Extract hostname as a separate domain indicator
            hostname = entry.get("hostname")
            if hostname:
                try:
                    ind = normalise(entry, "feodo_domain")
                    if ind.value:
                        results.append(ind)
                except Exception:
                    logger.debug("Feodo: skipping malformed domain entry.")

        logger.info("Feodo: parsed %d indicators.", len(results))
        return results
