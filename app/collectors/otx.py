"""Collector for AlienVault OTX pulses (JSON, requires API key)."""

from __future__ import annotations

import logging
import time

import requests

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator
from app.utils.http import get_session
from config import CONFIG

logger = logging.getLogger(__name__)

_OTX_BASE = "https://otx.alienvault.com/api/v1"
_MAX_PAGES = 5


class OTXCollector(BaseCollector):
    """Fetch indicators from AlienVault OTX subscribed pulses."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "otx"

    def collect(self) -> list[Indicator]:
        """Fetch indicators from OTX subscribed pulses.

        Paginates up to ``_MAX_PAGES`` pages.  Skips gracefully when
        the API key is not configured.

        Returns:
            A list of normalised Indicator instances.
        """
        api_key = CONFIG.get("OTX_API_KEY", "")
        if not api_key:
            logger.warning("OTX: no API key configured — skipping.")
            return []

        headers = {"X-OTX-API-KEY": api_key}
        indicators: list[Indicator] = []
        url = f"{_OTX_BASE}/pulses/subscribed"

        for page in range(1, _MAX_PAGES + 1):
            logger.info("OTX: fetching page %d", page)
            try:
                session = get_session()
                resp = session.get(
                    url, headers=headers,
                    params={"page": page}, timeout=30,
                )
                resp.raise_for_status()
            except requests.RequestException:
                logger.exception("OTX: request failed on page %d.", page)
                break

            data = resp.json()
            pulses = data.get("results", [])
            if not pulses:
                break

            for pulse in pulses:
                indicators.extend(self._indicators_from_pulse(pulse))

            if not data.get("next"):
                break
            time.sleep(1)

        logger.info("OTX: collected %d indicators total.", len(indicators))
        return indicators

    @staticmethod
    def _indicators_from_pulse(pulse: dict) -> list[Indicator]:
        """Extract and normalise indicators from a single OTX pulse.

        Args:
            pulse: A pulse dict from the OTX API.

        Returns:
            A list of normalised Indicator instances.
        """
        results: list[Indicator] = []
        for ioc in pulse.get("indicators", []):
            ioc["pulse"] = {
                "author": pulse.get("author", {}),
                "tags": pulse.get("tags", []),
                "name": pulse.get("name", ""),
            }
            try:
                ind = normalise(ioc, "otx")
                if ind.value:
                    results.append(ind)
            except Exception:
                logger.debug("OTX: skipping malformed indicator.")
        return results
