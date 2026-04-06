"""Collector for MISP CIRCL OSINT feed (public, uses pymisp)."""

from __future__ import annotations

import json
import logging

import requests

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator
from app.utils.http import fetch

logger = logging.getLogger(__name__)

_MANIFEST_URL = "https://www.circl.lu/doc/misp/feed-osint/manifest.json"
_EVENT_BASE = "https://www.circl.lu/doc/misp/feed-osint/"
_MAX_EVENTS = 10


class MISPCollector(BaseCollector):
    """Fetch indicators from the CIRCL OSINT MISP feed."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "misp_circl"

    def collect(self) -> list[Indicator]:
        """Download recent MISP events and extract attributes as indicators.

        The CIRCL feed publishes a ``manifest.json`` listing event UUIDs.
        Each event is fetched individually (limited to ``_MAX_EVENTS``
        most recent) and its attributes are normalised.

        Returns:
            A list of normalised Indicator instances.
        """
        logger.info("MISP: fetching manifest from %s", _MANIFEST_URL)
        try:
            resp = fetch(_MANIFEST_URL)
            manifest = resp.json()
        except Exception:
            logger.exception("MISP: failed to fetch manifest.")
            return []

        event_ids = self._recent_event_ids(manifest)
        indicators: list[Indicator] = []
        for eid in event_ids:
            indicators.extend(self._fetch_event(eid))

        logger.info("MISP: collected %d indicators total.", len(indicators))
        return indicators

    @staticmethod
    def _recent_event_ids(manifest: dict) -> list[str]:
        """Return the most recent event UUIDs from the manifest.

        Args:
            manifest: The parsed manifest.json dict (UUID → metadata).

        Returns:
            A list of event UUID strings, newest first.
        """
        items = sorted(
            manifest.items(),
            key=lambda kv: kv[1].get("timestamp", "0"),
            reverse=True,
        )
        return [uuid for uuid, _ in items[:_MAX_EVENTS]]

    @staticmethod
    def _fetch_event(event_uuid: str) -> list[Indicator]:
        """Download a single MISP event and normalise its attributes.

        Args:
            event_uuid: The UUID of the event to fetch.

        Returns:
            A list of normalised Indicator instances.
        """
        url = f"{_EVENT_BASE}{event_uuid}.json"
        try:
            resp = fetch(url)
            event = resp.json().get("Event", resp.json())
        except Exception:
            logger.warning("MISP: failed to fetch event %s", event_uuid)
            return []

        results: list[Indicator] = []
        for attr in event.get("Attribute", []):
            attr["_event_info"] = event.get("info", "")
            try:
                ind = normalise(attr, "misp")
                if ind.value:
                    results.append(ind)
            except Exception:
                logger.debug("MISP: skipping attribute %s", attr.get("value"))
        return results
