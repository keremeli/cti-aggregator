"""Collector for abuse.ch URLhaus recent URLs (CSV, no auth)."""

from __future__ import annotations

import csv
import io
import logging
import zipfile

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator
from app.utils.http import fetch

logger = logging.getLogger(__name__)

_URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"


class URLhausCollector(BaseCollector):
    """Fetch recent malicious URLs from URLhaus CSV export."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "urlhaus"

    def collect(self) -> list[Indicator]:
        """Fetch and normalise indicators from the URLhaus recent-URLs CSV.

        The endpoint returns a CSV (sometimes ZIP-wrapped) with comment lines
        starting with ``#``.  Each data row is parsed into a dict keyed by the
        header and passed through the normaliser.

        Returns:
            A list of normalised Indicator instances.
        """
        logger.info("URLhaus: fetching %s", _URLHAUS_CSV_URL)
        response = fetch(_URLHAUS_CSV_URL)

        text = self._decode_response(response)
        return self._parse_csv(text)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_response(response) -> str:
        """Decode the response body, handling optional ZIP wrapping.

        Args:
            response: The raw HTTP response from URLhaus.

        Returns:
            The CSV text as a string.
        """
        content_type = response.headers.get("Content-Type", "")
        if "zip" in content_type or response.content[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
                name = zf.namelist()[0]
                return zf.read(name).decode("utf-8", errors="replace")
        return response.text

    @staticmethod
    def _parse_csv(text: str) -> list[Indicator]:
        """Parse URLhaus CSV text into a list of Indicators.

        Lines beginning with ``#`` are comments.  The first non-comment
        line is treated as the header.

        Args:
            text: Raw CSV content.

        Returns:
            A list of normalised Indicator instances.
        """
        lines = [
            line for line in text.splitlines()
            if line.strip() and not line.startswith("#")
        ]
        if not lines:
            logger.warning("URLhaus: CSV contained no data rows.")
            return []

        header = [
            "id", "dateadded", "url", "url_status",
            "last_online", "threat", "tags", "urlhaus_link", "reporter",
        ]

        indicators: list[Indicator] = []
        reader = csv.DictReader(lines, fieldnames=header)
        for row in reader:
            try:
                ind = normalise(dict(row), "urlhaus")
                if ind.value:
                    indicators.append(ind)
            except Exception:
                logger.debug("URLhaus: skipping malformed row: %s", row)

        logger.info("URLhaus: parsed %d indicators.", len(indicators))
        return indicators
