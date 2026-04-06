"""Collector for MITRE ATT&CK via TAXII 2.1 (no auth).

Uses taxii2-client to discover collections and stix2 to parse
STIX bundle objects.  Only ``attack-pattern`` objects are collected.
"""

from __future__ import annotations

import json
import logging

from app.collectors.base import BaseCollector
from app.pipeline.normaliser import normalise
from app.storage.models import Indicator

from config import CONFIG

logger = logging.getLogger(__name__)

_COLLECTION_TITLE = "Enterprise ATT&CK"


class TAXIICollector(BaseCollector):
    """Fetch ATT&CK technique indicators via the MITRE TAXII server."""

    @property
    def feed_name(self) -> str:
        """Return the feed identifier."""
        return "mitre_attack"

    def collect(self) -> list[Indicator]:
        """Fetch attack-pattern STIX objects from MITRE ATT&CK TAXII.

        Discovers the Enterprise ATT&CK collection, fetches its STIX
        bundle, and normalises ``attack-pattern`` objects.

        Returns:
            A list of normalised Indicator instances.
        """
        try:
            from taxii2client.v20 import Server as Server20
            from taxii2client.v21 import Server as Server21
        except ImportError:
            logger.error("TAXII: taxii2-client not installed.")
            return []

        collection = self._get_collection(Server21, Server20)
        if collection is None:
            return []

        return self._fetch_attack_patterns(collection)

    @staticmethod
    def _get_collection(server_v21_cls: type, server_v20_cls: type):
        """Discover the Enterprise ATT&CK collection.

        Tries direct Collection access first (for the new MITRE server),
        then falls back to Server discovery for backward compatibility.

        Args:
            server_v21_cls: The taxii2client v21 Server class.
            server_v20_cls: The taxii2client v20 Server class.

        Returns:
            A Collection object, or None if not found.
        """
        from taxii2client.v21 import Collection as Collection21

        taxii_url = CONFIG.get(
            "TAXII_SERVER_URL", "https://attack-taxii.mitre.org/api/v21"
        )

        _ENTERPRISE_ID = (
            "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019"
        )
        col_url = f"{taxii_url.rstrip('/')}/collections/{_ENTERPRISE_ID}/"
        try:
            col = Collection21(col_url)
            _ = col.get_objects(limit=1)
            logger.info("TAXII: connected directly to '%s'", col_url)
            return col
        except Exception:
            logger.debug("TAXII: direct collection access failed, trying discovery.")

        for server_cls in (server_v21_cls, server_v20_cls):
            try:
                server = server_cls(taxii_url)
                for api_root in server.api_roots:
                    for c in api_root.collections:
                        if _COLLECTION_TITLE.lower() in c.title.lower():
                            logger.info("TAXII: found collection '%s'", c.title)
                            return c
            except Exception:
                logger.debug("TAXII: %s discovery failed, trying next.", server_cls)

        logger.error("TAXII: could not find '%s' collection.", _COLLECTION_TITLE)
        return None

    @staticmethod
    def _fetch_attack_patterns(collection) -> list[Indicator]:
        """Fetch and normalise attack-pattern objects from a STIX collection.

        Args:
            collection: A taxii2-client Collection object.

        Returns:
            A list of normalised Indicator instances.
        """
        try:
            objects: list[dict] = []
            kwargs: dict = {}
            while True:
                bundle = collection.get_objects(**kwargs)
                if isinstance(bundle, dict):
                    objects.extend(bundle.get("objects", []))
                elif hasattr(bundle, "get"):
                    objects.extend(bundle.get("objects", []))
                if not isinstance(bundle, dict) or not bundle.get("more"):
                    break
                next_id = bundle.get("next")
                if not next_id:
                    break
                kwargs = {"next": next_id}
                logger.debug("TAXII: fetching next page (next=%s)", next_id)
        except Exception:
            logger.exception("TAXII: failed to fetch objects.")
            return []

        results: list[Indicator] = []
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            raw = dict(obj) if not isinstance(obj, dict) else obj
            try:
                ind = normalise(raw, "mitre_attack")
                if ind.value:
                    results.append(ind)
            except Exception:
                logger.debug("TAXII: skipping object %s", obj.get("id"))

        logger.info("TAXII: parsed %d attack-pattern indicators.", len(results))
        return results
