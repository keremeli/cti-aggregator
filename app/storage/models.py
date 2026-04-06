"""Unified indicator data model for the CTI Feed Aggregator."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field


@dataclass
class Indicator:
    """A single threat-intelligence indicator in the unified schema.

    Attributes:
        value: The indicator itself (IP, domain, URL, hash, or email).
        type: One of 'ip', 'domain', 'url', 'hash', 'email'.
        source_feed: Name of the feed that produced this indicator.
        collected_at: ISO-8601 timestamp of collection.
        severity: One of 'high', 'medium', 'low'.
        raw_confidence: Confidence score from the source (0.0 – 1.0).
        threat_category: Category such as 'c2', 'phishing', 'malware'.
        geo_country: Country from GeoIP lookup (IP indicators only).
        geo_city: City from GeoIP lookup (IP indicators only).
        whois_registrar: WHOIS registrar (domain indicators only).
        whois_created: WHOIS creation date (domain indicators only).
        raw_record: Original record serialised as a JSON string.
        source_urls: All feed URLs that reported this indicator.
        id: Database primary key, set on insert.
    """

    value: str
    type: str
    source_feed: str
    collected_at: str
    severity: str = "low"
    raw_confidence: float = 0.0
    threat_category: str = ""
    geo_country: str = ""
    geo_city: str = ""
    whois_registrar: str = ""
    whois_created: str = ""
    raw_record: str = ""
    source_urls: list[str] = field(default_factory=list)
    id: int | None = None

    def to_dict(self) -> dict:
        """Serialise the indicator to a dictionary suitable for JSON output."""
        return {
            "id": self.id,
            "value": self.value,
            "type": self.type,
            "source_feed": self.source_feed,
            "collected_at": self.collected_at,
            "severity": self.severity,
            "raw_confidence": self.raw_confidence,
            "threat_category": self.threat_category,
            "geo_country": self.geo_country,
            "geo_city": self.geo_city,
            "whois_registrar": self.whois_registrar,
            "whois_created": self.whois_created,
            "raw_record": self.raw_record,
            "source_urls": self.source_urls,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Indicator:
        """Create an Indicator from a sqlite3.Row object."""
        return cls(
            id=row["id"],
            value=row["value"],
            type=row["type"],
            source_feed=row["source_feed"],
            collected_at=row["collected_at"],
            severity=row["severity"],
            raw_confidence=row["raw_confidence"],
            threat_category=row["threat_category"],
            geo_country=row["geo_country"],
            geo_city=row["geo_city"],
            whois_registrar=row["whois_registrar"],
            whois_created=row["whois_created"],
            raw_record=row["raw_record"],
            source_urls=json.loads(row["source_urls"]),
        )
