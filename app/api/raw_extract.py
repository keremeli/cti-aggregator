"""Extract human-readable context fields from raw_record JSON strings.

Each feed stores different fields in its raw_record.  This module maps
feed names to the keys worth surfacing and provides helpers to extract
them without touching the database schema.
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

# (json_key, display_label) — dot-notation for nested access
FEED_FIELDS: dict[str, list[tuple[str, str]]] = {
    "urlhaus": [
        ("tags", "Tags"), ("url_status", "URL Status"), ("reporter", "Reporter"),
    ],
    "feodo": [
        ("malware", "Malware"), ("port", "Port"), ("status", "Status"),
        ("hostname", "Hostname"), ("as_number", "ASN"), ("as_name", "AS Name"),
        ("last_online", "Last Online"),
    ],
    "malwarebazaar": [
        ("signature", "Malware"), ("file_type", "File Type"),
        ("md5_hash", "MD5"), ("sha1_hash", "SHA-1"),
        ("clamav", "ClamAV"), ("vtpercent", "VT Detection %"),
    ],
    "otx": [
        ("pulse.name", "Pulse Name"), ("pulse.tags", "Tags"), ("is_active", "Active"),
    ],
    "misp_circl": [
        ("_event_info", "Event"), ("comment", "Comment"),
    ],
    "cisa_kev": [
        ("vendorProject", "Vendor"), ("product", "Product"),
        ("vulnerabilityName", "Vulnerability"), ("shortDescription", "Description"),
        ("requiredAction", "Required Action"), ("dueDate", "Due Date"),
        ("knownRansomwareCampaignUse", "Ransomware Use"), ("cwes", "CWEs"),
    ],
    "mitre_attack": [
        ("name", "Technique"), ("description", "Description"),
    ],
}


def _deep_get(obj: dict, dotted_key: str) -> Any:
    """Traverse nested dicts using dot-separated keys."""
    for part in dotted_key.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


def extract_highlights(source_feed: str, raw_json: str) -> dict[str, str]:
    """Return labelled context fields from a raw_record JSON string.

    Args:
        source_feed: The indicator's source_feed value.
        raw_json: The raw_record JSON string.

    Returns:
        An ordered dict of {display_label: value_string}.
    """
    fields = FEED_FIELDS.get(source_feed)
    if not fields or not raw_json:
        return {}
    try:
        raw = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return {}

    result: dict[str, str] = {}
    for key, label in fields:
        val = _deep_get(raw, key)
        if val is None or val == "" or val == "n/a":
            continue
        if isinstance(val, list):
            val = ", ".join(str(v) for v in val) if val else None
        if val:
            result[label] = str(val)[:300]
    return result


def extract_malware(source_feed: str, raw_json: str) -> str:
    """Return a malware family name from a raw_record, or empty string.

    Args:
        source_feed: The indicator's source_feed value.
        raw_json: The raw_record JSON string.

    Returns:
        A malware family name, or empty string.
    """
    try:
        raw = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return ""

    if source_feed == "feodo":
        return str(raw.get("malware", ""))
    if source_feed == "malwarebazaar":
        return str(raw.get("signature", ""))
    if source_feed == "urlhaus":
        tags = raw.get("tags", "")
        if not tags:
            return ""
        # First tag is usually the malware family; skip generic ones
        _SKIP = {
            "elf", "exe", "dll", "doc", "js", "vbs", "ps1", "bat", "sh",
            "32-bit", "64-bit", "arm", "mips", "mipsel", "x86", "x86_64",
            "n/a", "", "ua-wget", "ua-curl",
        }
        for tag in tags.split(","):
            tag = tag.strip()
            if tag.lower() not in _SKIP:
                return tag
        return ""
    return ""
