"""Extended per-feed normalisation functions (OTX, MISP, MITRE ATT&CK).

Imported by ``normaliser.py`` so all decorators self-register.
"""

from __future__ import annotations

import json

from app.pipeline.normaliser import now_iso, register
from app.storage.models import Indicator

# ---------------------------------------------------------------------------
# OTX (AlienVault)
# ---------------------------------------------------------------------------

_OTX_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"

_OTX_TYPE_MAP: dict[str, str] = {
    "IPv4": "ip", "IPv6": "ip",
    "domain": "domain", "hostname": "domain",
    "URL": "url",
    "FileHash-SHA256": "hash", "FileHash-MD5": "hash", "FileHash-SHA1": "hash",
    "email": "email",
}


@register("otx")
def _normalise_otx(raw: dict) -> Indicator:
    """Normalise an OTX pulse indicator object.

    Expected keys: indicator, type, created, pulse (author, tags).
    Severity is *medium* for verified authors, *low* otherwise.
    """
    otx_type = raw.get("type", "")
    ind_type = _OTX_TYPE_MAP.get(otx_type, "other")
    pulse = raw.get("pulse", {})
    is_verified = pulse.get("author", {}).get("is_verified", False)

    return Indicator(
        value=raw.get("indicator", ""),
        type=ind_type,
        source_feed="otx",
        collected_at=raw.get("created", now_iso()),
        severity="medium" if is_verified else "low",
        raw_confidence=0.8 if is_verified else 0.4,
        threat_category=_otx_category(pulse),
        raw_record=json.dumps(raw, default=str),
        source_urls=[_OTX_URL],
    )


def _otx_category(pulse: dict) -> str:
    """Derive a threat category from OTX pulse tags."""
    tags = [t.lower() for t in pulse.get("tags", [])]
    for keyword, cat in [
        ("c2", "c2"), ("botnet", "c2"), ("phish", "phishing"),
        ("ransom", "ransomware"), ("malware", "malware"),
    ]:
        if any(keyword in t for t in tags):
            return cat
    return "unknown"


# ---------------------------------------------------------------------------
# MISP CIRCL OSINT
# ---------------------------------------------------------------------------

_MISP_URL = "https://www.circl.lu/doc/misp/feed-osint/"

_MISP_TYPE_MAP: dict[str, str] = {
    "ip-src": "ip", "ip-dst": "ip",
    "domain": "domain", "hostname": "domain",
    "url": "url", "link": "url",
    "md5": "hash", "sha1": "hash", "sha256": "hash",
    "email-src": "email", "email-dst": "email",
}


@register("misp")
def _normalise_misp(raw: dict) -> Indicator:
    """Normalise a MISP event attribute.

    Expected keys: value, type, timestamp, to_ids, category.
    ``_event_info`` is injected by the collector for context.
    """
    misp_type = raw.get("type", "")
    ind_type = _MISP_TYPE_MAP.get(misp_type, "other")
    confidence = 0.8 if raw.get("to_ids", False) else 0.5
    severity = "medium" if confidence >= 0.7 else "low"

    return Indicator(
        value=raw.get("value", ""),
        type=ind_type,
        source_feed="misp_circl",
        collected_at=raw.get("timestamp", now_iso()),
        severity=severity,
        raw_confidence=confidence,
        threat_category=raw.get("category", "unknown"),
        raw_record=json.dumps(raw, default=str),
        source_urls=[_MISP_URL],
    )


# ---------------------------------------------------------------------------
# MITRE ATT&CK (TAXII / STIX)
# ---------------------------------------------------------------------------

_TAXII_URL = "https://attack-taxii.mitre.org/api/v21"


@register("mitre_attack")
def _normalise_mitre(raw: dict) -> Indicator:
    """Normalise a MITRE ATT&CK STIX object.

    The raw dict is a serialised STIX SDO.  We extract the name,
    external references, and kill-chain phases.
    """
    ext_refs = raw.get("external_references", [])
    mitre_id = ""
    for ref in ext_refs:
        if ref.get("source_name") == "mitre-attack":
            mitre_id = ref.get("external_id", "")
            break

    value = mitre_id or raw.get("name", raw.get("id", ""))
    phases = raw.get("kill_chain_phases", [])
    category = phases[0].get("phase_name", "unknown") if phases else "unknown"

    return Indicator(
        value=value,
        type="technique",
        source_feed="mitre_attack",
        collected_at=raw.get("created", now_iso()),
        severity="low",
        raw_confidence=1.0,
        threat_category=category,
        raw_record=json.dumps(raw, default=str),
        source_urls=[_TAXII_URL],
    )
