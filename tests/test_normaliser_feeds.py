"""Tests for core feed normalisers (urlhaus, feodo, malwarebazaar, cisa_kev)."""

from __future__ import annotations

import json

from app.pipeline.normaliser import normalise


# ---- URLhaus ----

class TestURLhaus:
    def test_basic(self):
        raw = {"url": "http://evil.com/malware.exe", "dateadded": "2025-01-15",
               "threat": "malware_download", "tags": "elf"}
        ind = normalise(raw, "urlhaus")
        assert ind.value == "http://evil.com/malware.exe"
        assert ind.type == "url"
        assert ind.severity == "medium"
        assert ind.raw_confidence == 0.7
        assert ind.source_feed == "urlhaus"

    def test_missing_url_defaults_empty(self):
        ind = normalise({}, "urlhaus")
        assert ind.value == ""

    def test_dateadded_fallback(self):
        ind = normalise({"dateadded": ""}, "urlhaus")
        # Should fall back to now_iso() — just verify it's a non-empty string
        assert ind.collected_at != ""

    def test_raw_record_is_valid_json(self):
        raw = {"url": "http://x.com", "threat": "test"}
        ind = normalise(raw, "urlhaus")
        parsed = json.loads(ind.raw_record)
        assert parsed["url"] == "http://x.com"


# ---- Feodo ----

class TestFeodo:
    def test_ip_basic(self):
        raw = {"ip_address": "1.2.3.4", "first_seen": "2025-01-01",
               "country": "DE", "malware": "Dridex"}
        ind = normalise(raw, "feodo_ip")
        assert ind.value == "1.2.3.4"
        assert ind.type == "ip"
        assert ind.severity == "high"
        assert ind.threat_category == "c2"
        assert ind.geo_country == "DE"

    def test_domain_from_hostname(self):
        raw = {"hostname": "evil.example.com", "first_seen": "2025-02-01",
               "ip_address": "1.2.3.4"}
        ind = normalise(raw, "feodo_domain")
        assert ind.value == "evil.example.com"
        assert ind.type == "domain"
        assert ind.severity == "high"
        assert ind.source_feed == "feodo"


# ---- MalwareBazaar ----

class TestMalwareBazaar:
    def test_high_severity(self):
        raw = {"sha256_hash": "a" * 64, "vendor_intel": "10",
               "first_seen_utc": "2025-01-01", "signature": "Emotet"}
        ind = normalise(raw, "malwarebazaar")
        assert ind.severity == "high"
        assert ind.raw_confidence == 1.0
        assert ind.type == "hash"

    def test_low_severity(self):
        raw = {"sha256_hash": "b" * 64, "vendor_intel": "2",
               "first_seen_utc": "2025-01-01", "signature": "Unknown"}
        ind = normalise(raw, "malwarebazaar")
        assert ind.severity == "low"
        assert ind.raw_confidence == 0.2

    def test_zero_detections(self):
        raw = {"sha256_hash": "c" * 64, "vendor_intel": "0"}
        ind = normalise(raw, "malwarebazaar")
        assert ind.severity == "low"
        assert ind.raw_confidence == 0.3

    def test_non_numeric_vendor_intel(self):
        raw = {"sha256_hash": "d" * 64, "vendor_intel": "N/A"}
        ind = normalise(raw, "malwarebazaar")
        assert ind.severity == "low"
        assert ind.raw_confidence == 0.3


# ---- CISA KEV ----

class TestCISAKEV:
    def test_basic(self):
        raw = {"cveID": "CVE-2024-1234", "dateAdded": "2024-06-01",
               "vendorProject": "Apache", "product": "HTTP Server"}
        ind = normalise(raw, "cisa_kev")
        assert ind.value == "CVE-2024-1234"
        assert ind.type == "cve"
        assert ind.severity == "high"
        assert ind.raw_confidence == 1.0
        assert ind.threat_category == "exploited-vulnerability"

    def test_value_is_cveid(self):
        raw = {"cveID": "CVE-2023-9999"}
        ind = normalise(raw, "cisa_kev")
        assert ind.value == "CVE-2023-9999"
