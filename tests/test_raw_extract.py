"""Tests for raw_record extraction helpers."""

from __future__ import annotations

import json

from app.api.raw_extract import extract_highlights, extract_malware


class TestExtractHighlights:
    def test_urlhaus(self):
        raw = json.dumps({"tags": "elf,emotet", "url_status": "online", "reporter": "abuse_ch"})
        result = extract_highlights("urlhaus", raw)
        assert result["Tags"] == "elf,emotet"
        assert result["URL Status"] == "online"
        assert result["Reporter"] == "abuse_ch"

    def test_mitre_attack(self):
        raw = json.dumps({"name": "Command Line Interface", "description": "Adversaries may..."})
        result = extract_highlights("mitre_attack", raw)
        assert result["Technique"] == "Command Line Interface"

    def test_unknown_feed_returns_empty(self):
        assert extract_highlights("unknown_feed", "{}") == {}

    def test_invalid_json_returns_empty(self):
        assert extract_highlights("urlhaus", "not json") == {}

    def test_empty_raw_returns_empty(self):
        assert extract_highlights("urlhaus", "") == {}


class TestExtractMalware:
    def test_feodo(self):
        raw = json.dumps({"malware": "Dridex"})
        assert extract_malware("feodo", raw) == "Dridex"

    def test_malwarebazaar(self):
        raw = json.dumps({"signature": "Emotet"})
        assert extract_malware("malwarebazaar", raw) == "Emotet"

    def test_urlhaus_skips_generic_tags(self):
        raw = json.dumps({"tags": "exe,elf,emotet"})
        assert extract_malware("urlhaus", raw) == "emotet"

    def test_urlhaus_all_generic_returns_empty(self):
        raw = json.dumps({"tags": "exe,elf,dll"})
        assert extract_malware("urlhaus", raw) == ""

    def test_unknown_feed_returns_empty(self):
        assert extract_malware("unknown", "{}") == ""

    def test_invalid_json_returns_empty(self):
        assert extract_malware("feodo", "broken") == ""
