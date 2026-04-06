"""Tests for extended feed normalisers (OTX, MISP, MITRE ATT&CK)."""

from __future__ import annotations

from app.pipeline.normaliser import normalise


# ---- OTX ----

class TestOTX:
    def test_ipv4_type_mapping(self):
        raw = {"indicator": "1.2.3.4", "type": "IPv4"}
        ind = normalise(raw, "otx")
        assert ind.type == "ip"

    def test_url_type_mapping(self):
        raw = {"indicator": "http://evil.com", "type": "URL"}
        ind = normalise(raw, "otx")
        assert ind.type == "url"

    def test_hash_type_mapping(self):
        raw = {"indicator": "a" * 64, "type": "FileHash-SHA256"}
        ind = normalise(raw, "otx")
        assert ind.type == "hash"

    def test_unknown_type_maps_to_other(self):
        raw = {"indicator": "some_mutex", "type": "Mutex"}
        ind = normalise(raw, "otx")
        assert ind.type == "other"

    def test_verified_author_severity(self):
        raw = {"indicator": "1.2.3.4", "type": "IPv4",
               "pulse": {"author": {"is_verified": True}, "tags": []}}
        ind = normalise(raw, "otx")
        assert ind.severity == "medium"
        assert ind.raw_confidence == 0.8

    def test_unverified_author_severity(self):
        raw = {"indicator": "1.2.3.4", "type": "IPv4",
               "pulse": {"author": {"is_verified": False}, "tags": []}}
        ind = normalise(raw, "otx")
        assert ind.severity == "low"
        assert ind.raw_confidence == 0.4

    def test_category_c2_from_tags(self):
        raw = {"indicator": "x", "type": "IPv4",
               "pulse": {"tags": ["c2", "botnet"]}}
        ind = normalise(raw, "otx")
        assert ind.threat_category == "c2"

    def test_category_phishing_from_tags(self):
        raw = {"indicator": "x", "type": "domain",
               "pulse": {"tags": ["phishing-campaign"]}}
        ind = normalise(raw, "otx")
        assert ind.threat_category == "phishing"

    def test_category_unknown_no_tags(self):
        raw = {"indicator": "x", "type": "IPv4", "pulse": {"tags": []}}
        ind = normalise(raw, "otx")
        assert ind.threat_category == "unknown"


# ---- MISP ----

class TestMISP:
    def test_ip_src_type_mapping(self):
        raw = {"value": "10.0.0.1", "type": "ip-src"}
        ind = normalise(raw, "misp")
        assert ind.type == "ip"

    def test_domain_type_mapping(self):
        raw = {"value": "evil.com", "type": "domain"}
        ind = normalise(raw, "misp")
        assert ind.type == "domain"

    def test_unknown_type_maps_to_other(self):
        raw = {"value": "rule xyz", "type": "yara"}
        ind = normalise(raw, "misp")
        assert ind.type == "other"

    def test_to_ids_true_confidence(self):
        raw = {"value": "x", "type": "ip-dst", "to_ids": True}
        ind = normalise(raw, "misp")
        assert ind.raw_confidence == 0.8
        assert ind.severity == "medium"

    def test_to_ids_false_confidence(self):
        raw = {"value": "x", "type": "ip-dst", "to_ids": False}
        ind = normalise(raw, "misp")
        assert ind.raw_confidence == 0.5
        assert ind.severity == "low"

    def test_source_feed_is_misp_circl(self):
        raw = {"value": "x", "type": "ip-src"}
        ind = normalise(raw, "misp")
        assert ind.source_feed == "misp_circl"


# ---- MITRE ATT&CK ----

class TestMITRE:
    def test_extracts_mitre_id(self):
        raw = {
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1059"},
            ],
            "kill_chain_phases": [{"phase_name": "execution"}],
            "created": "2023-01-01",
        }
        ind = normalise(raw, "mitre_attack")
        assert ind.value == "T1059"
        assert ind.type == "technique"
        assert ind.threat_category == "execution"

    def test_fallback_to_name_when_no_mitre_id(self):
        raw = {
            "external_references": [],
            "name": "Command and Scripting Interpreter",
            "kill_chain_phases": [],
            "created": "2023-01-01",
        }
        ind = normalise(raw, "mitre_attack")
        assert ind.value == "Command and Scripting Interpreter"

    def test_type_is_technique(self):
        raw = {"external_references": [], "kill_chain_phases": [], "created": "2023-01-01"}
        ind = normalise(raw, "mitre_attack")
        assert ind.type == "technique"

    def test_severity_and_confidence(self):
        raw = {"external_references": [], "kill_chain_phases": [], "created": "2023-01-01"}
        ind = normalise(raw, "mitre_attack")
        assert ind.severity == "low"
        assert ind.raw_confidence == 1.0
