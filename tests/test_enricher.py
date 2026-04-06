"""Tests for the enrichment layer — GeoIP and WHOIS skip logic."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from tests.conftest import make_indicator

from app.pipeline.enricher import enrich, enrich_geoip, enrich_whois


class TestEnrichSkipLogic:
    """Verify enrichment is skipped for types that don't need it."""

    def test_enrich_skips_cve_type(self):
        ind = make_indicator(type="cve", value="CVE-2024-1234")
        with patch("app.pipeline.enricher.enrich_geoip") as geo, \
             patch("app.pipeline.enricher.enrich_whois") as who:
            enrich(ind)
            geo.assert_not_called()
            who.assert_not_called()

    def test_enrich_skips_technique_type(self):
        ind = make_indicator(type="technique", value="T1059")
        result = enrich(ind)
        assert result.whois_registrar == ""
        assert result.geo_country == ""

    def test_enrich_skips_other_type(self):
        ind = make_indicator(type="other", value="some_mutex")
        result = enrich(ind)
        assert result.whois_registrar == ""
        assert result.geo_country == ""


class TestGeoIP:
    def test_skips_non_ip(self):
        ind = make_indicator(type="domain", value="evil.com")
        result = enrich_geoip(ind)
        assert result.geo_country == ""

    def test_populates_country_city(self):
        mock_reader = MagicMock()
        mock_resp = MagicMock()
        mock_resp.country.iso_code = "US"
        mock_resp.city.name = "New York"
        mock_reader.city.return_value = mock_resp

        ind = make_indicator(type="ip", value="8.8.8.8")
        with patch("app.pipeline.enricher._get_geoip_reader", return_value=mock_reader):
            result = enrich_geoip(ind)
        assert result.geo_country == "US"
        assert result.geo_city == "New York"

    def test_handles_missing_db(self):
        ind = make_indicator(type="ip", value="8.8.8.8")
        with patch("app.pipeline.enricher._get_geoip_reader", return_value=None):
            result = enrich_geoip(ind)
        assert result.geo_country == ""

    def test_handles_lookup_error(self):
        mock_reader = MagicMock()
        mock_reader.city.side_effect = Exception("not found")

        ind = make_indicator(type="ip", value="192.168.1.1")
        with patch("app.pipeline.enricher._get_geoip_reader", return_value=mock_reader):
            result = enrich_geoip(ind)
        assert result.geo_country == ""


class TestWHOIS:
    def test_skips_non_domain(self):
        ind = make_indicator(type="ip", value="1.2.3.4")
        result = enrich_whois(ind)
        assert result.whois_registrar == ""

    def test_skips_technique(self):
        ind = make_indicator(type="technique", value="T1059")
        result = enrich_whois(ind)
        assert result.whois_registrar == ""

    def test_skips_other(self):
        ind = make_indicator(type="other", value="mutex_name")
        result = enrich_whois(ind)
        assert result.whois_registrar == ""

    def test_populates_fields(self):
        from app.pipeline.enricher import _whois_lookup
        _whois_lookup.cache_clear()

        ind = make_indicator(type="domain", value="test-whois.com")
        with patch("app.pipeline.enricher._whois_lookup", return_value=("GoDaddy", "2020-01-01")):
            result = enrich_whois(ind)
        assert result.whois_registrar == "GoDaddy"
        assert result.whois_created == "2020-01-01"
