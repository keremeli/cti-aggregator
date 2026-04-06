"""Tests for the normaliser dispatcher and helper functions."""

from __future__ import annotations

import pytest

from app.pipeline.normaliser import _NORMALISERS, normalise, now_iso, register, safe_int
from app.storage.models import Indicator


class TestDispatcher:
    def test_dispatches_to_registered_feed(self):
        result = normalise({"url": "http://bad.com", "dateadded": "2025-01-01"}, "urlhaus")
        assert isinstance(result, Indicator)
        assert result.source_feed == "urlhaus"

    def test_unknown_feed_raises_keyerror(self):
        with pytest.raises(KeyError, match="nonexistent_feed"):
            normalise({}, "nonexistent_feed")

    def test_register_decorator(self):
        @register("_test_temp_feed")
        def _dummy(raw):
            return Indicator(
                value="x", type="ip", source_feed="_test", collected_at="",
                source_urls=[],
            )

        assert "_test_temp_feed" in _NORMALISERS
        del _NORMALISERS["_test_temp_feed"]


class TestHelpers:
    def test_now_iso_is_valid(self):
        from datetime import datetime
        result = now_iso()
        # Should parse without error
        datetime.fromisoformat(result)

    def test_safe_int_valid(self):
        assert safe_int("42") == 42

    def test_safe_int_invalid_string(self):
        assert safe_int("abc") == 0

    def test_safe_int_none(self):
        assert safe_int(None) == 0
