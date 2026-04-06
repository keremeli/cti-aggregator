"""Tests for BaseCollector.run() pipeline logic."""

from __future__ import annotations

import queue

from tests.conftest import make_indicator

from app.collectors.base import BaseCollector
from app.storage.models import Indicator


class StubCollector(BaseCollector):
    """Concrete collector for testing that returns canned indicators."""

    def __init__(self, indicators=None, raise_on_collect=False):
        self._indicators = indicators or []
        self._raise = raise_on_collect

    @property
    def feed_name(self) -> str:
        return "stub_feed"

    def collect(self) -> list[Indicator]:
        if self._raise:
            raise RuntimeError("Simulated collection failure")
        return self._indicators


class TestBaseCollectorRun:
    def test_enqueues_indicators(self):
        indicators = [make_indicator(value=f"10.0.0.{i}") for i in range(3)]
        collector = StubCollector(indicators)
        q = queue.Queue()
        collector.run(q)

        items = []
        while not q.empty():
            items.append(q.get_nowait())

        # 3 indicators + 1 feed_run metadata dict
        assert len(items) == 4
        assert all(isinstance(it, Indicator) for it in items[:3])

    def test_returns_indicator_count(self):
        indicators = [make_indicator(value=f"10.0.0.{i}") for i in range(3)]
        collector = StubCollector(indicators)
        q = queue.Queue()
        count = collector.run(q)
        assert count == 3

    def test_collection_failure_returns_zero(self):
        collector = StubCollector(raise_on_collect=True)
        q = queue.Queue()
        count = collector.run(q)
        assert count == 0

        # Should still enqueue a feed_run with error status
        item = q.get_nowait()
        assert isinstance(item, dict)
        assert item["status"] == "error"

    def test_all_indicators_enqueued(self):
        """All indicators reach the queue regardless of type."""
        indicators = [
            make_indicator(value="10.0.0.1", type="ip"),
            make_indicator(value="T1059", type="technique"),
            make_indicator(value="mutex_x", type="other"),
        ]
        collector = StubCollector(indicators)
        q = queue.Queue()
        count = collector.run(q)
        assert count == 3

    def test_feed_run_metadata_shape(self):
        collector = StubCollector([make_indicator()])
        q = queue.Queue()
        collector.run(q)

        items = []
        while not q.empty():
            items.append(q.get_nowait())

        feed_run = [it for it in items if isinstance(it, dict)][0]
        assert feed_run["_type"] == "feed_run"
        assert feed_run["feed_name"] == "stub_feed"
        assert "started_at" in feed_run
        assert "finished_at" in feed_run
        assert feed_run["indicator_count"] == 1
        assert feed_run["status"] == "success"
