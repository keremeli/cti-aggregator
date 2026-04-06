"""Abstract base class for all CTI feed collectors."""

from __future__ import annotations

import logging
import queue
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from app.storage.models import Indicator

logger = logging.getLogger(__name__)


class BaseCollector(ABC):
    """Base class that every feed collector must extend.

    Subclasses implement *collect* to fetch indicators from a single
    feed source and *feed_name* to identify themselves.
    """

    @property
    @abstractmethod
    def feed_name(self) -> str:
        """Return a short, unique name for this feed (e.g. 'urlhaus')."""

    @abstractmethod
    def collect(self) -> list[Indicator]:
        """Fetch and return normalised indicators from the feed.

        Returns:
            A list of Indicator dataclass instances.

        Raises:
            NotImplementedError: Until the collector is implemented.
        """

    def run(self, write_queue: queue.Queue) -> int:
        """Execute the full pipeline: collect → enqueue for storage.

        Enrichment (GeoIP, WHOIS) happens asynchronously after storage
        so that slow network lookups never block collection.

        This is the method called by APScheduler.  Errors are logged but
        never propagated so that a failing feed cannot crash the process.

        Args:
            write_queue: The shared queue consumed by the writer thread.

        Returns:
            The number of indicators enqueued, or 0 on failure.
        """
        start = datetime.now(timezone.utc).isoformat()
        try:
            indicators = self.collect()
        except Exception:
            logger.exception("%s: collection failed.", self.feed_name)
            self._enqueue_feed_run(write_queue, start, None, 0, "error")
            return 0

        for ind in indicators:
            write_queue.put(ind)

        finished = datetime.now(timezone.utc).isoformat()
        self._enqueue_feed_run(
            write_queue, start, finished, len(indicators), "success",
        )
        logger.info("%s: enqueued %d indicators.", self.feed_name, len(indicators))
        return len(indicators)

    def _enqueue_feed_run(
        self,
        write_queue: queue.Queue,
        started_at: str,
        finished_at: str | None,
        count: int,
        status: str,
    ) -> None:
        """Push a feed-run record onto the write queue.

        All DB writes go through the single writer thread, including
        feed-run metadata.

        Args:
            write_queue: The shared write queue.
            started_at: ISO timestamp when the run started.
            finished_at: ISO timestamp when the run finished, or None.
            count: Number of indicators collected.
            status: 'success' or 'error'.
        """
        write_queue.put({
            "_type": "feed_run",
            "feed_name": self.feed_name,
            "started_at": started_at,
            "finished_at": finished_at,
            "indicator_count": count,
            "status": status,
        })
