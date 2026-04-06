"""APScheduler setup — registers collector jobs on the background scheduler."""

from __future__ import annotations

import logging
import queue

from apscheduler.schedulers.background import BackgroundScheduler

from app.collectors.cisa_kev import CISAKEVCollector
from app.collectors.feodo import FeodoCollector
from app.collectors.malwarebazaar import MalwareBazaarCollector
from app.collectors.misp_feed import MISPCollector
from app.collectors.otx import OTXCollector
from app.collectors.taxii_attack import TAXIICollector
from app.collectors.urlhaus import URLhausCollector
from config import CONFIG

logger = logging.getLogger(__name__)


def _run_collector(collector, write_queue: queue.Queue) -> None:
    """Wrapper that calls collector.run() inside a scheduled job.

    Args:
        collector: A BaseCollector instance.
        write_queue: The shared queue consumed by the writer thread.
    """
    logger.info("Scheduled run: %s", collector.feed_name)
    collector.run(write_queue)


def register_jobs(scheduler: BackgroundScheduler, write_queue: queue.Queue) -> None:
    """Register all collector jobs on the given APScheduler instance.

    Each collector runs as an interval job whose period is set by
    ``COLLECT_INTERVAL_MINUTES`` from the config.  All jobs are given
    a small stagger (``jitter``) so they don't all fire at the same
    instant.

    Args:
        scheduler: An APScheduler BackgroundScheduler (not yet started).
        write_queue: The shared queue consumed by the writer thread.
    """
    interval = CONFIG["COLLECT_INTERVAL_MINUTES"]

    collectors = [
        URLhausCollector(),
        FeodoCollector(),
        MalwareBazaarCollector(),
        OTXCollector(),
        MISPCollector(),
        TAXIICollector(),
        CISAKEVCollector(),
    ]

    for collector in collectors:
        scheduler.add_job(
            _run_collector,
            trigger="interval",
            minutes=interval,
            args=[collector, write_queue],
            id=collector.feed_name,
            name=f"collect_{collector.feed_name}",
            max_instances=1,
            jitter=30,
        )
        logger.info(
            "Registered job '%s' — every %d min.", collector.feed_name, interval,
        )


def run_all_once(write_queue: queue.Queue) -> None:
    """Execute every collector once (blocking, sequential).

    Useful for an initial data load on startup and for testing.

    Args:
        write_queue: The shared queue consumed by the writer thread.
    """
    collectors = [
        URLhausCollector(),
        FeodoCollector(),
        MalwareBazaarCollector(),
        OTXCollector(),
        MISPCollector(),
        TAXIICollector(),
        CISAKEVCollector(),
    ]
    for collector in collectors:
        logger.info("Initial run: %s", collector.feed_name)
        collector.run(write_queue)
