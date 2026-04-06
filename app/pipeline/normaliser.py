"""Normalisation layer — converts raw feed records to the unified Indicator schema.

Each feed has a dedicated normalise function registered via ``register``.
Feed-specific functions live in ``normaliser_feeds.py`` and are imported at
the bottom of this module so they self-register on first load.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from app.storage.models import Indicator

# ---------------------------------------------------------------------------
# Registry + dispatcher
# ---------------------------------------------------------------------------

_NORMALISERS: dict[str, Callable[[dict], Indicator]] = {}


def register(feed_name: str) -> Callable:
    """Decorator that registers a normaliser for *feed_name*.

    Args:
        feed_name: Unique key used by collectors when calling ``normalise``.
    """
    def decorator(fn: Callable) -> Callable:
        _NORMALISERS[feed_name] = fn
        return fn
    return decorator


def normalise(raw_data: dict, source_feed: str) -> Indicator:
    """Convert a raw record from any feed into a unified Indicator.

    Args:
        raw_data: The raw dictionary/record from a collector.
        source_feed: Name of the originating feed.

    Returns:
        A populated Indicator dataclass instance.

    Raises:
        KeyError: If no normaliser is registered for *source_feed*.
    """
    fn = _NORMALISERS.get(source_feed)
    if fn is None:
        raise KeyError(f"No normaliser registered for feed '{source_feed}'")
    return fn(raw_data)


# ---------------------------------------------------------------------------
# Helpers (shared by all feed normalisers)
# ---------------------------------------------------------------------------


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def safe_int(value: str) -> int:
    """Parse an integer from a string, returning 0 on failure."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


# ---------------------------------------------------------------------------
# Import feed-specific normalisers so they self-register
# ---------------------------------------------------------------------------

import app.pipeline.normaliser_feeds  # noqa: E402, F401
import app.pipeline.normaliser_feeds_ext  # noqa: E402, F401
