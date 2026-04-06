"""Shared HTTP client with automatic retry and exponential backoff."""

from __future__ import annotations

import logging

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import CONFIG

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 30
_MAX_RETRIES = 3
_BACKOFF_FACTOR = 1.0
_RETRY_STATUS_CODES = (429, 500, 502, 503, 504)


def get_session() -> requests.Session:
    """Create a requests Session with exponential-backoff retry.

    Retries up to ``_MAX_RETRIES`` times on connection errors and
    selected HTTP status codes (429, 5xx).  The backoff doubles each
    attempt: 1s, 2s, 4s.

    Returns:
        A configured requests.Session.
    """
    session = requests.Session()
    retry = Retry(
        total=_MAX_RETRIES,
        backoff_factor=_BACKOFF_FACTOR,
        status_forcelist=_RETRY_STATUS_CODES,
        allowed_methods=["GET", "POST", "HEAD"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def fetch(url: str, timeout: int | None = None, **kwargs) -> requests.Response:
    """GET a URL with retry and backoff.

    Args:
        url: The URL to fetch.
        timeout: Request timeout in seconds (default from config or 30).
        **kwargs: Extra keyword arguments passed to ``session.get()``.

    Returns:
        The HTTP response.

    Raises:
        requests.RequestException: After all retries are exhausted.
    """
    if timeout is None:
        timeout = int(CONFIG.get("REQUEST_TIMEOUT", _DEFAULT_TIMEOUT))
    session = get_session()
    resp = session.get(url, timeout=timeout, **kwargs)
    resp.raise_for_status()
    return resp
