# Architecture Documentation

## System overview

The CTI Feed Aggregator is a single-process Python application that collects threat intelligence indicators from multiple public feeds, normalises them into a unified format, enriches them with geolocation and WHOIS data, stores them in SQLite, and serves them through a REST API and web dashboard.

## Component diagram

```
                    ┌─────────────────────────────────────────┐
                    │              main.py                      │
                    │                                           │
                    │  ┌─────────┐  ┌────────────┐  ┌───────┐ │
                    │  │  Flask   │  │ APScheduler │  │Writer │ │
                    │  │  (API)   │  │ (scheduler) │  │Thread │ │
                    │  └────┬─────┘  └──────┬──────┘  └───┬───┘ │
                    │       │               │             │     │
                    │       │  reads    triggers      consumes  │
                    │       │               │             │     │
                    │       ▼               ▼             ▼     │
                    │  ┌─────────┐  ┌────────────┐  ┌───────┐ │
                    │  │ SQLite  │◄─│ Collectors  │──│Queue  │ │
                    │  │  (DB)   │  │ (7 feeds)   │  │       │ │
                    │  └─────────┘  └──────┬──────┘  └───────┘ │
                    │                      │                    │
                    │               ┌──────┴──────┐             │
                    │               │  Pipeline    │             │
                    │               │ normalise →  │             │
                    │               │ enrich →     │             │
                    │               │ enqueue      │             │
                    │               └─────────────┘             │
                    └─────────────────────────────────────────┘
```

## Thread model

The application uses four types of threads:

1. **Main thread**: Runs the Flask development server (or Gunicorn in production)
2. **Writer thread**: A single daemon thread that consumes from `queue.Queue` and performs all SQLite writes. This is the only code path that writes to the database.
3. **Collector threads**: APScheduler runs each collector as an interval job in its own thread. Collectors produce `Indicator` objects and push them onto the write queue.
4. **Initial collection thread**: On startup, a one-off daemon thread runs all collectors sequentially to populate the database.

### Why a single writer thread?

SQLite supports concurrent reads but only one writer at a time. Rather than managing locks across collectors, all writes are serialised through a `queue.Queue`. Collectors push indicators; the writer thread pops and upserts. This eliminates write contention entirely.

## Data flow

```
Feed (HTTP) → Collector.collect() → list[Indicator]
                                          │
                              Normaliser (feed-specific)
                                          │
                              Enricher (GeoIP + WHOIS)
                                          │
                              write_queue.put(indicator)
                                          │
                         Writer Thread → upsert_indicator() → SQLite
                                          │
                              check_and_alert() → buffer → digest
```

1. **Collection**: Each collector fetches raw data from its feed endpoint using `app/utils/http.py` (retry with exponential backoff)
2. **Normalisation**: Raw records are converted to the unified `Indicator` dataclass via registered normaliser functions in `app/pipeline/normaliser_feeds.py`
3. **Enrichment**: IP indicators get GeoIP lookup; domain indicators get WHOIS lookup (cached with `lru_cache`)
4. **Queueing**: Indicators are pushed onto the shared `queue.Queue`
5. **Writing**: The single writer thread upserts into SQLite (deduplicates on `value + type`)
6. **Alerting**: After each write, `check_and_alert()` buffers matching indicators; a timer thread flushes the buffer as a batched digest every 60 seconds

## Database schema

### `indicators` table

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment primary key |
| value | TEXT | The indicator itself (IP, URL, hash, CVE, etc.) |
| type | TEXT | One of: ip, domain, url, hash, email, cve |
| source_feed | TEXT | Feed name (urlhaus, feodo, etc.) |
| collected_at | TEXT | ISO-8601 timestamp |
| severity | TEXT | high, medium, or low |
| raw_confidence | REAL | 0.0 to 1.0 |
| threat_category | TEXT | Category (c2, malware, phishing, etc.) |
| geo_country | TEXT | ISO country code from GeoIP |
| geo_city | TEXT | City from GeoIP |
| whois_registrar | TEXT | Domain registrar |
| whois_created | TEXT | Domain creation date |
| raw_record | TEXT | Original record as JSON string |
| source_urls | TEXT | JSON array of feed URLs |

Unique constraint: `(value, type)` — same indicator from multiple feeds is merged (source_urls union).

Indexes: `type`, `severity`, `source_feed`, `collected_at`.

### `feed_runs` table

Tracks each collection run: feed name, start/finish timestamps, indicator count, status (success/error).

## Normalisation

Each feed has a registered normaliser function decorated with `@register("feed_name")`. The dispatcher in `normaliser.py` looks up the function by feed name and calls it with the raw dict.

Normalisers are split across two files to stay under 150 lines:
- `normaliser_feeds.py`: URLhaus, Feodo (IP + domain), MalwareBazaar, CISA KEV
- `normaliser_feeds_ext.py`: OTX, MISP, MITRE ATT&CK

## Enrichment

- **GeoIP**: Uses MaxMind GeoLite2-City.mmdb (local file). Lazy-loaded on first IP indicator. Falls back gracefully if file is missing.
- **WHOIS**: Uses `python-whois` with `@lru_cache(maxsize=2048)`. Port 43 may be blocked on some networks; errors are suppressed.
- **CVE indicators**: Enrichment is skipped entirely (GeoIP and WHOIS don't apply).

## Alerting

Alerting is **disabled by default** (`ALERTING_ENABLED=false`).

When enabled, the system uses a **batched digest** model:
1. The writer thread calls `check_and_alert()` after each upsert
2. If the indicator's severity matches the configured threshold, it's added to a thread-safe buffer
3. A `threading.Timer` fires every 60 seconds and calls `flush_alerts()`
4. `flush_alerts()` sends a single summary email and/or Slack message containing all buffered indicators grouped by severity

This prevents alert storms (e.g., 1,500 emails when CISA KEV loads).

## HTTP client

All collectors use `app/utils/http.py` which provides:
- `requests.Session` with `urllib3.Retry` adapter
- 3 retries with exponential backoff (1s, 2s, 4s)
- Retries on HTTP 429, 500, 502, 503, 504
- Configurable timeout

## API design

The REST API serves both the dashboard and external consumers:

- **Read endpoints** (`/api/indicators`, `/api/stats`) open a fresh SQLite connection per request (cheap in SQLite, avoids thread-sharing issues)
- **Control endpoints** (`/api/settings`, `/api/collect`) interact with the scheduler and config via the Flask app context
- **Context extraction**: `raw_extract.py` parses feed-specific fields from `raw_record` JSON and returns them as a structured `extracted` dict in every indicator response

## Configuration

All configuration is loaded from environment variables in `config.py`. For local development, `.env` is loaded via `python-dotenv`. In Docker, env vars come from the compose file.

Runtime settings (collection interval, alerting) can also be changed via the dashboard Settings panel or `PUT /api/settings`.
