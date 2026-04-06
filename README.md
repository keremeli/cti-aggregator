# CTI Feed Aggregator

A Cyber Threat Intelligence feed aggregator that collects, normalises, enriches, and visualises indicators of compromise (IOCs) from multiple public threat intelligence sources. Built as a bachelor thesis project.

## What it does

The aggregator runs as a single Python process that:

- **Collects** indicators from 7 threat intelligence feeds on a configurable schedule
- **Normalises** raw data into a unified indicator format regardless of source
- **Enriches** IP indicators with GeoIP data and domain indicators with WHOIS information
- **Stores** everything in a local SQLite database with deduplication
- **Alerts** on high-severity indicators via email and/or Slack (batched digests, not per-indicator)
- **Visualises** data through a web dashboard with charts, filters, and search

## Supported feeds

| Feed | Type | Auth | Indicators |
|------|------|------|------------|
| [URLhaus](https://urlhaus.abuse.ch/) | Malicious URLs | None | ~21,000 |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet C2 IPs | None | ~5 |
| [MalwareBazaar](https://bazaar.abuse.ch/) | Malware hashes | None | ~700 |
| [AlienVault OTX](https://otx.alienvault.com/) | Multi-type IOCs | API key | Varies |
| [MISP CIRCL OSINT](https://www.circl.lu/doc/misp/feed-osint/) | Multi-type IOCs | None | ~5,000 |
| [MITRE ATT&CK](https://attack.mitre.org/) | ATT&CK techniques | None | ~800 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploited CVEs | None | ~1,500 |

## Tech stack

- **Python 3.11** with Flask, APScheduler, requests
- **SQLite** with WAL mode (single-file database)
- **Plain JavaScript** dashboard (no framework, no build step)
- **Chart.js** for visualisations (loaded via CDN)
- **Docker + Docker Compose** for containerised deployment

## Quick start

### Prerequisites

- Python 3.11 or later
- pip

### Installation

```bash
cd cti-aggregator
pip install -r requirements.txt
cp .env.example .env
```

### Configuration

Edit `.env` with your settings:

```env
# Required for OTX feed (optional - feed is skipped without it)
OTX_API_KEY=your_key_here

# Optional: GeoIP enrichment (download from MaxMind)
GEOIP_DB_PATH=data/GeoLite2-City.mmdb

# Optional: Email alerts
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASSWORD=your_app_password
ALERT_EMAIL_TO=admin@example.com

# Optional: Slack alerts
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...

# Collection interval (default: 60 minutes)
COLLECT_INTERVAL_MINUTES=60
```

For GeoIP enrichment, create a free account at [MaxMind](https://www.maxmind.com/en/geolite2/signup), download `GeoLite2-City.mmdb`, and place it in the `data/` directory.

### Running

```bash
python main.py
```

Open http://localhost:5000 in your browser.

On first startup, the aggregator immediately collects from all feeds, then continues on the configured schedule. The dashboard is available immediately while collection runs in the background.

### Docker

```bash
docker compose up --build
```

The database is persisted in a Docker volume (`cti-data`).

## Dashboard

The web dashboard at http://localhost:5000 provides:

- **Stats cards** showing total indicators and counts by severity
- **Charts**: indicator timeline (30 days), severity breakdown, top malware families
- **Filterable table** with columns: Value, Type, Severity, Feed, Tags, Collected
- **Search** across indicator values, threat categories, and tags
- **Detail modal** with structured context fields per feed (malware family, vendor/product, ports, descriptions) and collapsible raw JSON
- **Feed Status** tab showing scheduler state and manual collection triggers
- **Settings** tab for collection interval, alert configuration, and system status

## Alerting

Alerts are **disabled by default**. Enable them from the Settings tab in the dashboard:

1. Check "Enable alert notifications"
2. Select severity levels to notify on (High, Medium, Low)
3. Configure at least one channel (email or Slack)

Notifications are sent as **batched digests** (one summary per collection cycle), not per indicator.

## Architecture

Everything runs in one Python process:

```
main.py
  |-- Flask (web server + REST API)
  |-- APScheduler (background collection schedule)
  |-- Writer Thread (single queue.Queue consumer for all DB writes)
  |-- Collector Threads (one per feed, triggered by scheduler)
```

All database writes go through a single `queue.Queue` consumed by one writer thread. This is the concurrency solution — no Redis, no Celery, no external message broker.

## API endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/indicators` | GET | Paginated, filterable indicator list |
| `/api/indicators/:id` | GET | Single indicator with full detail |
| `/api/stats` | GET | Counts by type, severity, and feed |
| `/api/stats/extended` | GET | Timeline, country, category, malware family data |
| `/api/feed-runs` | GET | Feed collection history |
| `/api/settings` | GET/PUT | Runtime configuration |
| `/api/collect` | POST | Trigger manual collection |
| `/api/scheduler/status` | GET | Scheduler job status |

## Project structure

```
cti-aggregator/
├── app/
│   ├── collectors/       # Feed-specific collectors (one per source)
│   ├── pipeline/         # Normalisation, enrichment, writer thread
│   ├── storage/          # SQLite schema, queries, Indicator model
│   ├── api/              # Flask REST routes, stats, helpers
│   ├── alerting/         # Email + Slack batched digest notifications
│   ├── utils/            # Shared HTTP client with retry/backoff
│   └── scheduler.py      # APScheduler job registration
├── dashboard/            # Plain HTML + JS frontend
├── config.py             # Environment-based configuration
├── main.py               # Application entry point
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── .env.example
```

## Severity model

| Severity | Condition |
|----------|-----------|
| **High** | Feodo Tracker IPs/domains, MalwareBazaar hashes with 5+ detections, CISA KEV entries |
| **Medium** | URLhaus URLs, OTX indicators from verified submitters, MISP indicators with confidence >= 0.7 |
| **Low** | Everything else |

## License

This project was developed as a bachelor thesis at Unicorn University.
