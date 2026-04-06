# REST API Documentation

Base URL: `http://localhost:5000`

All responses are JSON. No authentication is required.

## Indicators

### GET /api/indicators

Returns a paginated, filterable list of indicators.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | int | 1 | Page number |
| per_page | int | 50 | Items per page (max 200) |
| type | string | — | Filter by type: ip, domain, url, hash, email, cve |
| severity | string | — | Filter by severity: high, medium, low |
| source | string | — | Filter by source_feed name |
| search | string | — | Substring search across value, threat_category, and raw_record |

**Response:**

```json
{
  "page": 1,
  "per_page": 50,
  "total": 25361,
  "pages": 508,
  "items": [
    {
      "id": 1,
      "value": "https://evil.example.com/malware.exe",
      "type": "url",
      "source_feed": "urlhaus",
      "collected_at": "2026-03-31 12:00:00",
      "severity": "medium",
      "raw_confidence": 0.7,
      "threat_category": "malware_download",
      "geo_country": "",
      "geo_city": "",
      "whois_registrar": "",
      "whois_created": "",
      "raw_record": "{...}",
      "source_urls": ["https://urlhaus.abuse.ch/downloads/csv_recent/"],
      "extracted": {
        "Tags": "ACRStealer,ClearFake",
        "URL Status": "online",
        "Reporter": "anonymous"
      }
    }
  ]
}
```

The `extracted` field contains feed-specific context parsed from `raw_record`. Keys vary by source feed.

### GET /api/indicators/:id

Returns a single indicator by database ID.

**Response:** Same structure as a single item from the list endpoint.

**404** if not found: `{"error": "Indicator not found"}`

## Statistics

### GET /api/stats

Returns aggregate counts.

```json
{
  "total": 25361,
  "by_type": {"url": 21393, "hash": 716, "ip": 5, ...},
  "by_severity": {"high": 1560, "medium": 21422, "low": 2379},
  "by_feed": {"urlhaus": 21393, "malwarebazaar": 716, ...}
}
```

### GET /api/stats/extended

Returns chart-ready analytics data.

```json
{
  "timeline": [
    {"day": "2026-03-01", "count": 480},
    {"day": "2026-03-02", "count": 512}
  ],
  "by_country": {"US": 5, "DE": 8, "CN": 3, ...},
  "by_category": {"malware": 500, "c2": 21, ...},
  "malware_families": {"Mirai": 1050, "Mozi": 1258, "Emotet": 5, ...}
}
```

- `timeline`: Indicator counts per day for the last 30 days
- `by_country`: Top 15 countries by indicator count
- `by_category`: Top 10 threat categories
- `malware_families`: Top 15 malware families (case-insensitive aggregation)

## Feed runs

### GET /api/feed-runs

Returns the 50 most recent feed collection runs.

```json
{
  "items": [
    {
      "id": 1,
      "feed_name": "urlhaus",
      "started_at": "2026-03-31T12:00:00",
      "finished_at": "2026-03-31T12:00:05",
      "indicator_count": 21393,
      "status": "success"
    }
  ]
}
```

## Settings

### GET /api/settings

Returns current runtime configuration.

```json
{
  "collect_interval_minutes": 60,
  "alerting_enabled": false,
  "alert_severities": ["high"],
  "alert_email_to": "",
  "smtp_configured": true,
  "slack_configured": false,
  "geoip_configured": true,
  "otx_configured": true,
  "feeds": ["urlhaus", "feodo", "malwarebazaar", "otx", "misp_circl", "mitre_attack", "cisa_kev"]
}
```

### PUT /api/settings

Update runtime configuration. All fields are optional.

**Request body:**

```json
{
  "collect_interval_minutes": 30,
  "alerting_enabled": true,
  "alert_severities": ["high", "medium"],
  "alert_email_to": "admin@example.com",
  "slack_webhook_url": "https://hooks.slack.com/services/..."
}
```

**Response:** `{"status": "ok"}`

Changes take effect immediately (scheduler is rescheduled, alerting config is updated in memory).

## Collection control

### POST /api/collect

Trigger a manual collection run.

**Request body (optional):**

```json
{"feed": "urlhaus"}
```

Omit `feed` or send `""` to collect from all feeds.

**Response:** `{"status": "ok", "message": "Collection triggered: urlhaus"}`

Collection runs in a background thread; the response returns immediately.

### GET /api/scheduler/status

Returns scheduled job information.

```json
{
  "jobs": [
    {
      "id": "urlhaus",
      "name": "collect_urlhaus",
      "next_run": "2026-03-31 13:00:00.000000+00:00",
      "interval_minutes": 60
    }
  ]
}
```
