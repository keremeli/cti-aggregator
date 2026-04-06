# Feed Documentation

## Feed summary

| Feed | Endpoint | Format | Auth | Severity | Update frequency |
|------|----------|--------|------|----------|-----------------|
| URLhaus | `urlhaus.abuse.ch/downloads/csv_recent/` | CSV (ZIP) | None | Medium | Minutes |
| Feodo Tracker | `feodotracker.abuse.ch/downloads/ipblocklist.json` | JSON | None | High | Daily |
| MalwareBazaar | `bazaar.abuse.ch/export/csv/recent/` | CSV | None | Low/High | Minutes |
| AlienVault OTX | `otx.alienvault.com/api/v1/pulses/subscribed` | JSON | API key | Low/Medium | Continuous |
| MISP CIRCL | `www.circl.lu/doc/misp/feed-osint/` | JSON | None | Low/Medium | Daily |
| MITRE ATT&CK | `cti-taxii.mitre.org/taxii2` | STIX/TAXII | None | Low | Quarterly |
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | JSON | None | High | Daily |

## URLhaus (abuse.ch)

**What it provides**: Recently reported malicious URLs used for malware distribution, phishing, and exploit kits.

**Indicator type**: `url`

**Severity**: Medium (all URLhaus URLs)

**Valuable context fields**:
- `tags`: Comma-separated malware family names (e.g., "ACRStealer,ClearFake")
- `url_status`: Whether the URL is currently "online" or "offline"
- `reporter`: Who submitted the URL to URLhaus

**Volume**: ~21,000 indicators per collection

## Feodo Tracker (abuse.ch)

**What it provides**: IP addresses of botnet command-and-control servers tracked by abuse.ch, focusing on banking trojans (Emotet, QakBot, etc.).

**Indicator type**: `ip` (domain endpoint currently returns 404)

**Severity**: High (all Feodo IPs are confirmed C2)

**Valuable context fields**:
- `malware`: Malware family name (Emotet, QakBot, etc.)
- `port`: C2 communication port (useful for firewall rules)
- `status`: Current server status (online/offline)
- `hostname`: Reverse DNS hostname
- `as_number` / `as_name`: Autonomous system information
- `last_online`: When the C2 was last seen active

**Volume**: ~5 indicators (small but high-confidence)

## MalwareBazaar (abuse.ch)

**What it provides**: SHA-256 hashes of recently submitted malware samples with metadata.

**Indicator type**: `hash`

**Severity**: High if 5+ vendor detections, Low otherwise

**Valuable context fields**:
- `signature`: Malware family name (Mirai, AgentTesla, etc.)
- `file_type`: File format (elf, js, exe, dll, etc.)
- `md5_hash` / `sha1_hash`: Alternative hashes
- `clamav`: ClamAV detection name
- `vtpercent`: VirusTotal detection percentage
- `ssdeep` / `tlsh`: Fuzzy hashes for similarity matching

**Volume**: ~700 indicators per collection

## AlienVault OTX

**What it provides**: Multi-type indicators from community-contributed "pulses" covering campaigns, malware, and threat actors.

**Indicator types**: `ip`, `domain`, `url`, `hash`, `email`

**Severity**: Medium for verified submitters, Low otherwise

**Valuable context fields**:
- `pulse.name`: Human-readable pulse title (campaign/threat description)
- `pulse.tags`: Rich tag list (e.g., "remote-access-trojan", "credential-theft")
- `is_active`: Whether the indicator is still considered active

**Volume**: Varies by subscription (paginated, max 5 pages)

**Requires**: `OTX_API_KEY` in `.env` (free registration at otx.alienvault.com)

## MISP CIRCL OSINT

**What it provides**: Indicators from the CIRCL (Computer Incident Response Center Luxembourg) public MISP feed, covering a wide range of threats from OSINT sources.

**Indicator types**: `ip`, `domain`, `url`, `hash`, `email`

**Severity**: Medium if `to_ids` flag is set (confidence >= 0.7), Low otherwise

**Valuable context fields**:
- `_event_info`: Human-readable event title (e.g., "OSINT - New Arena Crysis Ransomware")
- `comment`: Analyst notes
- `Tag`: MISP taxonomy tags (TLP, source type, etc.)

**Volume**: ~5,000 indicators (from 10 most recent events)

## MITRE ATT&CK (TAXII)

**What it provides**: ATT&CK technique identifiers (e.g., T1059) from the Enterprise ATT&CK framework via TAXII 2.x protocol.

**Indicator type**: `domain` (technique IDs mapped as domain-type)

**Severity**: Low (reference data, not active threats)

**Valuable context fields**:
- `name`: Technique name
- `description`: Full technique description
- `kill_chain_phases`: ATT&CK tactic mapping

**Volume**: ~800 attack-pattern objects

**Note**: The MITRE TAXII server may be slow or occasionally unreachable. The collector handles timeouts gracefully.

## CISA KEV (Known Exploited Vulnerabilities)

**What it provides**: CVE identifiers of vulnerabilities with confirmed active exploitation in the wild, maintained by the U.S. Cybersecurity and Infrastructure Security Agency.

**Indicator type**: `cve`

**Severity**: High (all entries — government-confirmed exploitation)

**Valuable context fields**:
- `vendorProject`: Affected software vendor (Citrix, Microsoft, etc.)
- `product`: Affected product name (NetScaler, Exchange, etc.)
- `vulnerabilityName`: Human-readable vulnerability title
- `shortDescription`: Detailed vulnerability description
- `requiredAction`: Recommended remediation steps
- `dueDate`: CISA remediation deadline
- `knownRansomwareCampaignUse`: Whether ransomware actors use this CVE
- `cwes`: CWE weakness classification

**Volume**: ~1,555 CVEs (full catalogue, grows over time)

**Can be disabled**: Set `CISA_KEV_ENABLED=false` in `.env`

## Adding a new feed

1. Create `app/collectors/your_feed.py` extending `BaseCollector`
2. Implement `feed_name` property and `collect()` method
3. Add a normaliser function in `normaliser_feeds.py` or `normaliser_feeds_ext.py` decorated with `@register("your_feed")`
4. Add context field mappings in `app/api/raw_extract.py` `FEED_FIELDS` dict
5. Register the collector in `app/scheduler.py` (both `register_jobs` and `run_all_once`)
6. Add it to `_FEED_NAMES` in `app/api/routes_settings.py`
