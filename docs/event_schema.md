# Normalized Event Schema

## Indicator Events

Sourcetype: `threatintel:indicator`

| Field | Description |
| --- | --- |
| `event_id` | Stable SHA-256 ID for deduplication |
| `event_type` | `indicator` |
| `threat_source` | Source feed or enrichment chain |
| `indicator` | IP, domain, URL, or hash |
| `indicator_type` | `ip`, `domain`, `url`, or `hash` |
| `severity_score` | Normalized 0-100 risk score |
| `severity` | `low`, `medium`, `high`, `critical`, or `unknown` |
| `country` | Country code when available |
| `last_seen` | Source-provided latest activity timestamp |
| `virustotal_malicious` | VT malicious engine count when enriched |
| `pulse_name` | OTX pulse name when available |
| `malware_families` | OTX malware context when available |

## CVE Events

Sourcetype: `threatintel:cve`

| Field | Description |
| --- | --- |
| `cve_id` | CVE identifier |
| `known_exploited` | True when listed by CISA KEV |
| `cvss_score` | NVD CVSS base score |
| `cvss_severity` | NVD CVSS severity |
| `vendor_project` | Affected vendor or project |
| `product` | Affected product |
| `vulnerability_name` | CISA vulnerability title |
| `published` | NVD publication timestamp |
