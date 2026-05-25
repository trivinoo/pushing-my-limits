# Real-World Splunk Threat Intelligence SOC Project

Portfolio-grade threat intelligence pipeline for Splunk. It collects live indicators from public security sources, normalizes them into a common schema, sends them to Splunk through HTTP Event Collector, and ships dashboards, SPL searches, and alerts for SOC analyst workflows.

## What This Project Builds

- Live collection from AbuseIPDB, AlienVault OTX, VirusTotal, CISA KEV, and NVD.
- Normalized JSON events for IPs, domains, hashes, malware context, and CVEs.
- Splunk indexes, sourcetypes, dashboards, saved searches, and alerts.
- Python automation suitable for cron, Windows Task Scheduler, or Splunk scripted inputs.
- A professional repository layout for a cybersecurity portfolio.

## Data Sources

| Source | Data | Authentication |
| --- | --- | --- |
| AbuseIPDB | Reported malicious IPs, confidence, country, usage type | API key required |
| AlienVault OTX | Pulses, indicators, malware families, adversary/campaign context | API key required |
| VirusTotal v3 | Enrichment for IPs, domains, file hashes, detection stats | API key required |
| CISA KEV | Known exploited vulnerabilities | No key |
| NVD CVE API 2.0 | Recent CVEs and CVSS metadata | Optional API key recommended |

## Repository Layout

```text
.
├── scripts/
│   ├── collector.py          # Main orchestration entry point
│   ├── config.py             # Environment and runtime configuration
│   ├── clients.py            # API clients for threat intelligence feeds
│   ├── normalizers.py        # Common event schema normalization
│   └── splunk_hec.py         # Splunk HEC sender
├── splunk_app/
│   ├── default/
│   │   ├── app.conf
│   │   ├── indexes.conf
│   │   ├── props.conf
│   │   ├── savedsearches.conf
│   │   └── data/ui/views/*.xml
│   └── metadata/default.meta
├── dashboards/               # Dashboard notes and SPL references
├── docs/                     # Setup, SPL, alerts, schema
├── data/                     # Local NDJSON output when Splunk is unavailable
├── requirements.txt
└── .env.example
```

## Quick Start

1. Create a Python environment and install dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. Copy `.env.example` to `.env` and fill in your keys.

```powershell
Copy-Item .env.example .env
```

3. Install the Splunk app.

Copy `splunk_app` into `$SPLUNK_HOME/etc/apps/real_world_threat_intel` and restart Splunk, or package the folder as a Splunk app.

4. Create a Splunk HEC token.

In Splunk Web, go to **Settings > Data Inputs > HTTP Event Collector**, enable HEC, create a token, and allow the `threat_intel` index.

5. Run a live collection.

```powershell
python scripts/collector.py --limit 100 --send-splunk --write-local
```

If Splunk is not configured, use:

```powershell
python scripts/collector.py --limit 50 --write-local
```

The local output lands in `data/threat_intel_events.ndjson`.

## Core SPL Searches

Malicious IP activity:

```spl
index=threat_intel sourcetype=threatintel:indicator indicator_type=ip
| stats max(severity_score) as max_severity latest(threat_source) as source latest(country) as country by indicator
| sort - max_severity
```

Threat trends:

```spl
index=threat_intel
| timechart span=1h count by threat_source
```

Top CVEs:

```spl
index=threat_intel sourcetype=threatintel:cve
| stats latest(cvss_score) as cvss latest(cvss_severity) as severity latest(known_exploited) as kev by cve_id
| sort - cvss
```

## Scheduled Collection

Run every hour with Windows Task Scheduler, cron, or a Splunk scripted input:

```powershell
python C:\path\to\project\scripts\collector.py --limit 250 --send-splunk --write-local
```

## Security Notes

- Never commit `.env` or API keys.
- Public API tiers are rate limited. Keep `--limit` conservative during learning.
- Treat indicators as intelligence, not automatic verdicts. Validate before blocking in production.
- VirusTotal enrichment can expose query interest to VirusTotal. Do not submit private customer indicators unless policy allows it.

## Learning Outcomes

This project gives you hands-on practice with Splunk indexing, JSON sourcetypes, SPL analytics, Python API integration, threat intelligence normalization, enrichment, alerting, and SOC-style dashboarding.
