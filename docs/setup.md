# Setup Guide

## Splunk

1. Copy `splunk_app` to `$SPLUNK_HOME/etc/apps/real_world_threat_intel`.
2. Restart Splunk.
3. Confirm the `threat_intel` index exists.
4. Enable HTTP Event Collector.
5. Create a HEC token that can write to `threat_intel`.
6. Put the HEC URL and token in `.env`.

## API Keys

- AbuseIPDB: create an account and generate an API key.
- AlienVault OTX: create an account and copy your OTX API key.
- VirusTotal: create an account and use an API v3 key.
- NVD: optional, but recommended for higher API rate limits.

## Run

```powershell
python scripts/collector.py --limit 100 --send-splunk --write-local
```

## Verify In Splunk

```spl
index=threat_intel
| stats count by sourcetype threat_source
```
