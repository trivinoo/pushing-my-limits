from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from clients import AbuseIPDBClient, CISAKevClient, NVDClient, OTXClient, ThreatIntelClientError, VirusTotalClient
from config import Settings
from normalizers import (
    merge_virustotal_enrichment,
    normalize_abuseipdb,
    normalize_cisa_kev,
    normalize_nvd_cve,
    normalize_otx_pulse_indicator,
)
from splunk_hec import SplunkHEC


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "threat_intel_events.ndjson"


def collect(limit: int, enrich: bool = True) -> list[dict[str, Any]]:
    settings = Settings()
    events: list[dict[str, Any]] = []

    abuseipdb = AbuseIPDBClient(settings)
    otx = OTXClient(settings)
    vt = VirusTotalClient(settings)
    cisa = CISAKevClient(settings)
    nvd = NVDClient(settings)

    try:
        abuse_records = abuseipdb.fetch_blacklist(limit=limit)
        events.extend(normalize_abuseipdb(record) for record in abuse_records)
    except (ThreatIntelClientError, Exception) as exc:
        print(f"[warn] AbuseIPDB collection skipped: {exc}")

    try:
        pulses = otx.fetch_subscribed_pulses(limit=min(limit, 50))
        for pulse in pulses:
            for indicator in pulse.get("indicators", [])[:limit]:
                events.append(normalize_otx_pulse_indicator(pulse, indicator))
    except (ThreatIntelClientError, Exception) as exc:
        print(f"[warn] OTX collection skipped: {exc}")

    try:
        kev_records = cisa.fetch_known_exploited_vulnerabilities()
        events.extend(normalize_cisa_kev(record) for record in kev_records[:limit])
    except (ThreatIntelClientError, Exception) as exc:
        print(f"[warn] CISA KEV collection skipped: {exc}")

    try:
        nvd_records = nvd.fetch_recent_critical_cves(limit=limit)
        events.extend(normalize_nvd_cve(record) for record in nvd_records[:limit])
    except (ThreatIntelClientError, Exception) as exc:
        print(f"[warn] NVD collection skipped: {exc}")

    if enrich and vt.enabled():
        enriched: list[dict[str, Any]] = []
        indicator_events = [event for event in events if event.get("event_type") == "indicator"]
        for event in indicator_events[: min(limit, 40)]:
            try:
                vt_payload = vt.enrich_indicator(event["indicator_type"], event["indicator"])
                enriched.append(merge_virustotal_enrichment(event, vt_payload))
            except (ThreatIntelClientError, Exception) as exc:
                print(f"[warn] VirusTotal enrichment skipped for {event.get('indicator')}: {exc}")
                enriched.append(event)

        enriched_ids = {event["event_id"] for event in enriched}
        events = enriched + [event for event in events if event.get("event_id") not in enriched_ids]

    return deduplicate(events)


def deduplicate(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    unique_events: list[dict[str, Any]] = []
    for event in events:
        event_id = event.get("event_id")
        if event_id in seen:
            continue
        seen.add(event_id)
        unique_events.append(event)
    return unique_events


def write_ndjson(events: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, separators=(",", ":"), default=str) + "\n")


def send_to_splunk(events: list[dict[str, Any]]) -> int:
    settings = Settings()
    hec = SplunkHEC(
        url=settings.splunk_hec_url,
        token=settings.splunk_hec_token,
        index=settings.splunk_index,
        verify_ssl=settings.splunk_verify_ssl,
        timeout=settings.request_timeout,
    )
    if not hec.enabled():
        print("[warn] Splunk HEC is not configured. Set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN.")
        return 0
    return hec.send_events(events)


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect live threat intelligence and send it to Splunk.")
    parser.add_argument("--limit", type=int, default=100, help="Maximum records per source.")
    parser.add_argument("--send-splunk", action="store_true", help="Send events to Splunk HEC.")
    parser.add_argument("--write-local", action="store_true", help="Write events to local NDJSON.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Local NDJSON output path.")
    parser.add_argument("--no-enrich", action="store_true", help="Disable VirusTotal enrichment.")
    args = parser.parse_args()

    events = collect(limit=args.limit, enrich=not args.no_enrich)
    print(f"[info] collected_events={len(events)}")

    if args.write_local or not args.send_splunk:
        write_ndjson(events, args.output)
        print(f"[info] wrote_ndjson={args.output}")

    if args.send_splunk:
        sent = send_to_splunk(events)
        print(f"[info] splunk_events_sent={sent}")


if __name__ == "__main__":
    main()
