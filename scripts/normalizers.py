from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
from typing import Any


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def stable_id(*parts: str) -> str:
    joined = "|".join(part for part in parts if part)
    return hashlib.sha256(joined.encode()).hexdigest()


def indicator_type(value: str, otx_type: str | None = None) -> str:
    if otx_type:
        lower_type = otx_type.lower()
        if "ipv4" in lower_type or "ipv6" in lower_type:
            return "ip"
        if "domain" in lower_type or "hostname" in lower_type:
            return "domain"
        if "url" in lower_type:
            return "url"
        if "file" in lower_type or "hash" in lower_type:
            return "hash"

    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    if value.startswith(("http://", "https://")):
        return "url"
    if len(value) in {32, 40, 64} and all(char in "0123456789abcdefABCDEF" for char in value):
        return "hash"
    return "domain"


def severity_label(score: float | int | None) -> str:
    if score is None:
        return "unknown"
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def normalize_abuseipdb(record: dict[str, Any]) -> dict[str, Any]:
    score = record.get("abuseConfidenceScore")
    value = record.get("ipAddress", "")
    return {
        "event_id": stable_id("abuseipdb", value, str(record.get("lastReportedAt", ""))),
        "event_type": "indicator",
        "threat_source": "abuseipdb",
        "indicator": value,
        "indicator_type": "ip",
        "severity_score": score,
        "severity": severity_label(score),
        "country": record.get("countryCode"),
        "usage_type": record.get("usageType"),
        "isp": record.get("isp"),
        "domain": record.get("domain"),
        "total_reports": record.get("totalReports"),
        "last_seen": record.get("lastReportedAt"),
        "collected_at": utc_now(),
        "raw": record,
    }


def normalize_otx_pulse_indicator(pulse: dict[str, Any], indicator: dict[str, Any]) -> dict[str, Any]:
    value = indicator.get("indicator", "")
    kind = indicator_type(value, indicator.get("type"))
    score = 80 if pulse.get("tlp") in {"red", "amber"} else 60
    return {
        "event_id": stable_id("otx", pulse.get("id", ""), value),
        "event_type": "indicator",
        "threat_source": "alienvault_otx",
        "indicator": value,
        "indicator_type": kind,
        "severity_score": score,
        "severity": severity_label(score),
        "pulse_id": pulse.get("id"),
        "pulse_name": pulse.get("name"),
        "pulse_author": pulse.get("author_name"),
        "tlp": pulse.get("tlp"),
        "malware_families": pulse.get("malware_families") or [],
        "adversary": pulse.get("adversary"),
        "industries": pulse.get("industries") or [],
        "targeted_countries": pulse.get("targeted_countries") or [],
        "tags": pulse.get("tags") or [],
        "created": pulse.get("created"),
        "modified": pulse.get("modified"),
        "last_seen": pulse.get("modified") or pulse.get("created"),
        "collected_at": utc_now(),
        "raw": {"pulse": pulse, "indicator": indicator},
    }


def merge_virustotal_enrichment(event: dict[str, Any], vt_payload: dict[str, Any] | None) -> dict[str, Any]:
    if not vt_payload:
        return event

    attributes = vt_payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0) or 0
    suspicious = stats.get("suspicious", 0) or 0
    vt_score = min(100, malicious * 15 + suspicious * 5)

    event["virustotal_malicious"] = malicious
    event["virustotal_suspicious"] = suspicious
    event["virustotal_reputation"] = attributes.get("reputation")
    event["virustotal_last_analysis_date"] = attributes.get("last_analysis_date")
    event["threat_source"] = f"{event.get('threat_source')}+virustotal"
    event["severity_score"] = max(event.get("severity_score") or 0, vt_score)
    event["severity"] = severity_label(event["severity_score"])
    event["vt_raw"] = vt_payload
    return event


def normalize_cisa_kev(record: dict[str, Any]) -> dict[str, Any]:
    cve_id = record.get("cveID", "")
    return {
        "event_id": stable_id("cisa_kev", cve_id),
        "event_type": "cve",
        "threat_source": "cisa_kev",
        "cve_id": cve_id,
        "vendor_project": record.get("vendorProject"),
        "product": record.get("product"),
        "vulnerability_name": record.get("vulnerabilityName"),
        "known_exploited": True,
        "date_added": record.get("dateAdded"),
        "due_date": record.get("dueDate"),
        "required_action": record.get("requiredAction"),
        "notes": record.get("notes"),
        "severity": "critical",
        "severity_score": 95,
        "collected_at": utc_now(),
        "raw": record,
    }


def normalize_nvd_cve(record: dict[str, Any]) -> dict[str, Any]:
    cve = record.get("cve", {})
    metrics = cve.get("metrics", {})
    cvss = _first_cvss(metrics)
    cve_id = cve.get("id", "")
    return {
        "event_id": stable_id("nvd", cve_id, cve.get("lastModified", "")),
        "event_type": "cve",
        "threat_source": "nvd",
        "cve_id": cve_id,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": _english_description(cve.get("descriptions", [])),
        "cvss_score": cvss.get("baseScore"),
        "cvss_severity": str(cvss.get("baseSeverity", "unknown")).lower(),
        "attack_vector": cvss.get("attackVector"),
        "known_exploited": False,
        "severity_score": cvss.get("baseScore", 0) * 10 if cvss.get("baseScore") else None,
        "severity": severity_label((cvss.get("baseScore") or 0) * 10),
        "references": _nvd_references(cve.get("references", [])),
        "collected_at": utc_now(),
        "raw": record,
    }


def _first_cvss(metrics: dict[str, Any]) -> dict[str, Any]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key)
        if values:
            return values[0].get("cvssData", {})
    return {}


def _english_description(descriptions: list[dict[str, Any]]) -> str | None:
    for description in descriptions:
        if description.get("lang") == "en":
            return description.get("value")
    return descriptions[0].get("value") if descriptions else None


def _nvd_references(references: Any) -> list[str]:
    if isinstance(references, dict):
        references = references.get("referenceData", [])
    if not isinstance(references, list):
        return []
    return [ref.get("url") for ref in references if isinstance(ref, dict) and ref.get("url")]
