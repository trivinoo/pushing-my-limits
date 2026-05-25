# Detection Engineering Notes

## Alert: Critical Malicious IP Detected

Purpose: identify high-confidence malicious IPs from live threat intelligence feeds.

```spl
index=threat_intel sourcetype=threatintel:indicator indicator_type=ip severity IN ("critical","high") severity_score>=90
| stats latest(country) as country latest(isp) as isp latest(threat_source) as source max(severity_score) as severity_score by indicator
```

Triage:

- Check whether the IP appears in firewall, proxy, VPN, DNS, EDR, or authentication logs.
- Confirm whether the destination or source direction matters.
- Review country, ISP, and VirusTotal detections.
- Avoid blocking based only on one feed unless your operating procedure allows it.

## Alert: Known Exploited CVE Added

Purpose: surface CISA KEV vulnerabilities that may require urgent patch validation.

```spl
index=threat_intel sourcetype=threatintel:cve known_exploited=true
| stats latest(vulnerability_name) as vulnerability latest(vendor_project) as vendor latest(product) as product latest(date_added) as date_added by cve_id
```

Triage:

- Search asset inventory for affected vendor and product.
- Check vulnerability scanner results.
- Confirm whether exposure is internet-facing.
- Map findings to patch SLAs.

## Alert: VirusTotal Multi-Engine Detection

Purpose: prioritize indicators with broad detection coverage.

```spl
index=threat_intel sourcetype=threatintel:indicator virustotal_malicious>=5
| table _time indicator indicator_type virustotal_malicious virustotal_suspicious threat_source severity
```
