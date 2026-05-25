# SPL Search Library

## Malicious IP Activity

```spl
index=threat_intel sourcetype=threatintel:indicator indicator_type=ip
| stats max(severity_score) as max_severity latest(severity) as severity latest(country) as country latest(isp) as isp latest(threat_source) as source by indicator
| sort - max_severity
```

## Threat Trends

```spl
index=threat_intel
| timechart span=1h count by threat_source
```

## Most Common Countries

```spl
index=threat_intel sourcetype=threatintel:indicator country=*
| top limit=20 country
```

## Top CVEs

```spl
index=threat_intel sourcetype=threatintel:cve
| eval priority=if(known_exploited="true",100,coalesce(cvss_score,0))
| stats latest(vulnerability_name) as vulnerability latest(cvss_score) as cvss latest(cvss_severity) as severity latest(known_exploited) as kev by cve_id
| sort - priority
```

## Dangerous Indicators

```spl
index=threat_intel sourcetype=threatintel:indicator
| where severity_score>=90 OR virustotal_malicious>=5
| table _time indicator indicator_type severity_score virustotal_malicious threat_source country pulse_name
```

## OTX Malware Campaign Context

```spl
index=threat_intel sourcetype=threatintel:indicator threat_source="alienvault_otx*"
| mvexpand malware_families
| stats dc(indicator) as indicators values(pulse_name) as pulses by malware_families
| sort - indicators
```
