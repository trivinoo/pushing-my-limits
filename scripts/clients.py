from __future__ import annotations

import base64
import datetime as dt
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from config import Settings


class ThreatIntelClientError(RuntimeError):
    pass


class BaseClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def get_json(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        request_headers = {"User-Agent": self.settings.user_agent}
        request_headers.update(headers or {})
        if params:
            query = urllib.parse.urlencode({key: value for key, value in params.items() if value is not None})
            url = f"{url}?{query}"

        request = urllib.request.Request(url, headers=request_headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.settings.request_timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise ThreatIntelClientError(f"Rate limited by {url}") from exc
            raise ThreatIntelClientError(f"HTTP Error {exc.code} from {url}: {exc.reason}") from exc
        except urllib.error.URLError as exc:
            raise ThreatIntelClientError(f"Connection error from {url}: {exc.reason}") from exc


class AbuseIPDBClient(BaseClient):
    base_url = "https://api.abuseipdb.com/api/v2"

    def enabled(self) -> bool:
        return bool(self.settings.abuseipdb_api_key and "replace-with" not in self.settings.abuseipdb_api_key)

    def fetch_blacklist(self, limit: int, confidence_minimum: int = 90) -> list[dict[str, Any]]:
        if not self.enabled():
            return []

        headers = {
            "Key": self.settings.abuseipdb_api_key,
            "Accept": "application/json",
        }
        params = {
            "confidenceMinimum": confidence_minimum,
            "limit": limit,
        }
        payload = self.get_json(f"{self.base_url}/blacklist", headers=headers, params=params)
        return payload.get("data", [])


class OTXClient(BaseClient):
    base_url = "https://otx.alienvault.com/api/v1"

    def enabled(self) -> bool:
        return bool(self.settings.otx_api_key and "replace-with" not in self.settings.otx_api_key)

    def fetch_subscribed_pulses(self, limit: int) -> list[dict[str, Any]]:
        if not self.enabled():
            return []

        headers = {"X-OTX-API-KEY": self.settings.otx_api_key}
        params = {"limit": limit, "page": 1, "modified_since": self._days_ago(7)}
        payload = self.get_json(f"{self.base_url}/pulses/subscribed", headers=headers, params=params)
        return payload.get("results", [])

    @staticmethod
    def _days_ago(days: int) -> str:
        return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


class VirusTotalClient(BaseClient):
    base_url = "https://www.virustotal.com/api/v3"

    def enabled(self) -> bool:
        return bool(self.settings.virustotal_api_key and "replace-with" not in self.settings.virustotal_api_key)

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any] | None:
        if not self.enabled():
            return None

        headers = {"x-apikey": self.settings.virustotal_api_key}
        if indicator_type == "ip":
            path = f"/ip_addresses/{value}"
        elif indicator_type == "domain":
            path = f"/domains/{value}"
        elif indicator_type == "hash":
            path = f"/files/{value}"
        elif indicator_type == "url":
            url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            path = f"/urls/{url_id}"
        else:
            return None

        try:
            return self.get_json(f"{self.base_url}{path}", headers=headers)
        except ThreatIntelClientError as exc:
            if "HTTP Error 400" in str(exc) or "HTTP Error 404" in str(exc):
                return None
            raise


class CISAKevClient(BaseClient):
    feed_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def fetch_known_exploited_vulnerabilities(self) -> list[dict[str, Any]]:
        payload = self.get_json(self.feed_url)
        return payload.get("vulnerabilities", [])


class NVDClient(BaseClient):
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def fetch_recent_critical_cves(self, limit: int, days_back: int = 14) -> list[dict[str, Any]]:
        end = dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(days=days_back)
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "resultsPerPage": min(limit, 2000),
            "cvssV3Severity": "CRITICAL",
        }
        headers = {}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        payload = self.get_json(self.base_url, headers=headers, params=params)
        return payload.get("vulnerabilities", [])
