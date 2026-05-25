from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any, Iterable


class SplunkHEC:
    def __init__(self, url: str, token: str, index: str, verify_ssl: bool = True, timeout: int = 30) -> None:
        self.url = url.rstrip("/")
        self.token = token
        self.index = index
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    def enabled(self) -> bool:
        return bool(self.url and self.token and "replace-with" not in self.token)

    def send_events(self, events: Iterable[dict[str, Any]]) -> int:
        sent = 0
        headers = {"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"}
        context = None if self.verify_ssl else ssl._create_unverified_context()
        for event in events:
            payload = {
                "index": self.index,
                "sourcetype": _sourcetype(event),
                "event": event,
            }
            request = urllib.request.Request(
                self.url,
                headers=headers,
                data=json.dumps(payload, default=str).encode("utf-8"),
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout, context=context) as response:
                    response.read()
            except urllib.error.HTTPError as exc:
                raise RuntimeError(f"Splunk HEC returned HTTP {exc.code}: {exc.reason}") from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(f"Splunk HEC connection failed: {exc.reason}") from exc
            sent += 1
        return sent


def _sourcetype(event: dict[str, Any]) -> str:
    if event.get("event_type") == "cve":
        return "threatintel:cve"
    return "threatintel:indicator"
