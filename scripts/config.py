from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv_file(path: Path | None = None) -> None:
    project_root = Path(__file__).resolve().parents[1]
    candidates = [path] if path else [Path.cwd() / ".env", project_root / ".env"]
    for env_path in candidates:
        if not env_path or not env_path.exists():
            continue
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


load_dotenv_file()


@dataclass(frozen=True)
class Settings:
    splunk_hec_url: str = os.getenv("SPLUNK_HEC_URL", "https://localhost:8088/services/collector")
    splunk_hec_token: str = os.getenv("SPLUNK_HEC_TOKEN", "")
    splunk_verify_ssl: bool = _env_bool("SPLUNK_VERIFY_SSL", False)
    splunk_index: str = os.getenv("SPLUNK_INDEX", "threat_intel")

    abuseipdb_api_key: str = os.getenv("ABUSEIPDB_API_KEY", "")
    otx_api_key: str = os.getenv("OTX_API_KEY", "")
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")

    request_timeout: int = int(os.getenv("REQUEST_TIMEOUT", "30"))
    user_agent: str = os.getenv("USER_AGENT", "real-world-splunk-threat-intel-lab/1.0")
