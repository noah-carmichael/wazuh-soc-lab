"""Settings come from environment variables (optionally loaded from a .env file).

Secrets are never hard-coded and never written to the database or the reports.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(path: str = ".env") -> None:
    """Tiny .env reader: KEY=VALUE lines, # comments. Existing variables win."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Settings:
    api_url: str
    api_user: str
    api_password: str
    indexer_url: str
    indexer_user: str
    indexer_password: str
    verify_tls: object  # False, True, or a path to a CA bundle
    alert_days: int
    db_path: str


def _verify(value: str):
    v = value.strip().lower()
    if v in ("", "false", "0", "no"):
        return False
    if v in ("true", "1", "yes"):
        return True
    return value  # treated as a CA bundle path


def from_env() -> Settings:
    load_dotenv()
    missing = [
        name
        for name in ("WAZUH_API_PASSWORD", "WAZUH_INDEXER_PASSWORD")
        if not os.environ.get(name)
    ]
    if missing:
        raise SystemExit(
            "Missing required settings: " + ", ".join(missing) + ". Copy .env.example to .env and fill them in."
        )
    return Settings(
        api_url=os.environ.get("WAZUH_API_URL", "https://localhost:55000").rstrip("/"),
        api_user=os.environ.get("WAZUH_API_USER", "wazuh"),
        api_password=os.environ["WAZUH_API_PASSWORD"],
        indexer_url=os.environ.get("WAZUH_INDEXER_URL", "https://localhost:9200").rstrip("/"),
        indexer_user=os.environ.get("WAZUH_INDEXER_USER", "admin"),
        indexer_password=os.environ["WAZUH_INDEXER_PASSWORD"],
        verify_tls=_verify(os.environ.get("WAZUH_VERIFY_TLS", "false")),
        alert_days=int(os.environ.get("WAZUH_ALERT_DAYS", "30")),
        db_path=os.environ.get("WAZUH_REPORT_DB", "wazuh_report.db"),
    )


def default_db_path() -> str:
    load_dotenv()
    return os.environ.get("WAZUH_REPORT_DB", "wazuh_report.db")
