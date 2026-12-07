"""AbuseIPDB enrichment for IP address indicators only.

Ported from IOC_IP_Investigation.py (process_abuseipdb_data + AbuseIPDBKeyManager),
made async with aiohttp so it runs alongside the GTI MCP calls.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import aiohttp

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

CATEGORY_MAPPING = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
    5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
    17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
    21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}

ABUSEIPDB_COLUMNS = [
    "AbuseIPDB | abuseConfidenceScore",
    "AbuseIPDB | countryCode",
    "AbuseIPDB | domain",
    "AbuseIPDB | hostnames",
    "AbuseIPDB | isp",
    "AbuseIPDB | lastReportedAt",
    "AbuseIPDB | totalReports",
    "AbuseIPDB | Web offences",
    "AbuseIPDB | abuseipdb link",
]


def default_max_age_days() -> int:
    """Days elapsed since 1 Jan of the current year (same rule as the original script)."""
    today = datetime.now(timezone.utc).date()
    return max((today - datetime(today.year, 1, 1).date()).days, 1)


def load_abuseipdb_keys() -> list[str]:
    """Reads AbuseIPDB keys from the environment (.env is loaded by mcp_client)."""
    names = ("ABUSEIPDB_APIKEY_1", "ABUSEIPDB_APIKEY_2", "ABUSEIPDB_APIKEY")
    keys: list[str] = []
    for n in names:
        v = os.getenv(n, "").strip()
        if v and not v.startswith("your-") and v not in keys:
            keys.append(v)
    return keys


class AbuseIPDBClient:
    """Async AbuseIPDB client with key rotation (100 calls/key) and a 1.1 s rate limit."""

    def __init__(self, keys: list[str] | None = None, limit_per_key: int = 100,
                 min_interval: float = 1.1, max_age_days: int | None = None) -> None:
        self.keys = keys if keys is not None else load_abuseipdb_keys()
        self.limit = limit_per_key
        self.min_interval = min_interval
        self.max_age_days = max_age_days or default_max_age_days()
        self._idx = 0
        self._usage = 0
        self._key_lock = asyncio.Lock()
        self._rate_lock = asyncio.Lock()
        self._last_call = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.keys)

    async def _get_key(self) -> str:
        async with self._key_lock:
            if not self.keys:
                return ""
            if self._usage >= self.limit and self._idx < len(self.keys) - 1:
                self._idx += 1
                self._usage = 0
            self._usage += 1
            return self.keys[self._idx]

    async def _force_rotate(self) -> bool:
        async with self._key_lock:
            if self._idx < len(self.keys) - 1:
                self._idx += 1
                self._usage = 0
                return True
            return False

    async def _wait_rate_limit(self) -> None:
        async with self._rate_lock:
            wait = self.min_interval - (time.monotonic() - self._last_call)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call = time.monotonic()

    async def check_ip(self, session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
        """Returns the AbuseIPDB column dict for one IP (values "NIL" when unavailable)."""
        result: dict[str, Any] = {c: "" for c in ABUSEIPDB_COLUMNS}
        result["AbuseIPDB | abuseipdb link"] = f"https://www.abuseipdb.com/check/{ip}"
        if not self.enabled:
            result["_abuseipdb_error"] = "No AbuseIPDB API key configured"
            return result

        for _ in range(2):
            key = await self._get_key()
            await self._wait_rate_limit()
            try:
                async with session.get(
                    ABUSEIPDB_URL,
                    headers={"Accept": "application/json", "Key": key},
                    params={"ipAddress": ip, "maxAgeInDays": str(self.max_age_days), "verbose": "true"},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 429:
                        if await self._force_rotate():
                            continue
                        result["_abuseipdb_error"] = "AbuseIPDB rate limit reached on all keys"
                        return result
                    if resp.status != 200:
                        result["_abuseipdb_error"] = f"AbuseIPDB HTTP {resp.status}"
                        return result
                    data = (await resp.json()).get("data", {}) or {}
            except Exception as exc:  # network / timeout
                result["_abuseipdb_error"] = f"AbuseIPDB request failed: {exc}"
                return result

            reports = data.get("reports", []) or []
            cats = [c for r in reports for c in (r.get("categories") or [])]
            top = [CATEGORY_MAPPING.get(c, "Unknown") for c, _ in Counter(cats).most_common(2)]
            result.update({
                "AbuseIPDB | abuseConfidenceScore": data.get("abuseConfidenceScore", "NIL"),
                "AbuseIPDB | countryCode": data.get("countryCode") or "NIL",
                "AbuseIPDB | domain": data.get("domain") or "NIL",
                "AbuseIPDB | hostnames": "; ".join(data.get("hostnames") or []) or "NIL",
                "AbuseIPDB | isp": data.get("isp") or "NIL",
                "AbuseIPDB | lastReportedAt": data.get("lastReportedAt") or "NIL",
                "AbuseIPDB | totalReports": data.get("totalReports", "NIL"),
                "AbuseIPDB | Web offences": top[0] if top else "NIL",
            })
            return result
        return result
