"""
Threat intelligence helpers for IP enrichment.
"""

import os
from typing import Any

import httpx


class ThreatIntelError(Exception):
    """Raised when a threat-intel integration is misconfigured or fails."""


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ThreatIntelError(f"Missing required environment variable: {name}")
    return value


async def check_abuseipdb(ip_address: str) -> dict[str, Any]:
    """Look up an IP address in AbuseIPDB."""
    api_key = _require_env("ABUSEIPDB_API_KEY")

    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip_address, "maxAgeInDays": 90, "verbose": True},
            headers={"Key": api_key, "Accept": "application/json"},
        )

    response.raise_for_status()
    payload = response.json().get("data", {})
    return {
        "provider": "AbuseIPDB",
        "ip_address": payload.get("ipAddress", ip_address),
        "abuse_confidence_score": payload.get("abuseConfidenceScore"),
        "country_code": payload.get("countryCode"),
        "usage_type": payload.get("usageType"),
        "isp": payload.get("isp"),
        "domain": payload.get("domain"),
        "hostnames": payload.get("hostnames", []),
        "is_public": payload.get("isPublic"),
        "is_whitelisted": payload.get("isWhitelisted"),
        "total_reports": payload.get("totalReports"),
        "last_reported_at": payload.get("lastReportedAt"),
    }


async def check_greynoise(ip_address: str) -> dict[str, Any]:
    """Look up an IP address in GreyNoise Community."""
    api_key = _require_env("GREYNOISE_API_KEY")

    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            f"https://api.greynoise.io/v3/community/{ip_address}",
            headers={"key": api_key, "Accept": "application/json"},
        )

    if response.status_code == 404:
        return {
            "provider": "GreyNoise",
            "ip_address": ip_address,
            "found": False,
            "message": "IP address not found in GreyNoise Community dataset.",
        }

    response.raise_for_status()
    payload = response.json()
    return {
        "provider": "GreyNoise",
        "ip_address": payload.get("ip", ip_address),
        "found": True,
        "noise": payload.get("noise"),
        "riot": payload.get("riot"),
        "classification": payload.get("classification"),
        "name": payload.get("name"),
        "link": payload.get("link"),
        "last_seen": payload.get("last_seen"),
        "message": payload.get("message"),
    }
