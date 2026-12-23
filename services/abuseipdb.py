import os
from typing import Dict
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# Sample records for testing without an API key
DEMO_ABUSEIPDB_DATA = {
    "8.8.8.8": {
        "abuse_confidence_score": 0,
        "total_reports": 2,
        "country_code": "US",
        "isp": "Google LLC",
        "usage_type": "Content Delivery Network",
        "last_reported_at": "2026-10-12T08:14:22+00:00",
        "domain": "dns.google",
    },
    "185.220.101.1": {
        "abuse_confidence_score": 96,
        "total_reports": 1482,
        "country_code": "DE",
        "isp": "Zwiebelfreunde e.V.",
        "usage_type": "Data Center/Web Hosting/Transit",
        "last_reported_at": "2026-12-22T19:45:10+00:00",
        "domain": "tor-exit.example.org",
    },
    "45.155.205.233": {
        "abuse_confidence_score": 45,
        "total_reports": 38,
        "country_code": "RU",
        "isp": "Example Hosting Ltd",
        "usage_type": "Data Center/Web Hosting/Transit",
        "last_reported_at": "2026-12-20T14:22:05+00:00",
        "domain": "unknown",
    },
}


def check_abuseipdb(ip_address: str, max_age_days: int = 90, demo_mode: bool = False) -> Dict:
    """
    Queries AbuseIPDB API v2 for the reputation of a given IP address.
    Handles missing keys, rate limits (HTTP 429), timeouts, and network errors.
    """
    if demo_mode:
        sample = DEMO_ABUSEIPDB_DATA.get(
            ip_address,
            {
                "abuse_confidence_score": 12,
                "total_reports": 4,
                "country_code": "GB",
                "isp": "Demo Telecom ISP",
                "usage_type": "Fixed Line ISP",
                "last_reported_at": "2026-12-18T11:30:00+00:00",
                "domain": "demo.example.net",
            },
        )
        return {"status": "success", "source": "demo", **sample}

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key or api_key == "your_abuseipdb_api_key_here":
        return {
            "status": "error",
            "error": "AbuseIPDB API key is missing. Add it to .env or enable Demo Mode.",
        }

    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": max_age_days,
    }

    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)

        if response.status_code == 401:
            return {"status": "error", "error": "Invalid AbuseIPDB API key (HTTP 401)."}
        if response.status_code == 429:
            return {"status": "error", "error": "AbuseIPDB rate limit reached (HTTP 429)."}
        response.raise_for_status()

        data = response.json().get("data", {})
        return {
            "status": "success",
            "source": "live",
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode", "N/A"),
            "isp": data.get("isp", "N/A"),
            "usage_type": data.get("usageType", "N/A"),
            "last_reported_at": data.get("lastReportedAt") or "Never reported",
            "domain": data.get("domain", "N/A"),
        }
    except requests.Timeout:
        return {"status": "error", "error": "AbuseIPDB request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "error": f"AbuseIPDB request failed: {exc}"}
