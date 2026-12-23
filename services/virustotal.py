import os
from typing import Dict
import requests
from dotenv import load_dotenv

load_dotenv()

VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

# Sample records for testing without an API key
DEMO_VT_DATA = {
    "8.8.8.8": {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 74,
        "undetected": 20,
        "as_owner": "Google LLC",
        "country": "US",
        "vendors": [
            {"vendor": "CrowdStrike", "category": "harmless", "result": "clean"},
            {"vendor": "Fortinet", "category": "harmless", "result": "clean"},
            {"vendor": "Kaspersky", "category": "harmless", "result": "clean"},
            {"vendor": "BitDefender", "category": "harmless", "result": "clean"},
        ],
    },
    "185.220.101.1": {
        "malicious": 14,
        "suspicious": 3,
        "harmless": 48,
        "undetected": 29,
        "as_owner": "Zwiebelfreunde e.V.",
        "country": "DE",
        "vendors": [
            {"vendor": "CrowdStrike", "category": "malicious", "result": "malicious"},
            {"vendor": "Fortinet", "category": "malicious", "result": "malicious"},
            {"vendor": "AlienVault", "category": "malicious", "result": "malicious"},
            {"vendor": "Abusix", "category": "suspicious", "result": "suspicious"},
            {"vendor": "BitDefender", "category": "harmless", "result": "clean"},
        ],
    },
    "45.155.205.233": {
        "malicious": 3,
        "suspicious": 2,
        "harmless": 60,
        "undetected": 29,
        "as_owner": "Example Hosting Ltd",
        "country": "RU",
        "vendors": [
            {"vendor": "Fortinet", "category": "malicious", "result": "malicious"},
            {"vendor": "AlienVault", "category": "suspicious", "result": "suspicious"},
            {"vendor": "Kaspersky", "category": "harmless", "result": "clean"},
            {"vendor": "BitDefender", "category": "harmless", "result": "clean"},
        ],
    },
}


def check_virustotal(ip_address: str, demo_mode: bool = False) -> Dict:
    """
    Queries VirusTotal API v3 for IP reputation and vendor detections.
    """
    if demo_mode:
        sample = DEMO_VT_DATA.get(
            ip_address,
            {
                "malicious": 0,
                "suspicious": 1,
                "harmless": 68,
                "undetected": 25,
                "as_owner": "Demo ASN Network",
                "country": "GB",
                "vendors": [
                    {"vendor": "CrowdStrike", "category": "harmless", "result": "clean"},
                    {"vendor": "Fortinet", "category": "suspicious", "result": "suspicious"},
                    {"vendor": "Kaspersky", "category": "harmless", "result": "clean"},
                ],
            },
        )
        return {"status": "success", "source": "demo", **sample}

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key or api_key == "your_virustotal_api_key_here":
        return {
            "status": "error",
            "error": "VirusTotal API key is missing. Add it to .env or enable Demo Mode.",
        }

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:
        response = requests.get(
            VIRUSTOTAL_URL.format(ip=ip_address),
            headers=headers,
            timeout=10,
        )

        if response.status_code == 401:
            return {"status": "error", "error": "Invalid VirusTotal API key (HTTP 401)."}
        if response.status_code == 404:
            return {"status": "error", "error": "IP address not found in VirusTotal database."}
        if response.status_code == 429:
            return {"status": "error", "error": "VirusTotal rate limit reached (HTTP 429)."}
        response.raise_for_status()

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        raw_results = attributes.get("last_analysis_results", {})

        vendors = []
        for vendor_name, details in raw_results.items():
            category = details.get("category", "undetected")
            if category in ("malicious", "suspicious", "harmless"):
                vendors.append(
                    {
                        "vendor": vendor_name,
                        "category": category,
                        "result": details.get("result", "N/A"),
                    }
                )

        # Sort so malicious and suspicious vendors appear first
        priority = {"malicious": 0, "suspicious": 1, "harmless": 2}
        vendors.sort(key=lambda x: priority.get(x["category"], 3))

        return {
            "status": "success",
            "source": "live",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "as_owner": attributes.get("as_owner", "N/A"),
            "country": attributes.get("country", "N/A"),
            "vendors": vendors,
        }
    except requests.Timeout:
        return {"status": "error", "error": "VirusTotal request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "error": f"VirusTotal request failed: {exc}"}
