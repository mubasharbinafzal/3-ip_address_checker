from typing import Dict, Optional, Tuple
from services.abuseipdb import check_abuseipdb
from services.virustotal import check_virustotal


def _score_from_results(
    abuse_data: Optional[Dict],
    vt_data: Optional[Dict],
) -> Tuple[Optional[int], str, str]:
    """
    Internal helper to compute a 0-100 risk score from provider responses.

    Methodology:
    - AbuseIPDB contributes up to 50 points (scaled from its 0-100 abuseConfidenceScore).
    - VirusTotal contributes up to 50 points:
        * Malicious detections carry heavy weight (up to 40 pts; >= 5 malicious maxes out).
        * Suspicious detections carry moderate weight (up to 10 pts; >= 5 suspicious maxes out).
    - If only ONE provider returns valid data, its 0-50 score is normalized to 0-100 so
      missing data does not artificially make a malicious IP look safe.
    - Classification thresholds:
        * 0 - 24   -> Low Risk
        * 25 - 59  -> Medium Risk
        * 60 - 100 -> High Risk
        * No data  -> Unknown
    """
    components = []
    notes = []

    # 1. AbuseIPDB component (0 - 50)
    abuse_available = bool(abuse_data and abuse_data.get("status") == "success")
    if abuse_available:
        confidence = float(abuse_data.get("abuse_confidence_score", 0))
        abuse_points = (confidence / 100.0) * 50.0
        components.append(abuse_points)
        notes.append(f"AbuseIPDB confidence {confidence:.0f}% ({abuse_points:.1f}/50 pts)")

    # 2. VirusTotal component (0 - 50)
    vt_available = bool(vt_data and vt_data.get("status") == "success")
    if vt_available:
        malicious = int(vt_data.get("malicious", 0))
        suspicious = int(vt_data.get("suspicious", 0))

        mal_points = min(malicious * 8.0, 40.0)
        sus_points = min(suspicious * 2.0, 10.0)
        vt_points = mal_points + sus_points

        components.append(vt_points)
        notes.append(
            f"VirusTotal {malicious} malicious / {suspicious} suspicious ({vt_points:.1f}/50 pts)"
        )

    # 3. Combine & normalize
    if not components:
        return None, "Unknown", "No threat intelligence data available from either provider."

    raw_sum = sum(components)
    max_possible = 50.0 * len(components)  # 50 if 1 provider, 100 if both
    normalized_score = int(round((raw_sum / max_possible) * 100))
    normalized_score = max(0, min(100, normalized_score))

    if normalized_score >= 60:
        classification = "High Risk"
    elif normalized_score >= 25:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"

    explanation = " + ".join(notes)
    if len(components) == 1:
        explanation += " (Normalized to 100 scale because one provider was unavailable.)"

    return normalized_score, classification, explanation


def calculate_risk_score(
    ip_address: str,
    abuse_data: Optional[Dict] = None,
    vt_data: Optional[Dict] = None,
    demo_mode: bool = False,
) -> Dict:
    """
    Calculates an overall risk score and classification for an IP address.

    Can be called with just `calculate_risk_score("8.8.8.8")` (which fetches API data
    automatically), or with pre-fetched `abuse_data` and `vt_data` to avoid duplicate
    API calls in the dashboard.
    """
    if abuse_data is None:
        abuse_data = check_abuseipdb(ip_address, demo_mode=demo_mode)
    if vt_data is None:
        vt_data = check_virustotal(ip_address, demo_mode=demo_mode)

    score, classification, explanation = _score_from_results(abuse_data, vt_data)

    return {
        "ip_address": ip_address,
        "risk_score": score,
        "classification": classification,
        "explanation": explanation,
        "abuseipdb": abuse_data,
        "virustotal": vt_data,
    }
