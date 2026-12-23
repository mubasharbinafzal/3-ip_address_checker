import sys
from utils.validators import validate_ip, get_ip_type
from utils.risk_assessment import calculate_risk_score
from database.db import init_db, save_investigation


def main():
    init_db()

    if len(sys.argv) < 2:
        ip_input = input("Enter an IP address to investigate: ").strip()
    else:
        ip_input = sys.argv[1].strip()

    is_valid, msg = validate_ip(ip_input)
    if not is_valid:
        print(f"[ERROR] {msg}")
        return

    ip_type = get_ip_type(ip_input)
    print(f"\n[*] Investigating {ip_input} ({ip_type})...")

    # Switch demo_mode=False once your .env API keys are configured
    result = calculate_risk_score(ip_input, demo_mode=False)

    abuse = result["abuseipdb"]
    vt = result["virustotal"]

    print("\n--- Risk Assessment ---")
    print(f"Risk Score     : {result['risk_score']}/100")
    print(f"Classification : {result['classification']}")
    print(f"Reasoning      : {result['explanation']}")

    save_investigation(
        ip_address=ip_input,
        abuse_score=abuse.get("abuse_confidence_score") if abuse.get("status") == "success" else None,
        vt_malicious=vt.get("malicious") if vt.get("status") == "success" else None,
        vt_suspicious=vt.get("suspicious") if vt.get("status") == "success" else None,
        vt_harmless=vt.get("harmless") if vt.get("status") == "success" else None,
        risk_score=result["risk_score"],
        risk_classification=result["classification"],
    )
    print("\n[+] Result saved to SQLite database.")


if __name__ == "__main__":
    main()
