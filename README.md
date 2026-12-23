# IP Reputation Checker & Threat Intelligence Dashboard

A modular Python cybersecurity application built for SOC analysts to investigate suspicious IPv4 and IPv6 addresses using **AbuseIPDB** and **VirusTotal** threat intelligence APIs.

Built as **Project 3** in the Bano Qabil Cybersecurity Fundamentals learning journey.

## Features
- Local and public IP address detection.
- IPv4/IPv6 validation and private IP filtering.
- AbuseIPDB API v2 integration (confidence score, reports, ISP, country, usage type).
- VirusTotal API v3 integration (malicious/suspicious/harmless counts & vendor table).
- Weighted 0–100 risk scoring engine (`Low`, `Medium`, `High`, `Unknown`).
- Interactive dark-themed Streamlit dashboard with Plotly charts.
- SQLite investigation history, CSV export, and clear-history controls.
- Built-in Demo Mode for testing without API keys.

## Installation (macOS)

1. Navigate to the project folder:
   ```bash
   cd ip_reputation_checker
