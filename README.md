# NET-CRuCIAL — PCAP IOC Reputation Analyzer

> **Network Threat Classification, Reputation, and Universal Intelligence Assessment Layer**

A production-grade threat intelligence platform that transforms raw PCAP captures into actionable security findings. NET-CRuCIAL extracts external IP indicators from packet captures, scores them against multiple threat intelligence sources, and generates AI-powered incident response reports using a custom multi-factor scoring algorithm.

Built as a cybersecurity portfolio project by Sarweshwar Patel — MS Cybersecurity & Computer Forensics, Sacred Heart University.

---

## Architecture Overview

```
PCAP Upload → IP Extraction → Threat Intel Enrichment → NET-CRuCIAL Scoring → AI Report
                                    │
                      ┌─────────────┴─────────────┐
                 AbuseIPDB API              AlienVault OTX API
               (Abuse score,              (Threat pulse count,
                report history)            last modified date)
```

---

## Features

- **PCAP Parsing** — Extracts all public (non-RFC1918) IP addresses from packet captures using Scapy
- **Dual-Source Enrichment** — Queries AbuseIPDB and AlienVault OTX for each IOC in parallel
- **NET-CRuCIAL Scoring Engine** — Proprietary multi-factor scoring across four dimensions:
  - *Consensus* — Weighted combination of AbuseIPDB confidence and OTX pulse count
  - *Recency Decay* — Exponential penalty for stale threat reports (60-day lookback window)
  - *Critical Category Boost* — Elevated scoring for DDoS, brute-force, SQLi, phishing, and exploit categories
  - *Uniformity Multiplier* — High-confidence scaling when both sources agree
- **Risk Classification** — Four-tier threat level: `CRITICAL` / `HIGH` / `MEDIUM` / `LOW/BENIGN`
- **AI Executive Summary** — Gemini 2.0 Flash generates a structured incident response report (executive summary, per-IOC remediation table, strategic intelligence perspective)
- **Interactive Dashboard** — Streamlit UI with threat distribution pie chart and top-10 risky IP bar chart
- **CSV Export** — Download full results for SIEM ingestion or ticketing

---

## NET-CRuCIAL Scoring Methodology

The NET-CRuCIAL score is a composite 0–100 value computed as:

```
base_score      = AbuseIPDB confidence + (OTX pulses × 2)       [capped at 100]
normalized      = base_score / 100
recency_decay   = 1.0 − (days_since_last_report / 60)           [0.0 if > 60 days]
context_boost   = 1.2 if critical abuse category else 1.0
uniformity      = 1.25 if both sources high-confidence else 1.05 or 1.00

weighted_score  = normalized × uniformity × recency_decay × context_boost × 100
final_score     = weighted_score + 10 if critical category       [capped at 100]
```

| Score Range | Level       |
|-------------|-------------|
| ≥ 85        | CRITICAL    |
| 65 – 84     | HIGH        |
| 40 – 64     | MEDIUM      |
| < 40        | LOW/BENIGN  |

Critical abuse categories (per AbuseIPDB taxonomy): DDoS Attack (4), Phishing (7), Hacking (15), SQL Injection (16), Brute-Force (18), Exploited Host (20), Web App Attack (21), SSH Brute-Force (22), IoT Targeted (23).

---

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Streamlit, Plotly |
| PCAP Parsing | Scapy |
| Threat Intelligence | AbuseIPDB API v2, AlienVault OTX API v1 |
| AI Summary | Google Gemini 2.0 Flash via LangChain |
| Data Processing | Pandas |

---

## Setup & Installation

### Prerequisites
- Python 3.10+
- API keys for AbuseIPDB, AlienVault OTX, and Google Gemini (all free tiers available)

### 1. Clone the Repository

```bash
git clone https://github.com/sarweshwar10/net-crucial.git
cd net-crucial
```

### 2. Create a Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate      # macOS/Linux
# venv\Scripts\activate       # Windows
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure API Keys

```bash
cp .env.example .env
# Edit .env and add your API keys
```

Your `.env` file should look like:
```
ABUSEIPDB_API_KEY=your_key_here
OTX_API_KEY=your_key_here
GOOGLE_API_KEY=your_key_here
```

> ⚠️ Never commit your `.env` file. It is included in `.gitignore`.

### 5. Run the App

```bash
streamlit run user_interface.py
```

The app will open at `http://localhost:8501`.

---

## Usage

1. **Upload** a `.pcap` file on the Dashboard tab
2. Click **Start Analysis** — the tool queries threat intel for up to 50 external IPs
3. Review the **results table**, **pie chart** (threat level distribution), and **bar chart** (top risky IPs)
4. Switch to the **AI Summary** tab for an AI-generated incident response report
5. **Download** results as CSV for SIEM integration or ticketing

---

## Project Structure

```
net-crucial/
├── newSL.py            # Core engine: PCAP parsing, TI queries, scoring, LLM summary
├── user_interface.py   # Streamlit dashboard and visualization layer
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Alignment to Security Frameworks

- **MITRE ATT&CK** — Critical category tags map to Initial Access, Reconnaissance, and Impact tactics
- **NIST CSF** — Supports Identify (asset discovery), Detect (IOC enrichment), and Respond (remediation table) functions
- **ISO 27001** — Executive report output supports A.16 (Incident Management) documentation requirements

---

## Limitations & Future Work

- Currently analyzes up to 50 external IPs per capture (rate limit consideration)
- Domain extraction from DNS layers is scaffolded but not yet implemented
- Planned: VirusTotal integration as a third enrichment source
- Planned: STIX/TAXII export for threat intel sharing
- Planned: Historical score trending across multiple PCAP uploads

---

## Author

**Sarweshwar Patel**
MS Cybersecurity & Computer Forensics — Sacred Heart University (GPA: 3.87)
CCNA | CompTIA Security+ | AWS SAA-C03

[LinkedIn](https://linkedin.com/in/sarweshwarpatel) · [GitHub](https://github.com/sarweshwar10)

---

## License

MIT License — see [LICENSE](LICENSE) for details.
