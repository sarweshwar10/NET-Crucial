import os
import io
import requests
import streamlit as st
import pandas as pd
import math
from collections import Counter
from ipaddress import ip_address, AddressValueError
from scapy.all import rdpcap, IP, TCP, UDP
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import HumanMessage, SystemMessage
from datetime import datetime, timezone

# Environment variables
load_dotenv()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

# Streamlit configuration
st.set_page_config(page_title="PCAP IOC Reputation Analyzer", layout="wide")
st.title("PCAP IOC Reputation Analyzer")

# Defining Critical Categories
CRITICAL_ABUSE_CATEGORIES = {
    4: "DDoS Attack", 7: "Phishing", 15: "Hacking", 16: "SQL Injection",
    18: "Brute-Force", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH Brute-Force",
    23: "IoT Targeted"
}

# NET-CRUCIAL scoring logic
def compute_net_crucial_score(
    ioc_string,
    abuse_score,
    otx_pulses,
    last_report_days,
    is_critical_tag
):
    if abuse_score is None:
        abuse_score = 0
    if otx_pulses is None:
        otx_pulses = 0
    is_ip = ioc_string.replace('.', '').isnumeric()
    if is_ip:
        bus_score = abuse_score + (otx_pulses * 2)
        if bus_score > 100:
            bus_score = 100
        if abuse_score >= 80 and otx_pulses >= 5:
            uniformity_multiplier = 1.25
        elif abuse_score >= 50 or otx_pulses >= 1:
            uniformity_multiplier = 1.05
        else:
            uniformity_multiplier = 1.00
    else:
        bus_score = otx_pulses * 5
        if bus_score > 80:
            bus_score = 80
        uniformity_multiplier = 1.00
    max_lookback_days = 60
    if last_report_days > max_lookback_days:
        recency_decay = 0.0
    elif last_report_days < 0:
        recency_decay = 0.0
    else:
        recency_decay = 1.0 - (last_report_days / max_lookback_days)
    context_multiplier = 1.0
    if is_critical_tag == True:
        context_multiplier = 1.2
    normalized_score = bus_score / 100
    weighted_score = normalized_score * uniformity_multiplier * recency_decay * context_multiplier
    final_score = weighted_score * 100
    if is_critical_tag == True:
        final_score = final_score + 10
    if final_score > 100:
        final_score = 100.0
    if final_score < 0:
        final_score = 0.0
    if final_score >= 85:
        level = "CRITICAL"
    elif final_score >= 65:
        level = "HIGH"
    elif final_score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW/BENIGN"
    rounded_score = round(final_score, 2)
    return rounded_score, level

# Reading PCAP file function
def parse_pcap(file_bytes):
    ip_counts = {}
    domain_counts = {}
    try:
        file_as_bytes = io.BytesIO(file_bytes)
        packets = rdpcap(file_as_bytes)
        for pkt in packets:
            if pkt.haslayer(IP):
                ip_layer = pkt.getlayer(IP)
                source_ip = ip_layer.src
                destination_ip = ip_layer.dst
                try:
                    ip_obj_src = ip_address(source_ip)
                    is_global_src = ip_obj_src.is_global and not ip_obj_src.is_private
                    if is_global_src:
                        if source_ip in ip_counts:
                            ip_counts[source_ip] = ip_counts[source_ip] + 1
                        else:
                            ip_counts[source_ip] = 1
                    ip_obj_dst = ip_address(destination_ip)
                    is_global_dst = ip_obj_dst.is_global and not ip_obj_dst.is_private
                    if is_global_dst:
                        if destination_ip in ip_counts:
                            ip_counts[destination_ip] = ip_counts[destination_ip] + 1
                        else:
                            ip_counts[destination_ip] = 1
                except AddressValueError:
                    continue
        return {"ips": ip_counts, "domains": domain_counts}, None
    except Exception as e:
        return None, f"Error parsing PCAP: {e}"

# Getting info from TI websites (for abuseIPDB and OTX)
def get_abuseipdb_report(ip_string):
    if not ABUSEIPDB_API_KEY:
        return {"error": "ABUSEIPDB_API_KEY missing"}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}
    params = {"ipAddress": ip_string, "maxAgeInDays": "365", "verbose": "true"}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=20)
        if r.status_code == 200:
            return r.json()
        else:
            return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}
    
def get_otx_report(ioc_string):
    if not OTX_API_KEY:
        return {"error": "OTX_API_KEY missing"}
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc_string}/general"
    try:
        r = requests.get(url, headers=headers, timeout=20)
        if r.status_code == 200:
            data = r.json()
            pulse_count = 0
            if "pulse_info" in data:
                if "count" in data["pulse_info"]:
                    pulse_count = data["pulse_info"]["count"]
            last_modified = None
            if "pulse_info" in data:
                if "modified" in data["pulse_info"]:
                    last_modified = data["pulse_info"]["modified"]
            return {"pulse_count": pulse_count, "last_modified": last_modified}
        elif r.status_code == 404:
            return {"pulse_count": 0, "last_modified": None}
        else:
            return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}
    
# Making AI Summary function    
def generate_llm_summary(parsed_data, results_df):
    if not GOOGLE_API_KEY:
        return "### LLM Summary Failed – GOOGLE_API_KEY missing"
    sorted_df = results_df.sort_values("NET-CRuCIAL Score", ascending=False)
    top5 = sorted_df.head(5)
    detailed_payload_str = ""
    for _, r in top5.iterrows():
        line1 = "--- Indicator: " + str(r['IP Address']) + " ---\n"
        line2 = "NET-CRuCIAL Score: " + str(r['NET-CRuCIAL Score']) + " (" + str(r['NET-CRuCIAL Level']) + ")\n"
        line3 = "Source 1 (AbuseIPDB): Score " + str(r['Abuse Score']) + ", Total Reports " + str(r['Total Reports']) + "\n"
        line4 = "Source 2 (OTX): " + str(r['OTX Pulses']) + " Pulses\n"
        line5 = "Recency/Decay: Reported " + str(r['Days Since Last Report']) + " days ago\n"
        line6 = "Critical Flag: " + str(r['Critical Tag']) + "\n"
        line7 = "--------------------------------------\n"
        detailed_payload_str = detailed_payload_str + line1 + line2 + line3 + line4 + line5 + line6 + line7 + "\n"
    if top5.empty:
        risk_assessment = "LOW: No CRITICAL or HIGH threats found in the latest threat intelligence."
    else:
        highest_score = sorted_df.iloc[0]['NET-CRuCIAL Score']
        highest_level_full = sorted_df.iloc[0]['NET-CRuCIAL Level']
        highest_level_word = highest_level_full.split(' ')[0]
        num_top_ips = len(top5)
        risk_assessment = str(highest_level_word) + ": Highest IOC score is " + str(highest_score) + ". Focused on " + str(num_top_ips) + " unique indicators."
    ip_stats_dict = parsed_data.get('ips', {})
    total_ips = len(ip_stats_dict)
    pcap_stats = "- Total unique external IPs analyzed: " + str(total_ips) + "\n"
    today_date_str = datetime.now().strftime("%Y-%m-%d")
    SYSTEM_PROMPT = """You are an expert cyber threat intel analyst.
Your response must be professional, detailed, and strictly follow the Markdown section headings.
DO NOT add bullet points (*) to section headers or the Date.
DO NOT add any text before the '# Incident Response Threat Intelligence Report' heading."""
    prompt_var = "Please write a detailed report suitable for an incident response manager.\n\n"
    prompt_var = prompt_var + "# Incident Response Threat Intelligence Report\n\n"
    prompt_var = prompt_var + "**Date:** " + today_date_str + "\n\n"
    prompt_var = prompt_var + "## 1. Executive Summary\n"
    prompt_var = prompt_var + "(Write a 1-paragraph executive summary here.)\n\n"
    prompt_var = prompt_var + "## 2. Critical Findings and Consensus Analysis\n"
    prompt_var = prompt_var + "(Write 3-4 detailed bullets analyzing the findings based on this data. Discuss consensus, recency, and critical tags.)\n\n"
    prompt_var = prompt_var + "## 3. NET-CRuCIAL Methodology\n"
    prompt_var = prompt_var + "(Explain *how* the proprietary NET-CRuCIAL score works: Consensus, Recency, Contextual Boost.)\n\n"
    prompt_var = prompt_var + "## 4. Per-IOC Remediation Actions Table\n"
    prompt_var = prompt_var + "(Create a Markdown table for the **Top 3** IOCs with columns: `IOC`, `CRuCIAL Score`, and `Recommended Action (Block/Investigate)`. )\n\n"
    prompt_var = prompt_var + "## 5. Strategic Intelligence Perspective\n"
    prompt_var = prompt_var + "(Discuss the strategic implication of finding recent, critical-tagged activity.)\n\n"
    prompt_var = prompt_var + "--- RAW DATA FOR ANALYSIS ---\n"
    prompt_var = prompt_var + "**PCAP Stats:**\n"
    prompt_var = prompt_var + pcap_stats + "\n"
    prompt_var = prompt_var + "**Overall Risk Assessment:** " + risk_assessment + "\n\n"
    prompt_var = prompt_var + "### DETAILED INDICATOR DATA (Top 5)\n"
    prompt_var = prompt_var + detailed_payload_str + "\n"
    llm = ChatGoogleGenerativeAI(model="gemini-2.0-flash", temperature=0.2)
    try:
        resp = llm.invoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt_var)
        ])
        return resp.content
    except Exception as e:
        return "LLM summary error: " + str(e)