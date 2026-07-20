<div align="center">

# 🛡️ CypherSniff Lightweight Network IDS in Python

### Sniff. Analyze. Alert. All in real time, all in your browser.

**Capture live traffic or replay PCAPs, parse packets with Scapy, and catch DDoS floods, port scans, and bandwidth abuse — visualized on a live Streamlit dashboard.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Scapy](https://img.shields.io/badge/Packets-Scapy-0052CC?style=for-the-badge)](https://scapy.net/)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)](tests/)

[**🚀 Quick Start**](#-quick-start) • [**🧩 Features**](#-features) • [**🏗️ Architecture**](#️-architecture) • [**📊 Dashboard**](#-dashboard) • [**🚨 Alert Rules**](#-alert-rules) • [**🧪 Sample Data**](#-sample-data)

> ⚠️ **Educational / portfolio project.** Only capture traffic on networks you own or have explicit permission to monitor.

</div>

---

## 🧩 Features

| | |
|---|---|
| 📡 **Live packet capture** | Real-time sniffing via Scapy — TCP, UDP, ICMP |
| 📼 **Offline PCAP replay** | Full analysis from a `.pcap` file — no admin privileges needed |
| 📊 **Traffic analytics** | Top talkers, protocol breakdown, hourly trends |
| 🚨 **Rule-based alerts** | High bandwidth, DDoS floods, port scans — all threshold-driven |
| 🖥️ **Live dashboard** | Streamlit UI with KPIs, charts, and a real-time alert log |
| ⌨️ **Headless CLI mode** | Run captures and get a summary straight in the terminal |

---

## 🏗️ Architecture

```
Network / PCAP
      │
      ▼
  Scapy sniff
      │
      ▼
  Analyzer ──► structured packet dict
      │
      ▼
  NetworkStatistics ──► counters & aggregations
      │
      ▼
  Alerts ──► rule engine (bandwidth / DDoS / port scan)
      │
      ▼
  CLI summary  or  Streamlit dashboard
```

---

## 🚀 Quick Start

### Prerequisites

- 🐍 Python 3.10+
- 🪟 **Windows:** [Npcap](https://nmap.org/npcap/) for live capture
- 🐧 **Linux/macOS:** libpcap
- 🔑 Administrator / root privileges for live capture

### Installation

```bash
git clone https://github.com/<your-username>/CypherSniff.git
cd CypherSniff
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements-dev.txt
```

### 🖥️ Run the Dashboard

```bash
streamlit run dashboard.py
```

Open **PCAP Upload** mode and drop in a `.pcap` file to analyze traffic without live capture privileges.

### ⌨️ Run from CLI

```bash
# Live capture (100 packets)
python main.py

# Custom packet count
python main.py --count 500

# Offline PCAP analysis
python main.py --pcap sample.pcap

# Verbose output
python main.py -v --count 200
```

### ✅ Run Tests

```bash
pytest tests/ -v
```

---

## 📁 Project Structure

```
CypherSniff/
├── cyphersniff/          # Core package
│   ├── analyzer.py       # Scapy packet → dict parser
│   ├── statistics.py     # Traffic aggregation
│   ├── alerts.py         # IDS rule engine
│   └── capture.py        # Live & offline capture orchestration
├── assets/               # README demo screenshots
├── dashboard.py          # Streamlit UI
├── main.py               # CLI entry point
├── tests/                # Unit tests
├── requirements.txt
└── README.md
```

---

## 🧪 Sample Data

A ready-made demo capture ships with the repo:

```
data/sample.pcap
```

**99 packets** of TCP/UDP/ICMP traffic, including a simulated port scan (`10.0.0.99`) and a high-bandwidth talker (`192.168.1.77`) — enough to trigger every alert rule out of the box.

```bash
# CLI demo
python main.py --pcap data/sample.pcap

# Or upload data/sample.pcap in the Streamlit dashboard
streamlit run dashboard.py
```

---

## 🚨 Alert Rules

| Rule | Default Threshold | Description |
|------|-------------------|-------------|
| 📶 **High Bandwidth** | 50,000 bytes | Single device exceeds byte limit |
| 🌊 **DDoS Suspected** | 100 packets/hour | Source floods traffic in one hour |
| 🔍 **Port Scan** | 10 unique ports | Source contacts many destination ports |

Thresholds are configurable in the dashboard sidebar or via CLI flags.

---

## 📊 Dashboard

<div align="center">

**Overview — KPIs, protocol distribution, and top talkers**

![CypherSniff dashboard overview](assets/demo1.png)

**Traffic trends — hourly volume, top destinations, and the alert log**

![CypherSniff alerts and traffic trends](assets/demo2.png)

</div>

The dashboard gives you:

- 📈 **KPI metrics** — packets, traffic volume, top protocol/talker
- 🥧 **Protocol pie chart** — TCP / UDP / ICMP breakdown
- 📊 **Top talkers bar chart** — bandwidth by source IP
- 📉 **Hourly traffic line chart** — bytes over time of day
- 🌐 **Destination table** — most contacted IPs
- 🚨 **Alert log** — real-time intrusion warnings

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|------------|
| 📡 Packet capture | [Scapy](https://scapy.net/) |
| 🖥️ Dashboard | [Streamlit](https://streamlit.io/) |
| 📊 Charts | [Plotly](https://plotly.com/python/) |
| 🗂️ Data | [Pandas](https://pandas.pydata.org/) |
| ✅ Tests | [pytest](https://pytest.org/) |

---

## ⚖️ Ethical Use

This tool is intended for **learning and authorized security testing only**.

- 🚫 Do not capture traffic on networks you do not own or manage.
- 🔒 PCAP files may contain sensitive data — handle responsibly.
- ⚠️ Alert rules are heuristic and will produce false positives in real environments.

---

## 📄 License

[MIT](LICENSE)

## 👤 Author

Built as a cybersecurity and data analysis portfolio project demonstrating network analysis, IDS concepts, and interactive data visualization.

<div align="center">

⭐ **If CypherSniff helped you learn IDS concepts, consider starring the repo.**

</div>
