# CypherSniff

A lightweight **network intrusion detection system (IDS)** built in Python. CypherSniff captures live network traffic (or replays PCAP files), parses packets with Scapy, aggregates traffic statistics, and raises rule-based alerts for suspicious activity — all visualized in a real-time Streamlit dashboard.

> **Educational / portfolio project.** Only capture traffic on networks you own or have explicit permission to monitor.

## Features

- **Live packet capture** via Scapy (`sniff`)
- **Offline PCAP replay** — demo without admin privileges
- **Protocol parsing** — TCP, UDP, ICMP
- **Traffic analytics** — top talkers, protocol breakdown, hourly trends
- **Rule-based alerts**
  - High bandwidth usage
  - DDoS (packet flood per source/hour)
  - Port scan detection (unique destination ports)
- **Streamlit dashboard** — metrics, charts, alert log, configurable thresholds
- **CLI mode** — headless capture with summary output

## Architecture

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

## Quick Start

### Prerequisites

- Python 3.10+
- **Windows:** [Npcap](https://nmap.org/npcap/) (for live capture)
- **Linux/macOS:** libpcap
- Administrator / root privileges for live capture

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

### Run the Dashboard

```bash
streamlit run dashboard.py
```

Open **PCAP Upload** mode and upload a `.pcap` file to analyze traffic without live capture privileges.

### Run from CLI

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

### Run Tests

```bash
pytest tests/ -v
```

## Project Structure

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

## Sample Data

A ready-made demo capture is included:

```
data/sample.pcap
```

It contains **99 packets** with TCP/UDP/ICMP traffic, a simulated port scan (`10.0.0.99`), and a high-bandwidth talker (`192.168.1.77`).

```bash
# CLI demo
python main.py --pcap data/sample.pcap

# Or upload data/sample.pcap in the Streamlit dashboard
streamlit run dashboard.py
```


| Rule | Default Threshold | Description |
|------|-------------------|-------------|
| High Bandwidth | 50,000 bytes | Single device exceeds byte limit |
| DDoS Suspected | 100 packets/hour | Source floods traffic in one hour |
| Port Scan | 10 unique ports | Source contacts many destination ports |

Thresholds are configurable in the dashboard sidebar or via CLI flags.

## Dashboard Screenshots

Overview with KPIs, protocol distribution, and top talkers:

![CypherSniff dashboard overview](assets/demo1.png)

Hourly traffic, top destinations, and alert log:

![CypherSniff alerts and traffic trends](assets/demo2.png)

The dashboard provides:

- **KPI metrics** — packets, traffic volume, top protocol/talker
- **Protocol pie chart** — TCP / UDP / ICMP breakdown
- **Top talkers bar chart** — bandwidth by source IP
- **Hourly traffic line chart** — bytes over time of day
- **Destination table** — most contacted IPs
- **Alert log** — real-time intrusion warnings

## Tech Stack

| Component | Technology |
|-----------|------------|
| Packet capture | [Scapy](https://scapy.net/) |
| Dashboard | [Streamlit](https://streamlit.io/) |
| Charts | [Plotly](https://plotly.com/python/) |
| Data | [Pandas](https://pandas.pydata.org/) |
| Tests | [pytest](https://pytest.org/) |

## Ethical Use

This tool is intended for **learning and authorized security testing only**.

- Do not capture traffic on networks you do not own or manage.
- PCAP files may contain sensitive data — handle responsibly.
- Alert rules are heuristic and will produce false positives in real environments.

## License

[MIT](LICENSE)

## Author

Built as a cybersecurity portfolio project demonstrating network analysis, IDS concepts, and interactive data visualization.
