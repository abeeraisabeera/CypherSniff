"""CypherSniff IDS — Streamlit dashboard."""

import tempfile
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from cyphersniff import CaptureSession
from cyphersniff.capture import live_capture_hint
from scapy.all import conf

st.set_page_config(
    page_title="CypherSniff IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .main-header {
        font-size: 2.2rem;
        font-weight: 700;
        margin-bottom: 0.25rem;
    }
    .sub-header {
        color: var(--text-color);
        opacity: 0.7;
        margin-bottom: 1.5rem;
    }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def init_session() -> None:
    if "session" not in st.session_state:
        st.session_state.session = CaptureSession()
    if "last_refresh" not in st.session_state:
        st.session_state.last_refresh = time.time()


def format_bytes(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024 ** 2:
        return f"{value / 1024:.1f} KB"
    if value < 1024 ** 3:
        return f"{value / 1024 ** 2:.1f} MB"
    return f"{value / 1024 ** 3:.1f} GB"


def render_metrics(stats: dict) -> None:
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Packets Captured", f"{stats['total_packets']:,}")
    col2.metric("Total Traffic", format_bytes(stats["totalbytes"]))
    col3.metric("Top Protocol", stats["top_protocol"] or "—")
    col4.metric("Top Talker", stats["top_device"] or "—")
    col5.metric("Unique Sources", len(stats["packets_per_sourceip"]))


def render_protocol_chart(stats: dict) -> None:
    st.subheader("Protocol Distribution")
    if not stats["protocol_counts"]:
        st.info("No protocol data yet. Start a capture or upload a PCAP file.")
        return

    df = pd.DataFrame(
        {"Protocol": list(stats["protocol_counts"].keys()),
         "Packets": list(stats["protocol_counts"].values())}
    )
    fig = px.pie(df, names="Protocol", values="Packets", hole=0.4)
    fig.update_layout(margin=dict(t=20, b=20, l=20, r=20), height=320)
    st.plotly_chart(fig, use_container_width=True)


def render_top_talkers(stats: dict) -> None:
    st.subheader("Top Talkers by Bandwidth")
    if not stats["bytes_per_device"]:
        st.info("No device data yet.")
        return

    df = (
        pd.DataFrame(
            {"Device": list(stats["bytes_per_device"].keys()),
             "Bytes": list(stats["bytes_per_device"].values())}
        )
        .sort_values("Bytes", ascending=True)
        .tail(10)
    )
    fig = px.bar(df, x="Bytes", y="Device", orientation="h", text="Bytes")
    fig.update_traces(texttemplate="%{text:,}", textposition="outside")
    fig.update_layout(margin=dict(t=20, b=20, l=20, r=20), height=320)
    st.plotly_chart(fig, use_container_width=True)


def render_hourly_chart(stats: dict) -> None:
    st.subheader("Traffic by Hour")
    if not stats["hourly_timing"]:
        st.info("No hourly data yet.")
        return

    df = pd.DataFrame(
        {"Hour": list(stats["hourly_timing"].keys()),
         "Bytes": list(stats["hourly_timing"].values())}
    ).sort_values("Hour")
    fig = px.line(df, x="Hour", y="Bytes", markers=True)
    fig.update_layout(
        xaxis_title="Hour of Day",
        yaxis_title="Bytes",
        margin=dict(t=20, b=20, l=20, r=20),
        height=320,
    )
    st.plotly_chart(fig, use_container_width=True)


def render_destination_table(stats: dict) -> None:
    st.subheader("Top Destinations")
    if not stats["packets_per_destinationip"]:
        st.info("No destination data yet.")
        return

    df = (
        pd.DataFrame(
            {
                "Destination IP": list(stats["packets_per_destinationip"].keys()),
                "Packets": list(stats["packets_per_destinationip"].values()),
            }
        )
        .sort_values("Packets", ascending=False)
        .head(10)
        .reset_index(drop=True)
    )
    st.dataframe(df, use_container_width=True, hide_index=True)


def render_alerts(alerts: list[dict]) -> None:
    st.subheader("Alert Log")
    if not alerts:
        st.success("No alerts detected — traffic looks normal.")
        return

    for alert in reversed(alerts[-20:]):
        st.error(f"**{alert['type']}** — {alert['message']}")


def render_sidebar() -> dict:
    st.sidebar.title("🛡️ CypherSniff")
    st.sidebar.caption("Network Intrusion Detection System")

    default_mode = 1 if not conf.use_pcap else 0
    mode = st.sidebar.radio(
        "Capture Mode",
        ["PCAP Upload", "Live Capture"],
        index=default_mode,
    )

    if not conf.use_pcap:
        st.sidebar.warning(live_capture_hint())

    config = {
        "mode": mode,
        "bandwidth_threshold": st.sidebar.number_input(
            "Bandwidth threshold (bytes)", min_value=1000, value=50_000, step=1000
        ),
        "ddos_threshold": st.sidebar.number_input(
            "DDoS threshold (packets/hour)", min_value=10, value=100, step=10
        ),
        "port_scan_threshold": st.sidebar.number_input(
            "Port scan threshold (unique ports)", min_value=3, value=10, step=1
        ),
        "auto_refresh": st.sidebar.checkbox("Auto-refresh (live mode)", value=True),
        "refresh_interval": st.sidebar.slider("Refresh interval (seconds)", 1, 10, 2),
    }

    if mode == "Live Capture":
        config["packet_count"] = st.sidebar.number_input(
            "Packet count (0 = unlimited)", min_value=0, value=100, step=10
        )
        config["interface"] = st.sidebar.text_input(
            "Network interface (blank = default)", value=""
        )
    else:
        config["pcap_file"] = st.sidebar.file_uploader(
            "Upload PCAP file", type=["pcap", "pcapng", "cap"]
        )

    return config


def apply_thresholds(config: dict) -> None:
    session: CaptureSession = st.session_state.session
    session.alerts.bandwidth_threshold = config["bandwidth_threshold"]
    session.alerts.ddos_threshold = config["ddos_threshold"]
    session.alerts.port_scan_threshold = config["port_scan_threshold"]


def main() -> None:
    init_session()
    session: CaptureSession = st.session_state.session

    st.markdown('<p class="main-header">CypherSniff IDS Dashboard</p>', unsafe_allow_html=True)
    st.markdown(
        '<p class="sub-header">Real-time network traffic analysis and intrusion detection</p>',
        unsafe_allow_html=True,
    )

    config = render_sidebar()
    apply_thresholds(config)

    col_a, col_b, col_c = st.columns([1, 1, 2])
    with col_a:
        if st.button("▶ Start Capture", use_container_width=True):
            session.reset()
            if config["mode"] == "PCAP Upload":
                if config.get("pcap_file"):
                    with tempfile.NamedTemporaryFile(
                        delete=False, suffix=".pcap"
                    ) as tmp:
                        tmp.write(config["pcap_file"].getvalue())
                        tmp_path = tmp.name
                    count = session.capture_pcap(tmp_path)
                    Path(tmp_path).unlink(missing_ok=True)
                    st.success(f"Processed {count} packets from PCAP file.")
                else:
                    st.warning("Please upload a PCAP file first.")
            else:
                iface = config["interface"] or None
                session.start_background(
                    count=config["packet_count"],
                    interface=iface,
                )
                if not conf.use_pcap:
                    st.info("Using L3 capture (Npcap not installed). Admin may be required.")
                else:
                    st.success("Live capture started.")

    with col_b:
        if st.button("⏹ Stop / Reset", use_container_width=True):
            session.stop()
            session.reset()
            st.info("Session reset.")

    with col_c:
        status = "🟢 Capturing" if session.is_running else "⚪ Idle"
        st.write(f"**Status:** {status}")

    snapshot = session.get_snapshot()
    if snapshot.get("last_error"):
        st.error(snapshot["last_error"])

    stats = snapshot["stats"]
    alerts = snapshot["alerts"]

    render_metrics(stats)

    left, right = st.columns(2)
    with left:
        render_protocol_chart(stats)
        render_hourly_chart(stats)
    with right:
        render_top_talkers(stats)
        render_destination_table(stats)

    render_alerts(alerts)

    if config["mode"] == "Live Capture" and config["auto_refresh"] and session.is_running:
        time.sleep(config["refresh_interval"])
        st.rerun()


if __name__ == "__main__":
    main()
