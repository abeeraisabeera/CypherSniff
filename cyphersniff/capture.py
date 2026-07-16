"""Packet capture orchestration for live and offline modes."""

import logging
import sys
import threading
from pathlib import Path

from scapy.all import conf, sniff

from cyphersniff.alerts import Alerts
from cyphersniff.analyzer import Analyzer
from cyphersniff.statistics import NetworkStatistics

logger = logging.getLogger(__name__)


def is_live_capture_available() -> bool:
    """Return whether live capture can run on this system."""
    return conf.use_pcap or sys.platform != "win32"


def live_capture_hint() -> str:
    """Return setup guidance when live capture is unavailable."""
    if conf.use_pcap:
        return ""
    if sys.platform == "win32":
        return (
            "Live capture requires Npcap on Windows. "
            "Install from https://nmap.org/npcap/ (enable WinPcap API-compatible mode), "
            "or run the terminal as Administrator, "
            "or use PCAP Upload mode — no extra setup needed."
        )
    return "libpcap is not available. Use PCAP Upload mode or install libpcap."


class CaptureSession:
    """Processes packets and maintains shared statistics and alert history."""

    def __init__(
        self,
        bandwidth_threshold: int = 50_000,
        ddos_threshold: int = 100,
        port_scan_threshold: int = 10,
    ) -> None:
        self.stats = NetworkStatistics()
        self.analyzer = Analyzer()
        self.alerts = Alerts(
            bandwidth_threshold=bandwidth_threshold,
            ddos_threshold=ddos_threshold,
            port_scan_threshold=port_scan_threshold,
        )
        self.alert_history: list[dict] = []
        self._seen_alerts: set[tuple] = set()
        self.last_error: str | None = None
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None

    def process_packet(self, packet) -> dict | None:
        parsed = self.analyzer.analyze(packet)
        if not parsed:
            return None

        with self._lock:
            self.stats.update(parsed)
            for alert in self.alerts.check_all(self.stats):
                key = (alert["type"], alert.get("device"))
                if key not in self._seen_alerts:
                    self._seen_alerts.add(key)
                    self.alert_history.append(alert)
                    logger.warning("Alert: %s", alert["message"])

        return parsed

    def reset(self) -> None:
        with self._lock:
            self.stats = NetworkStatistics()
            self.alert_history = []
            self._seen_alerts = set()
            self.last_error = None

    def get_snapshot(self) -> dict:
        with self._lock:
            return {
                "stats": self.stats.to_dict(),
                "alerts": list(self.alert_history),
                "last_error": self.last_error,
            }

    @property
    def is_running(self) -> bool:
        return self._running

    def _sniff_live(self, **kwargs) -> None:
        """Run live capture, using L3 sockets when Npcap/WinPcap is unavailable."""
        prn = kwargs.pop("prn")
        store = kwargs.pop("store", False)
        iface = kwargs.pop("iface", None)
        count = kwargs.pop("count", 0)
        timeout = kwargs.pop("timeout", None)

        sniff_kwargs: dict = {"prn": prn, "store": store}
        if count > 0:
            sniff_kwargs["count"] = count
        if timeout:
            sniff_kwargs["timeout"] = timeout

        if conf.use_pcap:
            if iface:
                sniff_kwargs["iface"] = iface
            sniff(**sniff_kwargs)
            return

        logger.info("Npcap unavailable — using L3 socket capture")
        sock = conf.L3socket(iface=iface)
        sniff_kwargs["opened_socket"] = sock
        try:
            sniff(**sniff_kwargs)
        finally:
            sock.close()

    def capture_live(
        self,
        count: int = 100,
        interface: str | None = None,
        timeout: int | None = None,
    ) -> int:
        """Capture packets from a live network interface."""
        before = self.stats.total_packets
        kwargs = {"prn": self.process_packet, "count": count, "store": False}
        if interface:
            kwargs["iface"] = interface
        if timeout:
            kwargs["timeout"] = timeout
        self._sniff_live(**kwargs)
        return self.stats.total_packets - before

    def capture_pcap(self, pcap_path: str | Path) -> int:
        """Replay packets from a PCAP file (offline mode)."""
        processed = 0

        def _handler(packet):
            nonlocal processed
            if self.process_packet(packet):
                processed += 1

        sniff(offline=str(pcap_path), prn=_handler, store=False)
        return processed

    def start_background(
        self,
        count: int = 0,
        interface: str | None = None,
        timeout: int | None = None,
    ) -> bool:
        """Start live capture in a background thread. Returns False if already running."""
        if self._running:
            return True

        def _run():
            self._running = True
            self.last_error = None
            try:
                kwargs = {"prn": self.process_packet, "store": False}
                if count > 0:
                    kwargs["count"] = count
                if interface:
                    kwargs["iface"] = interface
                if timeout:
                    kwargs["timeout"] = timeout
                self._sniff_live(**kwargs)
            except PermissionError:
                self.last_error = (
                    "Permission denied. Run the terminal as Administrator for live capture."
                )
                logger.exception("Capture failed — permission denied")
            except OSError as exc:
                if "administrator" in str(exc).lower() or "npcap" in str(exc).lower():
                    self.last_error = live_capture_hint()
                else:
                    self.last_error = str(exc)
                logger.exception("Capture failed")
            except RuntimeError as exc:
                if "winpcap" in str(exc).lower() or "layer 2" in str(exc).lower():
                    self.last_error = live_capture_hint()
                else:
                    self.last_error = str(exc)
                logger.exception("Capture failed")
            except Exception as exc:
                self.last_error = f"Capture failed: {exc}"
                logger.exception("Capture failed")
            finally:
                self._running = False

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._running = False