"""Tests for IDS alert rules."""

from cyphersniff.alerts import Alerts
from cyphersniff.statistics import NetworkStatistics


def _sample_packet(**overrides):
    base = {
        "packetid": 1,
        "sourceip": "10.0.0.1",
        "destinationip": "10.0.0.2",
        "protocol": "TCP",
        "size": 1000,
        "hour": 14,
        "destinationport": 80,
        "sourceport": 44321,
    }
    base.update(overrides)
    return base


class TestAlerts:
    def setup_method(self):
        self.alerts = Alerts(
            bandwidth_threshold=5000,
            ddos_threshold=5,
            port_scan_threshold=3,
        )
        self.stats = NetworkStatistics()

    def test_no_alert_on_normal_traffic(self):
        self.stats.update(_sample_packet(size=100))
        assert self.alerts.check(self.stats) is None

    def test_bandwidth_alert(self):
        self.stats.update(_sample_packet(size=6000))
        alert = self.alerts.check(self.stats)

        assert alert is not None
        assert alert["type"] == "High Bandwidth"
        assert alert["device"] == "10.0.0.1"

    def test_ddos_alert(self):
        for _ in range(6):
            self.stats.update(_sample_packet(size=100))
        alert = self.alerts.check_dos(self.stats)

        assert alert is not None
        assert alert["type"] == "DDoS Suspected"

    def test_port_scan_alert(self):
        for port in [22, 80, 443, 8080]:
            self.stats.update(_sample_packet(destinationport=port))
        alert = self.alerts.check(self.stats)

        assert alert is not None
        assert alert["type"] == "Port Scan"
        assert len(alert["ports"]) >= 3

    def test_check_all_returns_multiple_alerts(self):
        for port in [22, 80, 443, 8080]:
            self.stats.update(_sample_packet(size=2000, destinationport=port))

        alerts = self.alerts.check_all(self.stats)
        types = {a["type"] for a in alerts}

        assert "High Bandwidth" in types
        assert "Port Scan" in types

    def test_single_open_port_does_not_trigger_scan(self):
        self.stats.update(_sample_packet(destinationport=80))
        alert = self.alerts.check_port_scan(self.stats)

        assert alert is None
