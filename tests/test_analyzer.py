"""Tests for the packet analyzer."""

from scapy.all import IP, TCP, UDP, Ether
from scapy.layers.inet import ICMP

from cyphersniff.analyzer import Analyzer


def _make_packet(layers):
    packet = Ether()
    for layer in layers:
        packet = packet / layer
    packet.time = 1_700_000_000.0
    return packet


class TestAnalyzer:
    def setup_method(self):
        self.analyzer = Analyzer()

    def test_tcp_packet(self):
        packet = _make_packet([
            IP(src="192.168.1.10", dst="10.0.0.5", proto=6),
            TCP(sport=44321, dport=80),
        ])
        result = self.analyzer.analyze(packet)

        assert result is not None
        assert result["sourceip"] == "192.168.1.10"
        assert result["destinationip"] == "10.0.0.5"
        assert result["protocol"] == "TCP"
        assert result["sourceport"] == 44321
        assert result["destinationport"] == 80
        assert result["size"] > 0

    def test_udp_packet(self):
        packet = _make_packet([
            IP(src="10.0.0.1", dst="8.8.8.8", proto=17),
            UDP(sport=5353, dport=53),
        ])
        result = self.analyzer.analyze(packet)

        assert result is not None
        assert result["protocol"] == "UDP"
        assert result["sourceport"] == 5353
        assert result["destinationport"] == 53

    def test_icmp_packet(self):
        packet = _make_packet([
            IP(src="192.168.0.1", dst="192.168.0.2", proto=1),
            ICMP(),
        ])
        result = self.analyzer.analyze(packet)

        assert result is not None
        assert result["protocol"] == "ICMP"
        assert result["sourceport"] is None
        assert result["destinationport"] is None

    def test_non_ip_packet_returns_none(self):
        packet = Ether()
        packet.time = 1_700_000_000.0
        assert self.analyzer.analyze(packet) is None
