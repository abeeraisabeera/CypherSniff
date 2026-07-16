"""Tests for traffic statistics aggregation."""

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


class TestNetworkStatistics:
    def setup_method(self):
        self.stats = NetworkStatistics()

    def test_update_increments_counters(self):
        self.stats.update(_sample_packet())
        self.stats.update(_sample_packet(size=500, destinationport=443))

        assert self.stats.total_packets == 2
        assert self.stats.totalbytes == 1500
        assert self.stats.protocol_counts["TCP"] == 2
        assert self.stats.bytes_per_device["10.0.0.1"] == 1500

    def test_port_tracking(self):
        self.stats.update(_sample_packet(destinationport=80))
        self.stats.update(_sample_packet(destinationport=443))
        self.stats.update(_sample_packet(destinationport=80))

        assert self.stats.ports_per_sourceip["10.0.0.1"] == {80, 443}

    def test_none_ports_are_skipped(self):
        self.stats.update(_sample_packet(destinationport=None, protocol="ICMP"))

        assert "10.0.0.1" not in self.stats.ports_per_sourceip

    def test_top_methods_return_none_on_empty(self):
        assert self.stats.get_top_device() is None
        assert self.stats.get_top_protocol() is None
        assert self.stats.get_top_destinationip() is None

    def test_to_dict_serialization(self):
        self.stats.update(_sample_packet())
        data = self.stats.to_dict()

        assert data["total_packets"] == 1
        assert data["top_protocol"] == "TCP"
        assert "protocol_counts" in data
