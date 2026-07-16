"""Traffic statistics aggregation for captured packets."""


class NetworkStatistics:
    """Aggregates packet data into counters and top-N summaries."""

    def __init__(self) -> None:
        self.protocol_counts: dict[str, int] = {}
        self.bytes_per_device: dict[str, int] = {}
        self.packets_per_destinationip: dict[str, int] = {}
        self.packets_per_sourceip: dict[str, int] = {}
        self.hourly_timing: dict[int, int] = {}
        self.packets_per_sourceip_per_hour: dict[tuple[str, int], int] = {}
        self.ports_per_sourceip: dict[str, set[int]] = {}
        self.totalbytes: int = 0
        self.total_packets: int = 0

    def update(self, packet: dict) -> None:
        self.total_packets += 1
        self.totalbytes += packet["size"]

        key = (packet["sourceip"], packet["hour"])
        self.packets_per_sourceip_per_hour[key] = (
            self.packets_per_sourceip_per_hour.get(key, 0) + 1
        )

        protocol = packet["protocol"]
        self.protocol_counts[protocol] = self.protocol_counts.get(protocol, 0) + 1

        source = packet["sourceip"]
        self.bytes_per_device[source] = (
            self.bytes_per_device.get(source, 0) + packet["size"]
        )
        self.packets_per_sourceip[source] = (
            self.packets_per_sourceip.get(source, 0) + 1
        )

        destination = packet["destinationip"]
        self.packets_per_destinationip[destination] = (
            self.packets_per_destinationip.get(destination, 0) + 1
        )

        hour = packet["hour"]
        self.hourly_timing[hour] = self.hourly_timing.get(hour, 0) + packet["size"]

        if packet["destinationport"] is not None:
            if source not in self.ports_per_sourceip:
                self.ports_per_sourceip[source] = set()
            self.ports_per_sourceip[source].add(packet["destinationport"])

    def _top_key(self, data: dict, default=None):
        if not data:
            return default
        return max(data, key=data.get)

    def get_top_device(self):
        return self._top_key(self.bytes_per_device)

    def get_top_protocol(self):
        return self._top_key(self.protocol_counts)

    def get_top_destinationip(self):
        return self._top_key(self.packets_per_destinationip)

    def get_top_sourceip(self):
        return self._top_key(self.packets_per_sourceip)

    def get_top_hour(self):
        return self._top_key(self.hourly_timing)

    def to_dict(self) -> dict:
        """Serialize stats for dashboard display."""
        return {
            "total_packets": self.total_packets,
            "totalbytes": self.totalbytes,
            "protocol_counts": dict(self.protocol_counts),
            "bytes_per_device": dict(self.bytes_per_device),
            "packets_per_destinationip": dict(self.packets_per_destinationip),
            "packets_per_sourceip": dict(self.packets_per_sourceip),
            "hourly_timing": dict(self.hourly_timing),
            "ports_per_sourceip": {
                ip: sorted(ports) for ip, ports in self.ports_per_sourceip.items()
            },
            "top_device": self.get_top_device(),
            "top_protocol": self.get_top_protocol(),
            "top_destinationip": self.get_top_destinationip(),
            "top_sourceip": self.get_top_sourceip(),
            "top_hour": self.get_top_hour(),
        }
